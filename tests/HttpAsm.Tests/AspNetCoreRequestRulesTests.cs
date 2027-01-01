using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Text;
using HttpAsm.AspNetCore.Kestrel.Internal;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.Logging;

namespace HttpAsm.Tests;

/// <summary>
/// What Kestrel's options say of a request before an app gets it, and of its answer's headers: how long a head may be and each part of it, whose host counts where a request names two, which schemes are taken, in which encoding a header's value is, and
/// whether a request's strings are its own. The same app on both servers, and the same octets to both, over every version of HTTP.
/// </summary>
/// <remarks>
/// <para>Until 2027-01-01 the server refused to start where an app had changed one of these, and had limits of its own.</para>
/// <para>Kestrel ends the connection, or resets the stream, where a limit or a rule of HTTP/2's and HTTP/3's requests is broken that it has no status for. This server answers each of them with a status: 400, 414 or 431. What a test expects has both then.</para>
/// <para>Run alone, as <see cref="AspNetCoreServerTests"/> is, and for its reason.</para>
/// </remarks>
/// <param name="certificates">The certificates of the endpoints that have HTTPS.</param>
[Collection(nameof(SerialCollection))]
public sealed class AspNetCoreRequestRulesTests(AspNetCoreHttp3Tests.Certificates certificates) : IClassFixture<AspNetCoreHttp3Tests.Certificates>
{
    /// <summary>The running test's cancellation.</summary>
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    // ---- the app, and who asks it --------------------------------------------------------------------------

    /// <summary>An app with an endpoint for each way in: HTTP/1.1 and HTTP/2 in the clear, each alone, for Kestrel has HTTP/2 there in no other way; HTTP/2 over HTTPS; and HTTP/3, where it is asked for.</summary>
    /// <param name="App">The app.</param>
    /// <param name="Ports">The endpoints' ports, in this order.</param>
    private sealed record Served(AspNetCoreApp App, int[] Ports) : IAsyncDisposable
    {
        /// <inheritdoc/>
        public ValueTask DisposeAsync() => App.DisposeAsync();
    }

    /// <summary>Starts an app at all of these.</summary>
    /// <param name="server">The server, as <see cref="AspNetCoreApp.Build"/> has it.</param>
    /// <param name="configure">What the app says of Kestrel's options beside them.</param>
    /// <param name="run">The app.</param>
    /// <param name="overQuic">Whether it has HTTP/3, for which Kestrel needs a msquic.</param>
    /// <param name="atOnce">How many requests the server lets into the app at once (Admission.MaxRequestsInFlight, which Kestrel does not have); null: as many as come.</param>
    /// <returns>It, started.</returns>
    private async Task<Served> StartAsync(string server, Action<KestrelServerOptions> configure, RequestDelegate run, bool overQuic = false, int? atOnce = null)
    {
        AspNetCoreApp app = await AspNetCoreApp.StartAsync(server, builder =>
        {
            builder.WebHost.ConfigureKestrel(options =>
            {
                options.Listen(IPAddress.Loopback, 0, static listen => listen.Protocols = HttpProtocols.Http1);
                options.Listen(IPAddress.Loopback, 0, static listen => listen.Protocols = HttpProtocols.Http2);
                options.Listen(IPAddress.Loopback, 0, listen => listen.UseHttps(certificates.All.Own).Protocols = HttpProtocols.Http2);
                if (overQuic)
                    options.Listen(IPAddress.Loopback, 0, listen => listen.UseHttps(certificates.All.Own).Protocols = HttpProtocols.Http3);
                configure(options);
            });
            if (atOnce is not null)
                builder.WebHost.UseHttpAsm(options => options.Admission.MaxRequestsInFlight = atOnce);
        }, app => app.Run(run));
        return new Served(app, [.. app.Addresses.Select(static address => new Uri(address).Port)]);
    }

    /// <summary>Answers with a text that says it is the app's own, by the sign that it begins with.</summary>
    /// <param name="context">The request.</param>
    /// <param name="text">The text.</param>
    /// <param name="status">The status.</param>
    /// <returns>The writing.</returns>
    private static async Task Say(HttpContext context, string text, int status = 200)
    {
        byte[] octets = Encoding.UTF8.GetBytes("=" + text);
        context.Response.StatusCode = status;
        context.Response.ContentLength = octets.Length;     // (the tests' client of HTTP/1.1 reads no chunks, which Kestrel would send)
        await context.Response.Body.WriteAsync(octets, Ct);
    }

    /// <summary>An answer in words: its status, and behind it what the app said, where it was the app's.</summary>
    /// <param name="status">The status.</param>
    /// <param name="text">The content.</param>
    /// <returns>"200 text", or "431" alone where the server itself refused the request: what it has to say there is its own.</returns>
    private static string InWords(int status, string text) => text.StartsWith('=') ? $"{status} {text[1..]}" : status.ToString();

    /// <summary>One request over HTTP/1.1, on a connection of its own, and what came of it.</summary>
    /// <param name="port">The endpoint's port.</param>
    /// <param name="request">The request, each letter an octet.</param>
    /// <returns><see cref="InWords"/>.</returns>
    private static string OverOne(int port, string request)
    {
        using var client = new RawConnection(port, timeoutMs: 30_000);
        client.Send(request);
        RawResponse answer = client.ReadResponse();
        return InWords(answer.Status, answer.Text);
    }

    /// <summary>The fields of a request over HTTP/2 or HTTP/3.</summary>
    /// <param name="scheme">Its :scheme.</param>
    /// <param name="authority">Its :authority.</param>
    /// <param name="path">Its :path.</param>
    /// <param name="fields">Those behind them.</param>
    /// <returns>All of them.</returns>
    private static (string Name, string Value)[] Request(string scheme, string authority, string path, params (string Name, string Value)[] fields) =>
        [(":method", "GET"), (":scheme", scheme), (":path", path), (":authority", authority), .. fields];

    /// <summary>One request over HTTP/2, and what came of it.</summary>
    /// <param name="client">The connection.</param>
    /// <param name="stream">The stream.</param>
    /// <param name="fields">The request's fields.</param>
    /// <returns><see cref="InWords"/>; "reset 1" and "goaway 1" with the code of an error of HTTP/2's; "closed".</returns>
    private static string OverTwo(H2Connection client, int stream, (string, string)[] fields)
    {
        // (A head may be longer than a frame.)
        byte[] block = client.Block(fields);
        const int Frame = 16_384;
        client.SendFrame(H2Connection.Headers, H2Connection.EndStream | (block.Length <= Frame ? H2Connection.EndHeaders : 0), stream, block.AsSpan(0, Math.Min(block.Length, Frame)));
        for (int at = Frame; at < block.Length; at += Frame)
            client.SendFrame(H2Connection.Continuation, block.Length - at <= Frame ? H2Connection.EndHeaders : 0, stream, block.AsSpan(at, Math.Min(block.Length - at, Frame)));
        int status = 0;
        var content = new List<byte>();
        while (client.ReadFrame() is { } frame)
        {
            if (frame.Type == H2Connection.GoAway)
                return $"goaway {BinaryPrimitives.ReadUInt32BigEndian(frame.Payload.AsSpan(4))}";
            if (frame.Stream != stream)
                continue;
            if (frame.Type == H2Connection.RstStream)
                return $"reset {BinaryPrimitives.ReadUInt32BigEndian(frame.Payload)}";
            if (frame.Type == H2Connection.Headers)
                status = int.Parse(client.Decoded[stream].Single(static field => field.Name == ":status").Value);
            else if (frame.Type == H2Connection.Data)
                content.AddRange(frame.Payload);
            if (frame.Type is H2Connection.Headers or H2Connection.Data && (frame.Flags & H2Connection.EndStream) != 0)
                return InWords(status, Encoding.UTF8.GetString([.. content]));
        }
        return "closed";
    }

    /// <summary>One request over HTTP/3, and what came of it.</summary>
    /// <param name="visitor">The connection.</param>
    /// <param name="fields">The request's fields.</param>
    /// <returns><see cref="InWords"/>; "reset 0x10e" and "closed 0x200" with the code of an error of HTTP/3's.</returns>
    private static string OverThree(Http3Visitor visitor, (string Name, string Value)[] fields)
    {
        H3Answer answer = visitor.Wire.Await(visitor.Wire.Send([.. fields.Select(static field => new HpackField(field.Name, field.Value))]), 30_000);
        return answer.Fin && answer.Code != 0 ? InWords(answer.Code, answer.Text) : visitor.Wire.Closed is { } end ? $"closed 0x{end.A:x}" : $"reset 0x{answer.Reset:x}";
    }

    // ---- how much a head may have ----------------------------------------------------------------------------

    /// <summary>What an app says that a head may have: the octets of its request line and of its header lines, and how many of these. The first are Kestrel's own, which the app says nothing of.</summary>
    public static TheoryData<string, int, int, int> Limits
    {
        get
        {
            var rows = new TheoryData<string, int, int, int>();
            foreach (string server in new[] { "kestrel", "inlined", "ring", "ringpool" })
                foreach ((int line, int section, int count) in new[] { (8_192, 32_768, 100), (200, 1_000, 8), (60, 50_000, 4_000), (50_000, 120, 7) })
                    rows.Add(server, line, section, count);
            return rows;
        }
    }

    /// <summary>Sets them, where they are not Kestrel's own.</summary>
    /// <param name="options">The options.</param>
    /// <param name="line">The request line's octets.</param>
    /// <param name="section">The header lines'.</param>
    /// <param name="count">How many header lines.</param>
    private static void Limit(KestrelServerOptions options, int line, int section, int count)
    {
        if (line != 8_192)
            (options.Limits.MaxRequestLineSize, options.Limits.MaxRequestHeadersTotalSize, options.Limits.MaxRequestHeaderCount) = (line, section, count);
    }

    /// <summary>An app that says how much it got: a path's letters, how many headers "x", and the letters of "y".</summary>
    /// <param name="context">The request.</param>
    /// <returns>The answer.</returns>
    private static Task HowMuch(HttpContext context) => Say(context, $"{context.Request.Path.Value!.Length} {context.Request.Headers["x"].Count} {context.Request.Headers["y"].ToString().Length}");

    /// <summary>
    /// Over HTTP/1.1: a head that has all that it may is served, an octet more in its request line is 414, an octet or a line more behind that 431, and where both are too long the line is what is said. The ends of the lines count.
    /// </summary>
    /// <param name="server">The server.</param>
    /// <param name="line">The request line's octets at the most.</param>
    /// <param name="section">All header lines'.</param>
    /// <param name="count">How many of these.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Limits))]
    public async Task AHeadMayHaveWhatItMayOnKestrel(string server, int line, int section, int count)
    {
        Platform.RequireLinuxX64();
        await using Served served = await StartAsync(server, options => Limit(options, line, section, count), HowMuch);
        Assert.Equal($"200 {line - 15} {count - 2} {section - 9 - 4 * (count - 1)}", OverOne(served.Ports[0], Head(line, section, count)));
        Assert.Equal($"200 {line - 15} {count - 2} {section - 9 - 4 * (count - 1)}", OverOne(served.Ports[0], string.Concat(Enumerable.Repeat("\r\n", 500)) + Head(line, section, count)));         // (empty lines before it are no part of it)
        foreach ((string expected, string head) in new[]
        {
            ("414", Head(line + 1, 13, 2)), ("414", Head(line + 1, section + 1, count + 1)), ("414", "GET /" + new string('a', line)), ("431", Head(line, section + 1, count)), ("431", Head(16, section, count + 1)),
            ("431", Head(16, section + 5, 2)[..^4]),            // (without an end: three octets too many, of which two could have become the empty line. Nobody waits for more)
        })
            Assert.Equal((head[..20], head.Length, expected), (head[..20], head.Length, OverOne(served.Ports[0], head)));

        // A GET with so many octets in its request line and in its header lines, and so many of these.
        static string Head(int line, int section, int count) => $"GET /{new string('a', line - 16)} HTTP/1.1\r\nHost: t\r\n{string.Concat(Enumerable.Repeat("x:\r\n", count - 2))}y:{new string('y', section - 9 - 4 * (count - 1))}\r\n\r\n";
    }

    /// <summary>
    /// The trailers of a chunked body count with the header lines: together within the limits they are let in, and past one of them the answer is 431, where the app has read that far. (Kestrel counts the empty line behind the trailers
    /// as well, and so two octets more. Here it counts for nothing, as the header's.)
    /// </summary>
    /// <param name="server">The server.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(AspNetCoreApp.Servers), MemberType = typeof(AspNetCoreApp))]
    public async Task TrailersCountWithTheHeaders(string server)
    {
        Platform.RequireLinuxX64();
        await using Served served = await StartAsync(server, static options => Limit(options, 100, 200, 5), static async context =>
        {
            using var body = new MemoryStream();
            await context.Request.Body.CopyToAsync(body, Ct);
            await Say(context, Encoding.ASCII.GetString(body.ToArray()));
        });
        const string Header = "Host: t\r\nTransfer-Encoding: chunked\r\n";
        int left = 200 - Header.Length;
        foreach ((string expected, string trailers) in new[]
        {
            ("200 abc", ""), ("200 abc", $"t:{new string('t', left - 2 - 4)}\r\n"), ("431", $"t:{new string('t', left + 1 - 4)}\r\n"), ("200 abc", "t:\r\nt:\r\nt:\r\n"), ("431", "t:\r\nt:\r\nt:\r\nt:\r\n"),
        })
            Assert.Equal((trailers, expected), (trailers, OverOne(served.Ports[0], $"POST / HTTP/1.1\r\n{Header}\r\n3\r\nabc\r\n0\r\n{trailers}\r\n")));
        if (server != "kestrel")
            Assert.Equal("200 abc", OverOne(served.Ports[0], $"POST / HTTP/1.1\r\n{Header}\r\n3\r\nabc\r\n0\r\nt:{new string('t', left - 4)}\r\n\r\n"));
    }

    /// <summary>
    /// Over HTTP/2, in the clear and over HTTPS, and over HTTP/3: the method, the scheme, the host and the path together are what the request line is, and all names and values together, those four among them, what the header lines are; each of
    /// the four is one of their number too. What is too much is 431, and 414 for the line, which Kestrel resets instead. The client is told beforehand how much all of it may have.
    /// </summary>
    /// <param name="server">The server.</param>
    /// <param name="line">The request line's octets at the most.</param>
    /// <param name="section">All header lines'.</param>
    /// <param name="count">How many of these.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Limits))]
    public async Task AHeadOfTheLaterVersionsToo(string server, int line, int section, int count)
    {
        AspNetCoreApp.RequireHttp3Of(server);
        bool kestrel = server == "kestrel";
        await using Served served = await StartAsync(server, options =>
        {
            Limit(options, line, section, count);
            options.Limits.Http2.MaxRequestHeaderFieldSize = options.Limits.Http3.MaxRequestHeaderFieldSize = 60_000;       // (one name or value has a limit of its own, which is not in question here)
        }, HowMuch, overQuic: true);
        foreach (bool secure in new[] { false, true })
        {
            using TlsVisitor? visitor = secure ? TlsVisitor.Connect(served.Ports[2]) : null;
            int stream = 1;
            H2Connection client = visitor?.Http2() ?? new H2Connection(served.Ports[1]);
            try
            {
                Assert.Equal((uint)section, client.ServerSettings[6]);
                Hold(fields => OverTwo(client, (stream += 2) - 2, fields), secure ? "https" : "http", kestrel ? "reset 1" : "414");
            }
            finally
            {
                if (!secure)
                    client.Dispose();
            }
        }
        using Http3Visitor three = Http3Visitor.Connect(served.Ports[3]);
        three.Wire.AwaitSettings();
        Assert.Equal((ulong)section, three.Wire.ServerSettings()[H3.MaxFieldSectionSize]);
        Hold(fields => OverThree(three, fields), "https", kestrel ? "reset 0x10b" : "414");

        // All edges, on one connection.
        void Hold(Func<(string, string)[], string> ask, string scheme, string tooLong)
        {
            const string Host = "t";
            int before = "GET".Length + scheme.Length + Host.Length, names = ":method:scheme:path:authority".Length;
            // A request whose line has so many octets, whose names and values have so many, and that has so many of them.
            (string, string)[] Head(int line, int section, int count) => Request(scheme, Host, "/" + new string('a', line - before - 1),
                [.. Enumerable.Repeat(("x", ""), count - 5), ("y", new string('y', section - line - names - (count - 4)))]);
            int longest = Math.Min(line, section - names - (count - 4));        // (all of it may have less than the line alone)
            Assert.Equal($"200 {longest - before} {count - 5} {section - longest - names - (count - 4)}", ask(Head(longest, section, count)));
            Assert.Equal("431", ask(Head(longest, section + 1, count)));
            Assert.Equal("431", ask(Head(before + 1, before + 1 + names + count + 20, count + 1)));
            if (longest == line)
            {
                Assert.Equal(tooLong, ask(Head(line + 1, line + 1 + names + 1, 5)));
                Assert.Equal(tooLong, ask(Request(scheme, new string('h', line - 3 - scheme.Length), "/")));         // (the host counts as the path does)
            }
            Assert.Equal("200 1 0 0", ask(Request(scheme, Host, "/")));         // (a refusal is the request's alone)
        }
    }

    /// <summary>
    /// Over HTTP/2 and HTTP/3 a single name or value has a limit of its own, for each version another: at it the request is served, beyond it the answer is 431 and the connection goes on. (Kestrel ends the connection over HTTP/2, with the code for a
    /// head that cannot be read, and resets the request over HTTP/3, as for a fault of its own.) The other version's limit does not count, and HTTP/1.1 has none such.
    /// </summary>
    /// <remarks>Of bars, for which a client has no shorter code: Kestrel holds what comes of a text in HPACK's or QPACK's code to the limit as it came, and this server holds the text.</remarks>
    /// <param name="server">The server.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(AspNetCoreApp.Servers), MemberType = typeof(AspNetCoreApp))]
    public async Task ANameOrAValueMayHaveSoMuch(string server)
    {
        AspNetCoreApp.RequireHttp3Of(server);
        bool kestrel = server == "kestrel";
        await using Served served = await StartAsync(server, static options => (options.Limits.Http2.MaxRequestHeaderFieldSize, options.Limits.Http3.MaxRequestHeaderFieldSize) = (300, 500), HowMuch, overQuic: true);
        Assert.Equal("200 1 0 9000", OverOne(served.Ports[0], $"GET / HTTP/1.1\r\nHost: t\r\ny: {new string('y', 9_000)}\r\n\r\n"));
        foreach (bool inName in new[] { false, true })
        {
            (string, string) Field(int octets) => inName ? (new string('|', octets), "") : ("y", new string('|', octets));
            using var two = new H2Connection(served.Ports[1]);
            Assert.Equal($"200 1 0 {(inName ? 0 : 300)}", OverTwo(two, 1, Request("http", "t", "/", Field(300))));
            Assert.Equal(kestrel ? "goaway 9" : "431", OverTwo(two, 3, Request("http", "t", "/", Field(301))));
            using Http3Visitor three = Http3Visitor.Connect(served.Ports[3]);
            Assert.Equal($"200 1 0 {(inName ? 0 : 500)}", OverThree(three, Request("https", "t", "/", Field(500))));
            Assert.Equal(kestrel ? "reset 0x102" : "431", OverThree(three, Request("https", "t", "/", Field(501))));
            if (!kestrel)
            {
                Assert.Equal("200 1 0 0", OverTwo(two, 5, Request("http", "t", "/")));
                Assert.Equal("200 1 0 0", OverThree(three, Request("https", "t", "/")));
            }
        }
    }

    /// <summary>
    /// The limits may be as large as Kestrel lets them be, a megabyte each: a request line of a million octets is served, and sixty thousand headers are. More than 65,536 headers no request may have here, and an app whose limits say otherwise is told so,
    /// unless all of them together may not have as many octets, for then there is no room for more.
    /// </summary>
    /// <param name="server">The server.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(AspNetCoreApp.Servers), MemberType = typeof(AspNetCoreApp))]
    public async Task TheLimitsMayBeLarge(string server)
    {
        Platform.RequireLinuxX64();
        const int Megabyte = 1_048_576;
        await using (Served served = await StartAsync(server, static options =>
        {
            Limit(options, Megabyte, Megabyte, 65_536);
            options.Limits.Http2.MaxRequestHeaderFieldSize = Megabyte;
        }, static context => Say(context, $"{context.Request.Path.Value!.Length} {context.Request.Headers.Count}")))
        {
            Assert.Equal("200 1000001 1", OverOne(served.Ports[0], $"GET /{new string('a', 1_000_000)} HTTP/1.1\r\nHost: t\r\n\r\n"));
            string[] names = [.. Enumerable.Range(0, 60_000).Select(static i => $"x{i}")];
            Assert.Equal("200 1 60001", OverOne(served.Ports[0], $"GET / HTTP/1.1\r\nHost: t\r\n{string.Concat(names.Select(static name => $"{name}: v\r\n"))}\r\n"));
            using var two = new H2Connection(served.Ports[1]);
            Assert.Equal("200 1000001 1", OverTwo(two, 1, Request("http", "t", "/" + new string('a', 1_000_000))));
        }
        await using (Served served = await StartAsync(server, static options => Limit(options, 100, 65_536, int.MaxValue), HowMuch))
            Assert.Equal("200 1 0 0", OverOne(served.Ports[0], "GET / HTTP/1.1\r\nHost: t\r\n\r\n"));
        if (server == "kestrel")
            return;
        NotSupportedException refusal = await Assert.ThrowsAsync<NotSupportedException>(() => StartAsync(server, static options => Limit(options, 100, 65_537, 65_537), HowMuch));
        Assert.EndsWith("- Limits.MaxRequestHeaderCount = 65537: a request may have 65,536 headers at the most. Say so many, or that they have no more octets than that, all of them together (MaxRequestHeadersTotalSize).", refusal.Message);
    }

    /// <summary>
    /// The limits that the library gets for an app's: the parts as the app says them, and the whole and the target so that no head which is within its parts is refused for these. The numbers may be as large as Kestrel takes them, whose sums no longer
    /// fit into what the library counts in; and no more records are asked for than there may be octets.
    /// </summary>
    [Fact]
    public void TheLibrarysLimitsFollowFromTheApps()
    {
        static KestrelServerLimits Of(int line, int section, int count) => new() { MaxRequestLineSize = line, MaxRequestHeadersTotalSize = section, MaxRequestHeaderCount = count };
        var own = NativeServer.HeadLimits(new KestrelServerLimits());
        Assert.Equal((8_192u, 8_192u, 32_768u, 100u, 32_768u, 32_768u), (own.MaxLine, own.MaxTarget, own.MaxSection, own.MaxFields, own.MaxHttp2Field, own.MaxHttp3Field));
        Assert.Equal(8_192u + 32_768 + 2 + 1_024, own.MaxHead);
        Assert.Equal(10_000u + 32 * 5_000, NativeServer.HeadLimits(Of(10, 10_000, 5_000)).MaxHead);
        Assert.Equal(7u, NativeServer.HeadLimits(Of(10, 7, int.MaxValue)).MaxFields);
        Assert.Equal(7u, NativeServer.HeadLimits(Of(10, 8, 7)).MaxFields);
        foreach (KestrelServerLimits most in new[] { Of(int.MaxValue, int.MaxValue, 100), Of(10, int.MaxValue, int.MaxValue) })
            Assert.Equal(uint.MaxValue, NativeServer.HeadLimits(most).MaxHead);
    }

    // ---- whose host counts -----------------------------------------------------------------------------------

    /// <summary>
    /// An HTTP/1.1 request whose target names a host as well as its Host line: where both are one, the app is told the line as the client wrote it; where they are two, the request is refused, or, with AllowHostHeaderOverride, the app is told the target's.
    /// The port that the scheme has by itself is as good as none. CONNECT's target and its line are held to be one whatever the option says.
    /// </summary>
    /// <remarks>Here the letters' case makes no other host, and CONNECT's line may leave out the port; Kestrel refuses both.</remarks>
    /// <param name="server">The server.</param>
    /// <param name="goesByTarget">The option.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("kestrel", false)]
    [InlineData("kestrel", true)]
    [InlineData("inlined", false)]
    [InlineData("inlined", true)]
    [InlineData("ring", false)]
    [InlineData("ring", true)]
    public async Task TwoHostsAreOneOrTheRequestIsRefused(string server, bool goesByTarget)
    {
        Platform.RequireLinuxX64();
        bool kestrel = server == "kestrel";
        await using Served served = await StartAsync(server, options => options.AllowHostHeaderOverride = goesByTarget,
            static context => Say(context, $"{context.Request.Headers.Host} {context.Request.Path} {context.Request.Scheme}", HttpMethods.IsConnect(context.Request.Method) ? 403 : 200));       // (a 200 to CONNECT opens a tunnel, which neither has here)
        foreach ((string target, string line, string seen, string? instead) in new (string, string, string, string?)[]
        {
            // (Behind the target and the line: the host that the app sees where they are one, or "" where they are two; and then the target's.)
            ("http://a.example/x", "a.example", "a.example", null), ("http://a.example/x", "a.example:80", "a.example:80", null), ("http://a.example:80/x", "a.example", "a.example", null),
            ("http://a.example:80/x", "a.example:80", "a.example:80", null), ("http://a.example:81/x", "a.example:81", "a.example:81", null), ("https://a.example/x", "a.example:443", "a.example:443", null),
            ("http://[::1]:81/x", "[::1]:81", "[::1]:81", null), ("http://A.Example/x", "a.example", "a.example", null),
            ("http://a.example/x", "b.example", "", "a.example"), ("http://a.example:81/x", "a.example", "", "a.example:81"), ("http://a.example/x", "a.example:81", "", "a.example"), ("http://a.example/x", "a.example:443", "", "a.example"),
            ("https://a.example/x", "a.example:80", "", "a.example"), ("http://A.Example:80/x", "b.example", "", "a.example"), ("http://a.example/x", "", "", "a.example"),
            ("http://a.example/x", "A.example", kestrel ? "" : "A.example", "a.example"),
        })
        {
            string expected = seen != "" ? $"200 {seen} /x http" : goesByTarget ? $"200 {instead} /x http" : "400";
            Assert.Equal((target, line, expected), (target, line, OverOne(served.Ports[0], $"GET {target} HTTP/1.1\r\nHost: {line}\r\n\r\n")));
        }
        foreach ((string target, string line, string expected) in new[]
        {
            ("a.example:443", "a.example:443", "403 a.example:443  http"), ("a.example:443", "b.example:443", "400"), ("a.example:443", "a.example:80", "400"), ("a.example:443", "", "400"), ("[::1]:443", "[::1]:443", "403 [::1]:443  http"),
            ("a.example:443", "a.example", kestrel ? "400" : "403 a.example  http"), ("[::1]:443", "[::1]", kestrel ? "400" : "403 [::1]  http"), ("[::1]:443", "[::2]", "400"),
        })
            Assert.Equal((target, line, expected), (target, line, OverOne(served.Ports[0], $"CONNECT {target} HTTP/1.1\r\nHost: {line}\r\n\r\n")));
        // (What the target says for itself alone counts for nothing: the line is the host where the target is a path.)
        Assert.Equal("200 b.example //a.example/x http", OverOne(served.Ports[0], "GET //a.example/x HTTP/1.1\r\nHost: b.example\r\n\r\n"));
        if (!kestrel)           // (a scheme's letters may be of either case, RFC 3986 3.1; Kestrel answers 400)
            Assert.Equal("200 a.example:80 /x http", OverOne(served.Ports[0], "GET HTTP://a.example/x HTTP/1.1\r\nHost: a.example:80\r\n\r\n"));
        if (!kestrel && !goesByTarget)
            Assert.Contains(served.App.Journal.Lines, static entry => entry.Level == LogLevel.Debug && entry.Text.StartsWith("A request was refused with 400 before the application: ", StringComparison.Ordinal) && entry.Text.Contains("AllowHostHeaderOverride"));
    }

    // ---- which scheme ------------------------------------------------------------------------------------------

    /// <summary>
    /// Over HTTP/2 and HTTP/3 a request says its scheme: it has to be its connection's, whatever the case of its letters, and with AllowAlternateSchemes the app is told any other that is one. Else the request is refused, by itself.
    /// CONNECT alone has none, and is served: the app is told its connection's.
    /// </summary>
    /// <param name="server">The server.</param>
    /// <param name="any">The option.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("kestrel", false)]
    [InlineData("kestrel", true)]
    [InlineData("inlined", false)]
    [InlineData("inlined", true)]
    [InlineData("ring", false)]
    [InlineData("ring", true)]
    public async Task ASchemeIsTheConnectionsOrAnyThatTheAppLetsIn(string server, bool any)
    {
        AspNetCoreApp.RequireHttp3Of(server);
        bool kestrel = server == "kestrel";
        await using Served served = await StartAsync(server, options => options.AllowAlternateSchemes = any,
            static context => Say(context, $"{context.Request.Scheme} {context.Request.IsHttps}", HttpMethods.IsConnect(context.Request.Method) ? 403 : 200), overQuic: true);
        (string, string)[] connect = [(":method", "CONNECT"), (":authority", "t.example:443")];
        int stream = 1;
        using var clear = new H2Connection(served.Ports[1]);
        Hold(scheme => OverTwo(clear, (stream += 2) - 2, Request(scheme, "t", "/")), "http", "https", "reset 1");
        Assert.Equal("403 http False", OverTwo(clear, (stream += 2) - 2, connect));
        using TlsVisitor visitor = TlsVisitor.Connect(served.Ports[2]);
        H2Connection secure = visitor.Http2();
        stream = 1;
        Hold(scheme => OverTwo(secure, (stream += 2) - 2, Request(scheme, "t", "/")), "https", "http", "reset 1");
        Assert.Equal("403 https True", OverTwo(secure, (stream += 2) - 2, connect));
        using Http3Visitor three = Http3Visitor.Connect(served.Ports[3]);
        Hold(scheme => OverThree(three, Request(scheme, "t", "/")), "https", "http", "reset 0x101");
        Assert.Equal("403 https True", OverThree(three, connect));
        if (!kestrel && !any)
            Assert.Contains(served.App.Journal.Lines, static entry => entry.Level == LogLevel.Debug && entry.Text.StartsWith("A request was refused with 400 before the application: ", StringComparison.Ordinal) && entry.Text.Contains("AllowAlternateSchemes"));

        void Hold(Func<string, string> ask, string own, string other, string onKestrel)
        {
            string refused = kestrel ? onKestrel : "400";
            foreach ((string scheme, string expected) in new[]
            {
                (own, $"200 {own} {own == "https"}"), (own.ToUpperInvariant(), $"200 {own} {own == "https"}"), (other, any ? $"200 {other} {other == "https"}" : refused), ("x+y-1.z", any ? "200 x+y-1.z False" : refused),
                ("1x", refused), (own, $"200 {own} {own == "https"}"),
            })
                Assert.Equal((own, scheme, expected), (own, scheme, ask(scheme)));
        }
    }

    // ---- in which encoding ------------------------------------------------------------------------------------

    /// <summary>A text's octets in an encoding, each as the letter of Latin-1 that it is: what the tests' clients send and read.</summary>
    /// <param name="encoding">The encoding.</param>
    /// <param name="text">The text.</param>
    /// <returns>The letters.</returns>
    private static string Octets(Encoding encoding, string text) => Encoding.Latin1.GetString(encoding.GetBytes(text));

    /// <summary>ASCII that throws where something else comes, which .NET's own does not: it reads a question mark.</summary>
    private static readonly Encoding s_strict = Encoding.GetEncoding("us-ascii", EncoderFallback.ExceptionFallback, DecoderFallback.ExceptionFallback);

    /// <summary>An encoding of an app's own, in which three signs that a header may have are what none may: "1" is a CR, "2" an LF and "3" a zero. All else is Latin-1.</summary>
    private sealed class Turncoat : Encoding
    {
        /// <inheritdoc/>
        public override int GetByteCount(char[] chars, int index, int count) => count;

        /// <inheritdoc/>
        public override int GetBytes(char[] chars, int charIndex, int charCount, byte[] bytes, int byteIndex) => Latin1.GetBytes(chars, charIndex, charCount, bytes, byteIndex);

        /// <inheritdoc/>
        public override int GetCharCount(byte[] bytes, int index, int count) => count;

        /// <inheritdoc/>
        public override int GetChars(byte[] bytes, int byteIndex, int byteCount, char[] chars, int charIndex)
        {
            for (int i = 0; i < byteCount; i++)
                chars[charIndex + i] = bytes[byteIndex + i] switch { (byte)'1' => '\r', (byte)'2' => '\n', (byte)'3' => '\0', byte other => (char)other };
            return byteCount;
        }

        /// <inheritdoc/>
        public override int GetMaxByteCount(int charCount) => charCount;

        /// <inheritdoc/>
        public override int GetMaxCharCount(int byteCount) => byteCount;
    }

    /// <summary>
    /// An app says by a header's name in which encoding its values come, and reads them so; one that it says nothing of is UTF-8, as by itself. What is none of its encoding is 400, and so is a value that has a line's end in it once it is read. The names
    /// that Kestrel knows are asked for as the RFCs write them, whatever the client wrote, and others as they came: each line of a request is asked for once.
    /// </summary>
    /// <param name="server">The server.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(AspNetCoreApp.Servers), MemberType = typeof(AspNetCoreApp))]
    public async Task AHeaderIsReadInTheEncodingThatTheAppNames(string server)
    {
        AspNetCoreApp.RequireHttp3Of(server);
        bool kestrel = server == "kestrel";
        var asked = new ConcurrentQueue<string>();
        await using Served served = await StartAsync(server, options => options.RequestHeaderEncodingSelector = name =>
        {
            asked.Enqueue(name);
            return name.ToLowerInvariant() switch { "cookie" or "x-latin" => Encoding.Latin1, "x-wide" => Encoding.BigEndianUnicode, "x-strict" => s_strict, "x-turned" => new Turncoat(), _ => null };
        }, static context => Say(context, string.Join('|', new[] { "X-Latin", "x-wide", "Cookie", "X-Plain", "x-strict" }.Select(name => string.Join(',', context.Request.Headers[name].ToArray())))), overQuic: true);
        (string, string)[] sent =
        [
            ("x-latin", Octets(Encoding.Latin1, "caf\u00e9")), ("x-latin", Octets(Encoding.Latin1, "\u00fc")), ("x-wide", Octets(Encoding.BigEndianUnicode, "\u6771\u4eac")), ("cookie", Octets(Encoding.Latin1, "a=\u00e9")),
            ("x-plain", Octets(Encoding.UTF8, "\u6771")), ("x-strict", "ascii"), ("user-agent", "test"),
        ];
        const string Read = "200 caf\u00e9,\u00fc|\u6771\u4eac|a=\u00e9|\u6771|ascii";
        // (The pseudo-headers of the later versions, and the Host that is made of one of them, each server asks for in its own way.)
        string[] names = ["Cookie", "User-Agent", "x-latin", "x-latin", "x-plain", "x-strict", "x-wide"];
        string[] Asked()
        {
            string[] all = [.. asked.Where(static name => !name.StartsWith(':') && name != "Host").Order(StringComparer.Ordinal)];
            asked.Clear();
            return all;
        }
        string One(params (string Name, string Value)[] fields) => OverOne(served.Ports[0], $"GET / HTTP/1.1\r\nhost: t\r\n{string.Concat(fields.Select(static field => $"{field.Name}: {field.Value}\r\n"))}\r\n");
        Assert.Equal(Read, One(sent));
        Assert.Contains("Host", asked);
        Assert.Equal(names, Asked());
        // (Kestrel's connection is over once it has refused a request for this: each has one of its own.)
        string Two(params (string, string)[] fields)
        {
            using var client = new H2Connection(served.Ports[1]);
            return OverTwo(client, 1, Request("http", "t", "/", fields));
        }
        Assert.Equal(Read, Two(sent));
        Assert.Equal(names, Asked());
        string Three(params (string, string)[] fields)
        {
            using Http3Visitor client = Http3Visitor.Connect(served.Ports[3]);
            return OverThree(client, Request("https", "t", "/", fields));
        }
        Assert.Equal(Read, Three(sent));
        Assert.Equal(names, Asked());

        // (Over HTTP/1.1 Kestrel looks for a line's end among the octets alone, and hands the app one that the app's own encoding made.)
        foreach ((string, string Value) field in new[] { ("x-plain", "\u00e9"), ("x-strict", "\u00e9"), ("x-turned", "a1b"), ("x-turned", "a2b"), ("x-turned", "a3b") })
            Assert.Equal((field, kestrel && field.Value is "a1b" or "a2b" ? "200 ||||" : "400", kestrel ? "goaway 1" : "400"), (field, One(field), Two(field)));
        Assert.Equal("200 \u00e9||||", One(("x-latin", "\u00e9"), ("x-turned", "456")));
    }

    /// <summary>
    /// An app says by a header's name in which encoding its answer's values go, and may set what it likes under it; any other name takes ASCII alone, as by itself, and a character that could end the line nobody may have. Over every version.
    /// </summary>
    /// <param name="server">The server.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(AspNetCoreApp.Servers), MemberType = typeof(AspNetCoreApp))]
    public async Task AnAnswersHeaderGoesInTheEncodingThatTheAppNames(string server)
    {
        AspNetCoreApp.RequireHttp3Of(server);
        const string Town = "caf\u00e9 \u6771\u4eac", Latin = "caf\u00e9";
        await using Served served = await StartAsync(server, static options => options.ResponseHeaderEncodingSelector = static name => name switch { "X-Latin" => Encoding.Latin1, "X-Town" or "Content-Disposition" => Encoding.UTF8, _ => null }, static context =>
        {
            var refused = new List<string>();
            foreach ((string name, string value) in new[] { ("X-Latin", Latin), ("X-Town", Town), ("X-Other", Latin), ("X-Town", "a\r\nX-Injected: b"), ("X-Latin", "a\u007f"), ("X-Plain", "plain") })
                try
                {
                    context.Response.Headers[name] = value;
                }
                catch (InvalidOperationException e)
                {
                    refused.Add(e.Message);
                }
            context.Response.Headers.ContentDisposition = $"attachment; filename=\"{Town}\"";
            context.Response.Headers.Append("X-Town", "two");
            return Say(context, string.Join('|', refused));
        }, overQuic: true);
        (string, string)[] expected =
        [
            ("content-disposition", $"attachment; filename=\"{Octets(Encoding.UTF8, Town)}\""), ("x-latin", Latin), ("x-plain", "plain"), ("x-town", Octets(Encoding.UTF8, Town)), ("x-town", "two"),
        ];
        const string Refused = "=Invalid non-ASCII or control character in header: 0x00E9|Invalid non-ASCII or control character in header: 0x000D|Invalid non-ASCII or control character in header: 0x007F";
        static (string, string)[] Own(IEnumerable<(string Name, string Value)> fields) =>
            [.. fields.Select(static field => (Name: field.Name.ToLowerInvariant(), field.Value)).Where(static field => field.Name.StartsWith("x-", StringComparison.Ordinal) || field.Name == "content-disposition").OrderBy(static field => field.Name, StringComparer.Ordinal)];

        for (int round = 0; round < 3; round++)     // (the same headers again: what was made of the last answer's must not stand for these unasked)
        {
            using var one = new RawConnection(served.Ports[0]);
            one.Send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
            RawResponse answer = one.ReadResponse();
            Assert.Equal((200, Refused), (answer.Status, answer.Text));
            Assert.Equal(expected, Own(answer.Fields));
            using var two = new H2Connection(served.Ports[1]);
            two.SendRequest(1);
            H2Response second = two.ReadResponse(1);
            Assert.Equal((200, Refused), (second.Status, Encoding.UTF8.GetString(second.Body)));
            Assert.Equal(expected, Own(second.Fields.Select(static field => (field.Name, field.Value))));
            using Http3Visitor visitor = Http3Visitor.Connect(served.Ports[3]);
            H3Answer third = visitor.Ask("GET", "/");
            Assert.Equal((200, Refused), (third.Code, third.Text));
            Assert.Equal(expected, Own(third.Head!.Select(static field => (field.Name, field.Value))));
        }
    }

    /// <summary>What a selector of an app's does that has a fault.</summary>
    /// <returns>Nothing ever.</returns>
    /// <exception cref="InvalidTimeZoneException">Always: of a kind that nothing else throws here.</exception>
    private static Encoding Fails() => throw new InvalidTimeZoneException("the app's own");

    /// <summary>
    /// What an app's selectors may do to the server, they do not: one that throws has its request answered with 500 and the next one served, also where the server lets in no more than one at once, for the failed one is over; a value that its encoding cannot
    /// write, or writes with an octet that no header may have, is a 500 and not in the answer; and the server stops at once behind all of it, for no request is left.
    /// </summary>
    /// <param name="server">The server.</param>
    /// <returns>The test.</returns>
    /// <remarks>Kestrel ends the connection where a selector throws or an encoding does, and sends the octets, a line's end among them.</remarks>
    [Theory]
    [MemberData(nameof(AspNetCoreServerTests.Models), MemberType = typeof(AspNetCoreServerTests))]
    public async Task ASelectorThatFailsHarmsItsRequestAlone(string server)
    {
        Platform.RequireLinuxX64();
        Served served = await StartAsync(server, static options =>
        {
            options.RequestHeaderEncodingSelector = static name => name == "x-throws" ? Fails() : null;
            options.ResponseHeaderEncodingSelector = static name => name switch { "X-Strict" => s_strict, "X-Wide" => Encoding.BigEndianUnicode, "X-Throws" => Fails(), _ => null };
        }, static context =>
        {
            if (context.Request.Query["set"].ToString() is { Length: > 0 } name)
                context.Response.Headers[name] = context.Request.Query["to"].ToString();
            return Say(context, "served");
        }, atOnce: 1);
        using (var one = new RawConnection(served.Ports[0]))
        {
            using var two = new H2Connection(served.Ports[1]);
            int stream = 1;
            for (int round = 0; round < 20; round++)
                foreach ((string path, (string, string)[] fields, int status) in new (string, (string, string)[], int)[]
                {
                    ("/", [], 200), ("/", [("x-throws", "a")], 500), ("/?set=X-Strict&to=ascii", [], 200), ("/?set=X-Strict&to=%C3%A9", [], 500), ("/?set=X-Throws&to=a", [], 500), ("/?set=X-Wide&to=a", [], 500),
                    ("/?set=X-Wide&to=%E0%B4%8A", [], 500),       // (one letter, whose two octets are a CR and an LF)
                })
                {
                    one.Send($"GET {path} HTTP/1.1\r\nHost: t\r\n{string.Concat(fields.Select(static field => $"{field.Item1}: {field.Item2}\r\n"))}\r\n");
                    RawResponse answer = one.ReadResponse();
                    Assert.Equal((path, status, status == 200 ? "=served" : ""), (path, answer.Status, answer.Text));
                    Assert.Equal((path, status == 200 ? "200 served" : "500"), (path, OverTwo(two, stream, Request("http", "t", path, fields))));
                    stream += 2;
                }
        }
        var clock = Stopwatch.StartNew();
        await served.DisposeAsync();                // (which looks for a server that was left allocated, for a request that never ended)
        Assert.True(clock.ElapsedMilliseconds < 4_000, $"the stop took {clock.ElapsedMilliseconds} ms");
    }

    // ---- whose strings -----------------------------------------------------------------------------------------

    /// <summary>
    /// A path, a target and a host that come again on a connection are the same strings again, as most requests of a client say the same, and with DisableStringReuse each request's are new: for an app that keeps them as its keys by their object.
    /// </summary>
    /// <param name="server">The server.</param>
    /// <param name="own">The option.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("kestrel", false)]
    [InlineData("kestrel", true)]
    [InlineData("inlined", false)]
    [InlineData("inlined", true)]
    [InlineData("ring", false)]
    [InlineData("ring", true)]
    public async Task AStringComesAgainUnlessTheAppWantsItsOwn(string server, bool own)
    {
        Platform.RequireLinuxX64();
        string[] last = ["", "", ""];
        await using Served served = await StartAsync(server, options => options.DisableStringReuse = own, context =>
        {
            string[] now = [context.Request.Path.Value!, context.Features.Get<Microsoft.AspNetCore.Http.Features.IHttpRequestFeature>()!.RawTarget, context.Request.Headers.Host.ToString()];
            string said = string.Join(' ', now.Zip(last, static (one, other) => ReferenceEquals(one, other)));
            last = now;
            return Say(context, $"{string.Join(' ', now)} {said}");
        });
        string again = own ? "False False False" : "True True True";
        using var client = new RawConnection(served.Ports[0]);
        // (A target with a query is another each time here, for those that come again are few, and a context that rests keeps none of them.)
        foreach ((string path, string host, string same) in new[] { ("/a/b", "one.example", "False False False"), ("/a/b", "one.example", again), ("/a/b", "one.example", again), ("/d", "two.example", "False False False"), ("/d", "two.example", again) })
        {
            client.Send($"GET {path} HTTP/1.1\r\nHost: {host}\r\n\r\n");
            Assert.Equal($"={path} {path} {host} {same}", client.ReadResponse().Text);
        }
    }
}
