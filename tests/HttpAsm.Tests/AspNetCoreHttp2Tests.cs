using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using HttpAsm.AspNetCore.Kestrel.Interop;
using HttpAsm.AspNetCore.Kestrel.Internal;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Server.Kestrel.Core;

namespace HttpAsm.Tests;

/// <summary>
/// What Kestrel's options say of HTTP/2: how many requests a client may have open on one connection, how far ahead it may send, how large a frame may be, how much HPACK keeps of the heads before, and whether an answer's headers go into that table. The same app on
/// both servers, and the same octets to both, in the clear and over HTTPS; and .NET's own client, to which the numbers are only as good as it finds them.
/// </summary>
/// <remarks>
/// <para>Until 2027-01-01 the server refused to start where an app had changed one of these, and had limits of its own: 256 KiB and 16 MiB where Kestrel lets a client send 768 KiB and 1 MiB ahead.</para>
/// <para>What the library does with each number, at its least and at its most, is <see cref="Http2LimitsTests"/>'s. Run alone, as <see cref="AspNetCoreServerTests"/> is, and for its reason.</para>
/// </remarks>
/// <param name="certificates">The certificate of the endpoint that has HTTPS.</param>
[Collection(nameof(SerialCollection))]
public sealed class AspNetCoreHttp2Tests(AspNetCoreHttp3Tests.Certificates certificates) : IClassFixture<AspNetCoreHttp3Tests.Certificates>
{
    /// <summary>The running test's cancellation.</summary>
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    /// <summary>An app with two endpoints for HTTP/2 alone: in the clear, and over HTTPS.</summary>
    /// <param name="App">The app.</param>
    /// <param name="Clear">The one's port.</param>
    /// <param name="Secure">The other's.</param>
    private sealed record Served(AspNetCoreApp App, int Clear, int Secure) : IAsyncDisposable
    {
        /// <inheritdoc/>
        public ValueTask DisposeAsync() => App.DisposeAsync();
    }

    /// <summary>Starts an app at both.</summary>
    /// <param name="server">The server, as <see cref="AspNetCoreApp.Build"/> has it.</param>
    /// <param name="configure">What the app says of Kestrel's options beside them.</param>
    /// <param name="run">The app.</param>
    /// <returns>It, started.</returns>
    private async Task<Served> StartAsync(string server, Action<KestrelServerOptions> configure, RequestDelegate run)
    {
        AspNetCoreApp app = await AspNetCoreApp.StartAsync(server, builder => builder.WebHost.ConfigureKestrel(options =>
        {
            options.Listen(IPAddress.Loopback, 0, static listen => listen.Protocols = HttpProtocols.Http2);
            options.Listen(IPAddress.Loopback, 0, listen => listen.UseHttps(certificates.All.Own).Protocols = HttpProtocols.Http2);
            configure(options);
        }), app => app.Run(run));
        int[] ports = [.. app.Addresses.Select(static address => new Uri(address).Port)];
        return new Served(app, ports[0], ports[1]);
    }

    /// <summary>Answers with a text.</summary>
    /// <param name="context">The request.</param>
    /// <param name="text">The text.</param>
    /// <returns>The writing.</returns>
    private static Task Say(HttpContext context, string text)
    {
        byte[] octets = Encoding.UTF8.GetBytes(text);
        context.Response.ContentLength = octets.Length;
        return context.Response.Body.WriteAsync(octets, 0, octets.Length, Ct);
    }

    /// <summary>A content in few letters: its octets, and the beginning of their SHA-256.</summary>
    /// <param name="content">The content.</param>
    /// <returns>"12 0123ABCD".</returns>
    private static string Said(byte[] content) => $"{content.Length} {Convert.ToHexString(SHA256.HashData(content))[..8]}";

    /// <summary>An app that says what it was sent.</summary>
    /// <param name="context">The request.</param>
    /// <returns>The answer.</returns>
    private static async Task SayWhatCame(HttpContext context)
    {
        using var content = new MemoryStream();
        await context.Request.Body.CopyToAsync(content, Ct);
        await Say(context, Said(content.ToArray()));
    }

    /// <summary>.NET's own client, over HTTP/2 alone, which counts its connections.</summary>
    /// <param name="connections">Counts them.</param>
    /// <returns>The client.</returns>
    private static HttpClient Client(StrongBoxOfInt connections) => new(new SocketsHttpHandler
    {
        EnableMultipleHttp2Connections = false, UseProxy = false,
        ConnectCallback = async (context, token) =>
        {
            Interlocked.Increment(ref connections.Value);
            var socket = new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
            try
            {
                await socket.ConnectAsync(context.DnsEndPoint, token);
                return new NetworkStream(socket, ownsSocket: true);
            }
            catch
            {
                socket.Dispose();
                throw;
            }
        },
    })
    {
        DefaultRequestVersion = HttpVersion.Version20, DefaultVersionPolicy = HttpVersionPolicy.RequestVersionExact, Timeout = TimeSpan.FromSeconds(60),
    };

    /// <summary>A number that a callback and a test share.</summary>
    private sealed class StrongBoxOfInt
    {
        /// <summary>The number.</summary>
        public int Value;
    }

    // ---- what the server says of itself ----------------------------------------------------------------------

    /// <summary>What an app may say of a connection: nothing, the least of each, the most, and something else for each.</summary>
    public static TheoryData<string, string> Numbers
    {
        get
        {
            var rows = new TheoryData<string, string>();
            foreach (string server in new[] { "kestrel", "inlined", "ring" })
                foreach (string numbers in new[] { "its own", "the least", "the most", "others" })
                    rows.Add(server, numbers);
            return rows;
        }
    }

    /// <summary>
    /// A connection begins with the numbers that the app gave, Kestrel's own where it gave none: whoever moves an app over finds its clients told the same. A setting that is not sent stands for HTTP/2's own number, so what holds is compared and not
    /// what is written.
    /// </summary>
    /// <param name="server">The server.</param>
    /// <param name="numbers">Which numbers.</param>
    /// <returns>The test.</returns>
    /// <remarks>Kestrel says as well that it takes WebSockets over HTTP/2 (SETTINGS_ENABLE_CONNECT_PROTOCOL, 8), which this server does not yet.</remarks>
    [Theory]
    [MemberData(nameof(Numbers))]
    public async Task AConnectionBeginsWithTheAppsNumbers(string server, string numbers)
    {
        Platform.RequireLinuxX64();
        (int streams, int ahead, int aheadOnAll, int frame, int table) = numbers switch
        {
            "its own" => (100, 768 * 1_024, 1_024 * 1_024, 16_384, 4_096),
            "the least" => (1, 65_535, 65_535, 16_384, 0),
            "the most" => (int.MaxValue, int.MaxValue, int.MaxValue, 16_777_215, 16_777_216),
            _ => (250, 100_000, 3_000_000, 50_000, 100),
        };
        await using Served served = await StartAsync(server, options =>
        {
            if (numbers == "its own")
                return;
            Http2Limits limits = options.Limits.Http2;
            (limits.MaxStreamsPerConnection, limits.InitialStreamWindowSize, limits.InitialConnectionWindowSize, limits.MaxFrameSize, limits.HeaderTableSize) = (streams, ahead, aheadOnAll, frame, table);
        }, static context => Say(context, "served"));
        // By their numbers in RFC 9113 6.5.2; the last is the head's limit, MaxRequestHeadersTotalSize.
        var expected = new SortedDictionary<int, uint> { [1] = (uint)table, [3] = (uint)streams, [4] = (uint)ahead, [5] = (uint)frame, [6] = 32_768 };
        using (var client = new H2Connection(served.Clear, handshake: false))
        {
            client.SendRaw(H2Connection.Preface);
            client.SendSettings();
            H2Frame first = client.ReadFrame()!;
            Assert.Equal((H2Connection.Settings, 0), (first.Type, first.Flags));
            Assert.Equal(expected, InForce(first.Payload.Chunk(6).Select(static one => KeyValuePair.Create((int)BinaryPrimitives.ReadUInt16BigEndian(one), BinaryPrimitives.ReadUInt32BigEndian(one.AsSpan(2))))));
            long raised = 0;
            while (client.ReadFrame() is { } next && next.Type != H2Connection.Settings)
                raised += next.Type == H2Connection.WindowUpdate && next.Stream == 0 ? BinaryPrimitives.ReadUInt32BigEndian(next.Payload) : 0;
            Assert.Equal(aheadOnAll, 65_535 + raised);
            client.SendFrame(H2Connection.Settings, H2Connection.Ack, 0, []);
            client.UseTable(Math.Min((uint)table, 4_096));
            client.SendRequest(1);
            Assert.Equal("served", Encoding.UTF8.GetString(client.ReadResponse(1).Body));
        }
        using TlsVisitor visitor = TlsVisitor.Connect(served.Secure);
        H2Connection secure = visitor.Http2();
        Assert.Equal(expected, InForce(secure.ServerSettings));
        secure.UseTable(Math.Min((uint)table, 4_096));
        secure.SendRequest(1);
        Assert.Equal("served", Encoding.UTF8.GetString(secure.ReadResponse(1).Body));

        // Every setting by its number, HTTP/2's own where the server did not name it, but for the one that says something about WebSockets.
        static SortedDictionary<int, uint> InForce(IEnumerable<KeyValuePair<int, uint>> said)
        {
            var all = new SortedDictionary<int, uint> { [1] = 4_096, [3] = uint.MaxValue, [4] = 65_535, [5] = 16_384, [6] = uint.MaxValue };
            foreach ((int number, uint value) in said)
                all[number] = value;
            all.Remove(8);
            return all;
        }
    }

    /// <summary>What the library is told: each of Kestrel's numbers as it is, also where the library's default is another, and no table by the word for it.</summary>
    [Fact]
    public void TheLibraryIsToldAllOfIt()
    {
        var options = new KestrelServerOptions();
        HttpAsmH2Limits own = NativeServer.LimitsOfHttp2(options);
        Assert.Equal((100u, 786_432u, 1_048_576u, 16_384u, 4_096u, H2Limits.PingIsActivity, 0u, 0u), (own.MaxStreams, own.StreamWindow, own.ConnectionWindow, own.MaxFrame, own.Table, own.Flags, own.PingDelayMs, own.PingTimeoutMs));
        options.AllowResponseHeaderCompression = false;
        options.Limits.Http2.HeaderTableSize = 0;
        HttpAsmH2Limits none = NativeServer.LimitsOfHttp2(options);
        Assert.Equal((H2Limits.NoTable, H2Limits.PlainFields | H2Limits.PingIsActivity), (none.Table, none.Flags));
    }

    // ---- how many requests at once ---------------------------------------------------------------------------

    /// <summary>A client has as many requests in the app at once as MaxStreamsPerConnection says, on one connection, and one more is refused, unprocessed (REFUSED_STREAM); once they are answered there is room again. Each gets its own answer.</summary>
    /// <param name="server">The server.</param>
    /// <param name="most">The limit.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("kestrel", 1)]
    [InlineData("kestrel", 100)]
    [InlineData("kestrel", 700)]
    [InlineData("inlined", 1)]
    [InlineData("inlined", 100)]
    [InlineData("inlined", 700)]
    [InlineData("ring", 1)]
    [InlineData("ring", 700)]
    [InlineData("ringpool", 700)]
    public async Task SoManyRequestsAtOnceAndNoMore(string server, int most)
    {
        Platform.RequireLinuxX64();
        int inside = 0;
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        await using Served served = await StartAsync(server, options => options.Limits.Http2.MaxStreamsPerConnection = most, async context =>
        {
            Interlocked.Increment(ref inside);
            await release.Task;
            await Say(context, context.Request.Path);
        });
        using var client = new H2Connection(served.Clear);
        int stream = -1;
        for (int i = 0; i < most; i++)
            client.SendRequest(stream += 2, path: $"/{stream}");
        try
        {
            Assert.True(SpinWait.SpinUntil(() => Volatile.Read(ref inside) == most, 20_000), $"{inside} of {most} came");
            client.SendRequest(stream + 2, path: "/one-too-many");
            Assert.Equal(H2Connection.RefusedStream, client.ExpectReset(stream + 2));
        }
        finally
        {
            release.SetResult();
        }
        for (int i = 1; i <= stream; i += 2)
            Assert.Equal($"/{i}", Encoding.UTF8.GetString(client.ReadResponse(i).Body));
        client.SendRequest(stream + 4, path: "/again");
        Assert.Equal("/again", Encoding.UTF8.GetString(client.ReadResponse(stream + 4).Body));
        Assert.Equal(most + 1, inside);
    }

    /// <summary>.NET's own client goes by the same number: it has as many requests open on one connection, and the rest wait for these. All of them are in the app at once, or the app would answer none.</summary>
    /// <param name="server">The server.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(AspNetCoreApp.Servers), MemberType = typeof(AspNetCoreApp))]
    public async Task HttpClientHasAsManyOnOneConnection(string server)
    {
        Platform.RequireLinuxX64();
        const int Most = 400;
        int inside = 0;
        var all = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        await using Served served = await StartAsync(server, static options => options.Limits.Http2.MaxStreamsPerConnection = Most, async context =>
        {
            if (Interlocked.Increment(ref inside) == Most)
                all.SetResult();
            await all.Task.WaitAsync(TimeSpan.FromSeconds(30), Ct);
            await Say(context, context.Request.Path);
        });
        var connections = new StrongBoxOfInt();
        using HttpClient client = Client(connections);
        string[] paths = [.. Enumerable.Range(0, 2 * Most).Select(static i => $"/{i}")];
        // (Before it has the server's SETTINGS the client has a hundred at the most: a first request brings them.)
        string[] answers = await Task.WhenAll(paths.Select(path => client.GetStringAsync($"http://127.0.0.1:{served.Clear}{path}", Ct)));
        Assert.Equal(paths, answers);
        Assert.Equal(1, connections.Value);
    }

    // ---- how far ahead, and how large a frame ----------------------------------------------------------------

    /// <summary>.NET's own client uploads through any window, one content and several at once on one connection: it stops where it may send no more, and is told to go on.</summary>
    /// <param name="server">The server.</param>
    /// <param name="ahead">InitialStreamWindowSize; 0: Kestrel's own.</param>
    /// <param name="aheadOnAll">InitialConnectionWindowSize.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("kestrel", 65_535, 65_535)]
    [InlineData("inlined", 65_535, 65_535)]
    [InlineData("ring", 65_535, 65_535)]
    [InlineData("inlined", 0, 0)]
    [InlineData("inlined", 3_000_000, 65_535)]
    [InlineData("inlined", 65_535, int.MaxValue)]
    [InlineData("kestrel", int.MaxValue, int.MaxValue)]
    [InlineData("inlined", int.MaxValue, int.MaxValue)]
    public async Task AnUploadGoesThroughWhateverTheWindows(string server, int ahead, int aheadOnAll)
    {
        Platform.RequireLinuxX64();
        await using Served served = await StartAsync(server, options =>
        {
            if (ahead != 0)
                (options.Limits.Http2.InitialStreamWindowSize, options.Limits.Http2.InitialConnectionWindowSize) = (ahead, aheadOnAll);
        }, SayWhatCame);
        var connections = new StrongBoxOfInt();
        using HttpClient client = Client(connections);
        foreach (int uploads in new[] { 1, 6 })
        {
            byte[][] contents = [.. Enumerable.Range(0, uploads).Select(static i => RandomNumberGenerator.GetBytes(1_500_000 + i))];
            string[] answers = await Task.WhenAll(contents.Select(async content =>
            {
                using HttpResponseMessage answer = await client.PostAsync($"http://127.0.0.1:{served.Clear}/", new ByteArrayContent(content), Ct);
                return await answer.Content.ReadAsStringAsync(Ct);
            }));
            Assert.Equal(contents.Select(Said), answers);
        }
        Assert.Equal(1, connections.Value);
    }

    /// <summary>A client that sends an octet more than InitialStreamWindowSize lets it on a stream loses the stream, and one that does on the connection, past InitialConnectionWindowSize, loses that (FLOW_CONTROL_ERROR); just so many it may.</summary>
    /// <param name="server">The server.</param>
    /// <param name="ahead">A stream's window.</param>
    /// <param name="aheadOnAll">The connection's.</param>
    /// <returns>The test.</returns>
    /// <remarks>On Kestrel it loses the connection in either case, and every other request on it. RFC 9113 6.9.1 leaves a server the choice.</remarks>
    [Theory]
    [InlineData("kestrel", 100_000, 1_000_000)]
    [InlineData("kestrel", 1_000_000, 100_000)]
    [InlineData("inlined", 100_000, 1_000_000)]
    [InlineData("inlined", 1_000_000, 100_000)]
    [InlineData("ring", 100_000, 1_000_000)]
    public async Task NobodySendsFurtherAhead(string server, int ahead, int aheadOnAll)
    {
        Platform.RequireLinuxX64();
        await using Served served = await StartAsync(server, options => (options.Limits.Http2.MaxFrameSize, options.Limits.Http2.InitialStreamWindowSize, options.Limits.Http2.InitialConnectionWindowSize) = (500_000, ahead, aheadOnAll), SayWhatCame);
        byte[] octets = RandomNumberGenerator.GetBytes(Math.Min(ahead, aheadOnAll) + 1);
        using (var client = new H2Connection(served.Clear))
        {
            client.SendRequest(1, endStream: false, method: "POST");
            client.SendFrame(H2Connection.Data, H2Connection.EndStream, 1, octets.AsSpan(1));
            Assert.Equal(Said(octets[1..]), Encoding.UTF8.GetString(client.ReadResponse(1).Body));
        }
        using var other = new H2Connection(served.Clear);
        other.SendRequest(1, endStream: false, method: "POST");
        other.SendFrame(H2Connection.Data, H2Connection.EndStream, 1, octets);
        if (aheadOnAll < ahead || server == "kestrel")
        {
            Assert.Equal(H2Connection.FlowControlError, other.ExpectGoAway());
            return;
        }
        Assert.Equal(H2Connection.FlowControlError, other.ExpectReset(1));
        other.SendRequest(3);
        Assert.Equal(Said([]), Encoding.UTF8.GetString(other.ReadResponse(3).Body));
    }

    /// <summary>A content's frame may have as many octets as MaxFrameSize says, and with one more it ends the connection (FRAME_SIZE_ERROR); also over HTTPS, where a frame has several records. (Above 16,777,215 a frame cannot say what it has.)</summary>
    /// <param name="server">The server.</param>
    /// <param name="most">The limit.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("kestrel", 16_384)]
    [InlineData("kestrel", 60_000)]
    [InlineData("kestrel", 500_000)]
    [InlineData("inlined", 16_384)]
    [InlineData("inlined", 60_000)]
    [InlineData("inlined", 500_000)]
    [InlineData("inlined", 16_777_215)]
    [InlineData("ring", 500_000)]
    public async Task AFrameMayHaveSoMuch(string server, int most)
    {
        Platform.RequireLinuxX64();
        await using Served served = await StartAsync(server, options => (options.Limits.Http2.MaxFrameSize, options.Limits.Http2.InitialStreamWindowSize, options.Limits.Http2.InitialConnectionWindowSize) = (most, int.MaxValue, int.MaxValue), SayWhatCame);
        byte[] octets = RandomNumberGenerator.GetBytes(most + 1);
        foreach (bool secure in new[] { false, true })
        {
            using (H2Connection client = Connect(secure))
            {
                client.SendRequest(1, endStream: false, method: "POST");
                client.SendFrame(H2Connection.Data, H2Connection.EndStream, 1, octets.AsSpan(1));
                Assert.Equal(Said(octets[1..]), Encoding.UTF8.GetString(client.ReadResponse(1).Body));
            }
            if (most == 16_777_215)
                continue;
            using H2Connection other = Connect(secure);
            other.SendRequest(1, endStream: false, method: "POST");
            if (server == "kestrel")
            {
                // (Both servers judge by the frame's first nine octets. Kestrel then hangs up with the rest unread, for which its kernel resets the connection, and a reset may overtake the goodbye: on CI's runners it did now and then. So the rest stays here.)
                other.SendRaw([(byte)(octets.Length >> 16), (byte)(octets.Length >> 8), (byte)octets.Length, H2Connection.Data, H2Connection.EndStream, 0, 0, 0, 1]);
            }
            else
            {
                try
                {
                    other.SendFrame(H2Connection.Data, H2Connection.EndStream, 1, octets);
                }
                catch (Exception e) when (e is IOException or SocketException)
                {
                    // (The server hangs up while the rest is on its way.)
                }
            }
            Assert.Equal(H2Connection.FrameSizeError, other.ExpectGoAway());
        }

        H2Connection Connect(bool secure) => secure ? TlsVisitor.Connect(served.Secure).Http2() : new H2Connection(served.Clear);
    }

    // ---- HPACK's table ---------------------------------------------------------------------------------------

    /// <summary>
    /// A client keeps as much of its heads before as HeaderTableSize says, and names it again: what the app reads is what was meant, also where an entry has left the table and come back. A client that says more than that ends the connection (COMPRESSION_ERROR).
    /// And .NET's own client, which keeps nothing and says nothing of a smaller table, is served whatever its size.
    /// </summary>
    /// <param name="server">The server.</param>
    /// <param name="table">The limit.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("kestrel", 0)]
    [InlineData("kestrel", 100)]
    [InlineData("kestrel", 4_096)]
    [InlineData("kestrel", 65_536)]
    [InlineData("inlined", 0)]
    [InlineData("inlined", 100)]
    [InlineData("inlined", 4_096)]
    [InlineData("inlined", 65_536)]
    [InlineData("inlined", 16_777_216)]
    [InlineData("ring", 100)]
    public async Task AClientsTableMayHaveSoMuch(string server, int table)
    {
        Platform.RequireLinuxX64();
        await using Served served = await StartAsync(server, options => options.Limits.Http2.HeaderTableSize = table,
            static context => Say(context, $"{context.Request.Path}{string.Concat(context.Request.Headers.Where(static header => header.Key.StartsWith("x-")).OrderBy(static header => header.Key, StringComparer.Ordinal).Select(static header => $";{header.Key}={header.Value}"))}"));
        using (var client = new H2Connection(served.Clear))
        {
            client.UseTable((uint)table, all: true);
            var random = new Random(table);
            for (int i = 0; i < 150; i++)
            {
                (string, string)[] fields = [.. Enumerable.Range(0, 5).Where(_ => random.Next(2) == 0).Select(name => ($"x-{name}", new string((char)('a' + random.Next(5)), 1 << random.Next(7))))];
                string path = $"/{random.Next(20)}";
                client.SendRequest(2 * i + 1, path: path, extra: fields);
                Assert.Equal(path + string.Concat(fields.Select(static field => $";{field.Item1}={field.Item2}")), Encoding.UTF8.GetString(client.ReadResponse(2 * i + 1).Body));
            }
        }
        if (table != 16_777_216)                // (the most that the tests' own table can have)
        {
            using var client = new H2Connection(served.Clear);
            client.UseTable((uint)table + 1);
            client.SendRequest(1);
            Assert.Equal(H2Connection.CompressionError, client.ExpectGoAway());
        }
        var connections = new StrongBoxOfInt();
        using HttpClient theirs = Client(connections);
        for (int i = 0; i < 30; i++)
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, $"http://127.0.0.1:{served.Clear}/{i}") { Version = HttpVersion.Version20, VersionPolicy = HttpVersionPolicy.RequestVersionExact };
            request.Headers.Add("x-again", new string('v', 60));
            using HttpResponseMessage answer = await theirs.SendAsync(request, Ct);
            Assert.Equal($"/{i};x-again={new string('v', 60)}", await answer.Content.ReadAsStringAsync(Ct));
        }
        Assert.Equal(1, connections.Value);
    }

    /// <summary>
    /// With AllowResponseHeaderCompression an answer names what the one before had; without it each has its headers written out, letter by letter, so that its length tells nobody whether a secret in it was guessed.
    /// </summary>
    /// <param name="server">The server.</param>
    /// <param name="compressed">The option.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("kestrel", true)]
    [InlineData("kestrel", false)]
    [InlineData("inlined", true)]
    [InlineData("inlined", false)]
    [InlineData("ring", false)]
    public async Task AnAnswersHeadersAreWrittenOutWhereTheAppWantsNoTable(string server, bool compressed)
    {
        Platform.RequireLinuxX64();
        const string Value = "a value that comes with every answer";
        await using Served served = await StartAsync(server, options => options.AllowResponseHeaderCompression = compressed, static context =>
        {
            context.Response.Headers["x-own"] = Value;
            return Say(context, "served");
        });
        using var client = new H2Connection(served.Clear);
        byte[][] heads = [.. Enumerable.Range(0, 5).Select(i =>
        {
            client.SendRequest(2 * i + 1);
            H2Frame head = client.Expect(H2Connection.Headers, 2 * i + 1);
            Assert.Equal(Value, client.Decoded[2 * i + 1].Single(static field => field.Name == "x-own").Value);
            return head.Payload;
        })];
        // (The first of them may say besides that there is no table.)
        if (compressed)
            Assert.All(heads.Skip(2), head => Assert.True(head.Length < heads[0].Length / 2, $"{heads[0].Length} octets, and then {head.Length}"));
        else
            Assert.All(heads.Skip(1), head => Assert.InRange(heads[0].Length - head.Length, 0, 1));
        Assert.All(heads.Skip(2), head => Assert.Equal(!compressed, Encoding.Latin1.GetString(head).Contains(Value, StringComparison.Ordinal)));
        Assert.Equal(!compressed, client.DecoderSize == 0);
    }
}
