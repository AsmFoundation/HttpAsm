using System.Net;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// A server that speaks one version of HTTP alone (2026-12-31): with HTTPASM_SERVER_HTTP1_ONLY or HTTPASM_SERVER_HTTP2_ONLY in the clear, and over TLS by a configuration whose protocols leave HTTP/1.1 out. A client that
/// comes with the other version is told so, in Kestrel's own octets, and its connection ends; no handler ever sees it. The version that is served is served as ever.
/// </summary>
public sealed class OneVersionTests
{
    /// <summary>What an HTTP/2 client gets of a server that speaks HTTP/1.1 alone: a GOAWAY frame of the connection, no stream processed, HTTP_1_1_REQUIRED (0xd).</summary>
    private static readonly byte[] GoAway = [0, 0, 8, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 13];

    /// <summary>What a client that speaks neither gets there: likewise, with PROTOCOL_ERROR.</summary>
    private static readonly byte[] Neither = [0, 0, 8, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];

    /// <summary>What an HTTP/1.x client gets of a server that speaks HTTP/2 alone.</summary>
    private const string Refusal = "HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Type: text/plain\r\nContent-Length: 56\r\n\r\nAn HTTP/1.x request was sent to an HTTP/2 only endpoint.";

    /// <summary>-EINVAL, what create says of options that contradict each other.</summary>
    private const int Einval = -22;

    /// <summary>127.0.0.1 in network byte order.</summary>
    private const uint Loopback = 0x0100007F;

    /// <summary>The protocols that an HTTP/2 client offers.</summary>
    private static readonly string[] Http2 = ["h2"];

    /// <summary>The protocols that an HTTP/1.1 client offers.</summary>
    private static readonly string[] Http11 = ["http/1.1"];

    /// <summary>The protocols of a server that speaks both.</summary>
    private static readonly string[] Both = ["h2", "http/1.1"];

    /// <summary>A server whose handler answers "served" and counts.</summary>
    /// <param name="flags">Its flags.</param>
    /// <param name="served">Counts the requests that reached the handler.</param>
    /// <param name="idleMs">The idle timeout (0: the default).</param>
    /// <returns>The server.</returns>
    private static TestServer Server(ushort flags, Counter served, uint idleMs = 0) => new(x =>
    {
        served.Add();
        x.Respond(200, "served");
    }, workers: 1, idleMs: idleMs, flags: flags);

    /// <summary>Sends octets, and reads everything that comes until the server ends the connection.</summary>
    /// <param name="port">The server's port.</param>
    /// <param name="octets">What is sent.</param>
    /// <param name="pieces">Whether each octet is sent by itself.</param>
    /// <returns>What came, up to the end; the test fails where the server does not end the connection.</returns>
    private static byte[] Said(int port, ReadOnlySpan<byte> octets, bool pieces)
    {
        using var client = new RawConnection(port);
        if (!pieces)
        {
            client.Send(octets);
        }
        else
        {
            for (int i = 0; i < octets.Length; i++)
            {
                client.Send(octets.Slice(i, 1));
            }
        }
        byte[] said = client.ReadSlowly(int.MaxValue, 65536, 0);
        Assert.True(client.ServerClosed(), "the server left the connection open");
        return said;
    }

    /// <summary>A server that speaks HTTP/1.1 alone answers HTTP/2's preface with a GOAWAY that says HTTP_1_1_REQUIRED, and ends the connection: once the preface is whole, whether its end is right or not.</summary>
    /// <param name="what">What the client sends.</param>
    /// <param name="pieces">Whether each octet comes by itself.</param>
    [Theory]
    [InlineData("a client's first flight", false)]
    [InlineData("the preface", false)]
    [InlineData("the preface", true)]
    [InlineData("a preface with a wrong end", false)]
    public void AnHttp2ClientIsToldToUseHttp11(string what, bool pieces)
    {
        Platform.RequireLinuxX64();
        var served = new Counter();
        using TestServer server = Server(ServerIo.Http1Only, served);
        byte[] octets = what switch
        {
            // (With its SETTINGS and a whole request behind the preface, which must not be taken for one.)
            "a client's first flight" => [.. H2Connection.Preface, 0, 0, 0, 4, 0, 0, 0, 0, 0, .. "GET / HTTP/1.1\r\nHost: t\r\n\r\n"u8],
            "the preface" => H2Connection.Preface,
            _ => [.. "PRI * HTTP/2.0\r\n\r\nXX\r\n\r\n"u8],
        };

        Assert.Equal(GoAway, Said(server.Port, octets, pieces));

        Assert.Equal(0, served.Count);
    }

    /// <summary>
    /// The same with .NET's own client on the other end, which reads both answers as they are meant: HTTP/2 against HTTP/1.1 alone fails with the error code HTTP_1_1_REQUIRED, HTTP/1.1 against HTTP/2 alone gets the
    /// 400 and its text.
    /// </summary>
    /// <remarks>.NET's pool may find its new connection closed before it has handed it to the request, and then says only that the server did not complete the handshake, not why: once in some thirty runs beside busy
    /// loops (2026-12-31). The server said the same as ever, so the client is asked anew.</remarks>
    /// <returns>The test.</returns>
    [Fact]
    public async Task DotNetsClientUnderstandsBothAnswers()
    {
        Platform.RequireLinuxX64();
        CancellationToken ct = TestContext.Current.CancellationToken;
        var served = new Counter();
        using TestServer one = Server(ServerIo.Http1Only, served), two = Server(ServerIo.Http2Only, served);
        using var http = new HttpClient();

        Exception? refused = null, cause = null;
        for (int attempt = 0; attempt < 20 && cause is null; attempt++)
        {
            // (Exactly that version, or the client would go on in HTTP/1.1 without a word: it takes HTTP/2 in the clear for no version to begin with.)
            cause = refused = await Assert.ThrowsAsync<HttpRequestException>(async () =>
            {
                using var request = new HttpRequestMessage(HttpMethod.Get, one.Address) { Version = HttpVersion.Version20, VersionPolicy = HttpVersionPolicy.RequestVersionExact };
                using HttpResponseMessage response = await http.SendAsync(request, ct);
            });
            while (cause is not (null or HttpProtocolException))
            {
                cause = cause.InnerException;
            }
        }

        Assert.True(cause is HttpProtocolException { ErrorCode: 13 }, refused?.ToString());
        using var old = new HttpRequestMessage(HttpMethod.Get, two.Address) { Version = HttpVersion.Version11, VersionPolicy = HttpVersionPolicy.RequestVersionExact };
        using HttpResponseMessage answer = await http.SendAsync(old, ct);
        Assert.Equal((HttpStatusCode.BadRequest, "An HTTP/1.x request was sent to an HTTP/2 only endpoint."), (answer.StatusCode, await answer.Content.ReadAsStringAsync(ct)));
        Assert.Equal(0, served.Count);
    }

    /// <summary>
    /// A server that speaks HTTP/2 alone answers an HTTP/1.x request with a 400 that says so, as soon as its first line is whole, and ends the connection: a line that begins as HTTP/2's preface does as well, and the
    /// shortest that is taken for one, whose method and target are one character.
    /// </summary>
    /// <param name="line">The request's first line, or the request.</param>
    /// <param name="pieces">Whether each octet comes by itself.</param>
    [Theory]
    [InlineData("GET / HTTP/1.1\r\nHost: t\r\n\r\n", false)]
    [InlineData("GET / HTTP/1.1\r\nHost: t\r\n\r\nGET / HTTP/1.1\r\nHost: t\r\n\r\n", false)]
    [InlineData("GET / HTTP/1.1\r\n", true)]
    [InlineData("GET / HTTP/1.0\r\n", false)]
    [InlineData("PRI * HTTP/1.1\r\n", true)]
    [InlineData("X HTTP/1.1\r\n", false)]
    public void AnHttp1ClientIsToldThatHttp2IsSpoken(string line, bool pieces)
    {
        Platform.RequireLinuxX64();
        var served = new Counter();
        using TestServer server = Server(ServerIo.Http2Only, served);

        Assert.Equal(Refusal, Encoding.Latin1.GetString(Said(server.Port, Encoding.Latin1.GetBytes(line), pieces)));

        Assert.Equal(0, served.Count);
    }

    /// <summary>
    /// A server that speaks HTTP/2 alone answers what is neither HTTP/2's preface nor an HTTP/1.x request as an invalid preface: a GOAWAY that says PROTOCOL_ERROR, and the connection ends. So it goes for HTTP/0.9's line, for other
    /// versions and the version's name in small letters, for a line that ends in an LF without its CR or has something between the version and its end, for the version with nothing before it, for a line behind an empty
    /// one, for a preface with a wrong end, and for the beginning of TLS.
    /// </summary>
    /// <param name="octets">What the client sends.</param>
    [Theory]
    [InlineData("\n")]
    [InlineData("GET /\r\n")]
    [InlineData("GET / HTTP/2.0\r\n")]
    [InlineData("GET / HTTP/1.2\r\n")]
    [InlineData("GET / HTTP/0.1\r\n")]
    [InlineData("GET / http/1.1\r\n")]
    [InlineData("GET / HTTP/1.1\n")]
    [InlineData("GET / HTTP/1.1 \r\n")]
    [InlineData("GET / HTTP/1.1 \n")]
    [InlineData("HTTP/1.1\r\n")]
    [InlineData(" HTTP/1.1\r\n")]
    [InlineData("\r\nGET / HTTP/1.1\r\n")]
    [InlineData("PRI * HTTP/2.0\r\n\r\nXX\r\n\r\n")]
    [InlineData("\u0016\u0003\u0001\u0000\u0005\u0001\u0000\u0000\u0001\n")]
    public void WhatIsNeitherIsAnInvalidPreface(string octets)
    {
        Platform.RequireLinuxX64();
        var served = new Counter();
        using TestServer server = Server(ServerIo.Http2Only, served);

        Assert.Equal(Neither, Said(server.Port, Encoding.Latin1.GetBytes(octets), pieces: false));

        Assert.Equal(0, served.Count);
    }

    /// <summary>A first line may be as long as 8,192 octets, its end among them: a longer one has none that counts, and is an invalid preface, whether an end comes one octet later or never.</summary>
    /// <param name="length">The line's octets, CR LF among them.</param>
    /// <param name="said">Whether the client is told that HTTP/2 is spoken.</param>
    [Theory]
    [InlineData(8192, true)]
    [InlineData(8193, false)]
    [InlineData(20_000, false)]
    public void AFirstLineHasItsLimit(int length, bool said)
    {
        Platform.RequireLinuxX64();
        var served = new Counter();
        using TestServer server = Server(ServerIo.Http2Only, served);
        string line = $"GET /{new string('t', length - 16)} HTTP/1.1\r\n";
        Assert.Equal(length, line.Length);

        Assert.Equal(said ? Refusal : Encoding.Latin1.GetString(Neither), Encoding.Latin1.GetString(Said(server.Port, Encoding.Latin1.GetBytes(line), pieces: false)));

        Assert.Equal(0, served.Count);
    }

    /// <summary>One octet short of the limit a line without an end is waited for, since the next octet may be one; with that octet the wait is over, whichever it is.</summary>
    /// <param name="last">The octet.</param>
    /// <param name="said">Whether the client is told.</param>
    [Theory]
    [InlineData("\n", true)]
    [InlineData("t", false)]
    public void TheLimitsLastOctetDecides(string last, bool said)
    {
        Platform.RequireLinuxX64();
        using TestServer server = Server(ServerIo.Http2Only, new Counter());
        using var client = new RawConnection(server.Port);

        client.Send($"GET /{new string('t', 8176)} HTTP/1.1\r");

        Assert.True(client.QuietFor(200), "the server did not wait for the line's end");
        client.Send(last);
        Assert.Equal(said ? Refusal : Encoding.Latin1.GetString(Neither), Encoding.Latin1.GetString(client.ReadSlowly(int.MaxValue, 65536, 0)));
        Assert.True(client.ServerClosed());
    }

    /// <summary>The version that a server speaks is served as ever: several requests a connection, in pieces, and beside clients that were sent away.</summary>
    /// <param name="flags">The server's flags.</param>
    [Theory]
    [InlineData(ServerIo.Http1Only)]
    [InlineData(ServerIo.Http2Only)]
    [InlineData((ushort)0)]
    public void TheVersionThatIsSpokenIsServed(ushort flags)
    {
        Platform.RequireLinuxX64();
        var served = new Counter();
        using TestServer server = Server(flags, served);
        int expected = 0;
        for (int round = 0; round < 3; round++)
        {
            if (flags != ServerIo.Http2Only)
            {
                using var client = new RawConnection(server.Port);
                foreach (byte octet in "PUT / HTTP/1.1\r\nHost: t\r\nContent-Length: 0\r\n\r\n"u8)     // (it begins with the letter that HTTP/2's preface begins with)
                {
                    client.Send([octet]);
                }
                Assert.Equal("served", client.ReadResponse().Text);
                client.Send("GET / HTTP/1.1\r\nHost: t\r\n\r\nGET / HTTP/1.0\r\n\r\n");
                Assert.Equal("served", client.ReadResponse().Text);
                Assert.Equal("served", client.ReadResponse().Text);
                expected += 3;
            }
            else
            {
                Assert.Equal(Refusal, Encoding.Latin1.GetString(Said(server.Port, "GET / HTTP/1.1\r\n"u8, pieces: false)));
            }
            if (flags != ServerIo.Http1Only)
            {
                using var client = new H2Connection(server.Port);
                for (int stream = 1; stream <= 5; stream += 2)
                {
                    client.SendRequest(stream);
                    Assert.Equal(200, client.ReadResponse(stream).Status);
                }
                expected += 3;
            }
            else
            {
                Assert.Equal(GoAway, Said(server.Port, H2Connection.Preface, pieces: false));
            }
        }
        Assert.Equal(expected, served.Count);
    }

    /// <summary>A request that names another version gets a 505 whose text names what the server speaks: HTTP/1.1 alone where that is all.</summary>
    /// <param name="flags">The server's flags.</param>
    /// <param name="text">The text.</param>
    [Theory]
    [InlineData(ServerIo.Http1Only, "HTTP Version Not Supported: this server speaks HTTP/1.1\n")]
    [InlineData((ushort)0, "HTTP Version Not Supported: this server speaks HTTP/1.1, and HTTP/2 with prior knowledge\n")]
    [Requirement("RFC9110-15.6.6-1")]
    public void ARefusedVersionIsToldWhatIsSpoken(ushort flags, string text)
    {
        Platform.RequireLinuxX64();
        using TestServer server = Server(flags, new Counter());
        using var client = new RawConnection(server.Port);

        client.Send("GET / HTTP/3.0\r\nHost: t\r\n\r\n");

        RawResponse response = client.ReadResponse();
        Assert.Equal((505, text), (response.Status, response.Text));
        Assert.True(client.ServerClosed());
    }

    /// <summary>A client that stops in the middle of what tells its version is not waited for longer than any other that is silent, and is told nothing.</summary>
    /// <param name="flags">The server's flags.</param>
    /// <param name="begun">What came of it.</param>
    [Theory]
    [InlineData(ServerIo.Http1Only, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r")]
    [InlineData(ServerIo.Http2Only, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r")]
    [InlineData(ServerIo.Http2Only, "GET / HTTP/1.1\r")]
    public void NobodyIsWaitedForWithoutEnd(ushort flags, string begun)
    {
        Platform.RequireLinuxX64();
        using TestServer server = Server(flags, new Counter(), idleMs: 300);

        Assert.Empty(Said(server.Port, Encoding.Latin1.GetBytes(begun), pieces: false));
    }

    /// <summary>
    /// Create refuses what these flags cannot mean: both versions alone at once, and either beside a TLS configuration, whose protocols say what is spoken there. A program that asked for it would otherwise believe
    /// something of its server that is not so.
    /// </summary>
    /// <param name="flags">The flags.</param>
    /// <param name="tls">Whether the server has a TLS configuration.</param>
    /// <param name="taken">Whether create takes them.</param>
    [Theory]
    [InlineData(ServerIo.Http1Only, false, true)]
    [InlineData(ServerIo.Http2Only, false, true)]
    [InlineData((ushort)(ServerIo.Http1Only | ServerIo.Http2Only), false, false)]
    [InlineData((ushort)0, true, true)]
    [InlineData(ServerIo.Http1Only, true, false)]
    [InlineData(ServerIo.Http2Only, true, false)]
    [InlineData((ushort)(ServerIo.Http1Only | ServerIo.Http2Only), true, false)]
    public unsafe void CreateRefusesWhatTheyCannotMean(ushort flags, bool tls, bool taken)
    {
        Platform.RequireLinuxX64();
        using HttpsConfig config = HttpsServerTests.Config();
        var options = new ServerOptions { Handler = 1, Workers = 1, Address4 = Loopback, Flags = flags, Tls = tls ? config.Pointer : 0 };
        int error = 0;
        nint server = Native.ServerCreate(&options, &error);
        try
        {
            Assert.Equal((taken, taken ? 0 : Einval), (server != 0, error));
        }
        finally
        {
            Native.ServerDestroy(server);                       // never started; NULL does nothing
        }
    }

    /// <summary>
    /// Over TLS the configuration's protocols say what is spoken. A client that offers none speaks HTTP/1.1, and is served where the configuration has that protocol or none at all; where it has others alone the handshake
    /// ends well and the connection with it, behind a close_notify, and nothing the client sends is read as a request. One that offers what the configuration does not have gets no_application_protocol, as ever; one whose
    /// offer meets a server without protocols goes on without (RFC 7301 3.2). A list's entry is looked for: a protocol whose name ends in "http/1.1", or one that is as long, is another.
    /// </summary>
    /// <param name="served">The configuration's protocols, by a comma ("": none).</param>
    /// <param name="offered">The client's ("": none).</param>
    /// <param name="tls12">Whether TLS 1.2 alone is spoken.</param>
    /// <param name="expected">What the client gets: "HTTP/1.1" or "HTTP/2" (an answer), "closed" or "alert 120".</param>
    [Theory]
    [InlineData("h2", "", false, "closed")]
    [InlineData("h2", "", true, "closed")]
    [InlineData("h2", "h2", false, "HTTP/2")]
    [InlineData("h2", "h2", true, "HTTP/2")]
    [InlineData("h2", "http/1.1", false, "alert 120")]
    [InlineData("h2", "h2,http/1.1", false, "HTTP/2")]
    [InlineData("http/1.1", "", false, "HTTP/1.1")]
    [InlineData("http/1.1", "h2", false, "alert 120")]
    [InlineData("h2,http/1.1", "", false, "HTTP/1.1")]
    [InlineData("h2,http/1.1", "", true, "HTTP/1.1")]
    [InlineData("h2,http/1.0", "", false, "closed")]
    [InlineData("h2,xhttp/1.1", "", false, "closed")]
    [InlineData("", "", false, "HTTP/1.1")]
    [InlineData("", "h2", false, "HTTP/1.1")]
    public void OverTlsTheProtocolsSayIt(string served, string offered, bool tls12, string expected)
    {
        Platform.RequireLinuxX64();
        var count = new Counter();
        using HttpsConfig config = HttpsServerTests.Config(protocols: served.Split(',', StringSplitOptions.RemoveEmptyEntries), flags: tls12 ? TlsEngine.Tls12Only : 0);
        using TestServer server = Over(config, count);

        Assert.Equal(expected, Gets(server.Port, offered.Split(',', StringSplitOptions.RemoveEmptyEntries)));

        Assert.Equal(expected.StartsWith("HTTP", StringComparison.Ordinal) ? 1 : 0, count.Count);
    }

    /// <summary>Where a server has a configuration for each name, the protocols of the one that serves the client's name count, not those of the one that the server was created with.</summary>
    [Fact]
    public void TheProtocolsAreThoseOfTheNamesConfiguration()
    {
        Platform.RequireLinuxX64();
        var count = new Counter();
        using var names = new SniScript();
        using HttpsConfig one = HttpsServerTests.Config(protocols: Http2), both = HttpsServerTests.Config(protocols: Both, configure: Install(names));
        names.Decide = name => (0, name == "two.test" ? one.Pointer : 0);
        using (TestServer server = Over(both, count))
        {
            Assert.Equal("closed", Gets(server.Port, [], "two.test"));
            Assert.Equal("HTTP/1.1", Gets(server.Port, [], "one.test"));
            Assert.Equal("HTTP/2", Gets(server.Port, Http2, "two.test"));
        }
        using var others = new SniScript();
        using HttpsConfig alone = HttpsServerTests.Config(protocols: Http2, configure: Install(others));
        others.Decide = name => (0, name == "one.test" ? both.Pointer : 0);
        using (TestServer server = Over(alone, count))
        {
            Assert.Equal("closed", Gets(server.Port, [], "two.test"));
            Assert.Equal("HTTP/1.1", Gets(server.Port, [], "one.test"));
        }
        Assert.Equal(3, count.Count);
    }

    /// <summary>Points a configuration at a script that chooses by name.</summary>
    /// <param name="script">The script.</param>
    /// <returns>The setter.</returns>
    private static unsafe ConfigSetter Install(SniScript script) => config => script.Install(config);

    /// <summary>An HTTPS server of one worker whose handler counts and says its version.</summary>
    /// <param name="config">Its configuration.</param>
    /// <param name="count">Counts the requests that reached the handler.</param>
    /// <returns>The server.</returns>
    private static TestServer Over(HttpsConfig config, Counter count) => new(x =>
    {
        count.Add();
        x.Respond(200, x.Version == 20 ? "HTTP/2" : "HTTP/1.1");
    }, workers: 1, tls: config);

    /// <summary>What a TLS client gets of a server for one GET, which it sends as soon as the handshake is over, in the version that its protocols ask for.</summary>
    /// <param name="port">The server's port.</param>
    /// <param name="protocols">The protocols that it offers (empty: none).</param>
    /// <param name="name">The server's name that it gives.</param>
    /// <returns>The answer's body ("HTTP/1.1" or "HTTP/2"), "closed" for an end with a close_notify and nothing before it, "alert N", or whatever else came.</returns>
    private static string Gets(int port, string[] protocols, string name = "localhost")
    {
        using var wire = new HttpsWire(port, protocols, serverName: name);
        if (!wire.Handshake())
        {
            return $"alert {wire.Alert}";
        }
        bool two = wire.Tls.Alpn() == "h2";
        byte[] request = two ? HttpsPlain.Get(new HpackTable(4096), 1, "/") : "GET / HTTP/1.1\r\nHost: t\r\n\r\n"u8.ToArray();
        wire.Write(request);
        bool ended = wire.Pump(w => w.Ended || Body(w, two) is not null);
        return Body(wire, two) ?? (ended && wire.PeerClosed && wire.Plain.Count == 0 ? "closed" : $"ended {wire.Ended}, close_notify {wire.PeerClosed}, reset {wire.Reset}, {wire.Plain.Count} octets");
    }

    /// <summary>The body of the first answer that a TLS client has, or null where it is not whole.</summary>
    /// <param name="wire">The client.</param>
    /// <param name="two">Whether it speaks HTTP/2.</param>
    /// <returns>The body.</returns>
    private static string? Body(HttpsWire wire, bool two)
    {
        byte[]? body = two ? HttpsPlain.Response2(HttpsPlain.Frames(wire.Plain), new HpackTable(4096), 1)?.Body : HttpsPlain.Responses(wire.Plain).FirstOrDefault()?.Body;
        return body is null ? null : Encoding.Latin1.GetString(body);
    }

    /// <summary>A count that the workers write and the test reads.</summary>
    private sealed class Counter
    {
        /// <summary>The count.</summary>
        private int _count;

        /// <summary>How many there were so far. A request that was answered is among them: the handler counts before it answers.</summary>
        public int Count => Volatile.Read(ref _count);

        /// <summary>Counts one.</summary>
        public void Add() => Interlocked.Increment(ref _count);
    }
}
