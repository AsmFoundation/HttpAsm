// Licensed to the AsmFoundation under the Apache License, Version 2.0.

using System.Net;
using System.Net.Http.Headers;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// (M4 step 7d) How clients learn of HTTP/3 (RFC 9114 3.1.1, RFC 7838): a server that serves it - options.quic offering
/// "h3" - and speaks TLS on TCP advertises it on the first final answer of each of its HTTPS connections, HTTP/1.1's and
/// HTTP/2's, as the field Alt-Svc: h3=":port"; ma=86400 (its own port, the UDP side's too; RFC 7838's default lifetime
/// written out) - the client caches it for the origin, so later answers go without it; cleartext answers and HTTP/3's
/// own carry none; a handler's own Alt-Svc stands alone, in the advertisement's place; HTTPASM_SERVER_NO_ALT_SVC
/// turns it off, and is refused where there is nothing to turn off; HTTPASM_TLS_NO_ALT_SVC does so for one name. The clients over TLS are SslStream (HTTP/1.1's
/// octets) and .NET's HttpClient (both versions; it parses Alt-Svc itself), the library's QUIC client over HTTP/3.
/// </summary>
public sealed class AltSvcTests
{
    /// <summary>HTTPASM_SERVER_NO_ALT_SVC (httpasm.h).</summary>
    private const ushort NoAltSvc = 0x0010;

    /// <summary>The handler: "/own" answers with an Alt-Svc of its own ("clear"), "/missing" 404, "/later" deferred and answered
    /// from a thread of its own (an HTTP/1.1 answer then goes out through the exchange's posted path, not the worker's),
    /// "/early" 103 and "/early-later" 103 deferred (HTTP/1.1's exchange lets a handler answer with a 1xx, an interim
    /// answer whose final one never comes - HTTP/2's and HTTP/3's refuse it), anything else 200 "ok".</summary>
    /// <param name="x">The exchange.</param>
    private static void Handler(Exchange x)
    {
        switch (x.Target)
        {
            case "/own":
                x.Respond(200, "own", ("Alt-Svc", "clear"));
                break;
            case "/missing":
                x.Respond(404, "missing");
                break;
            case "/later":
                Assert.Equal(0, x.Defer());
                new Thread(() => x.Respond(200, "later")).Start();
                break;
            case "/early":
                x.Respond(103);
                break;
            case "/early-later":
                Assert.Equal(0, x.Defer());
                new Thread(() => x.Respond(103)).Start();
                break;
            default:
                x.Respond(200, "ok");
                break;
        }
    }

    /// <summary>The Alt-Svc values of an answer as HttpClient keeps them. Footgun: SocketsHttpHandler parses Alt-Svc
    /// itself (its HTTP/3 discovery), so even HttpHeaders.NonValidated gives the parsed values back - normalized, the
    /// default lifetime (ma=86400) left out: the octets on the wire are read raw (<see cref="RawHead"/>).</summary>
    /// <param name="answer">The answer.</param>
    /// <returns>The values.</returns>
    private static string[] AltSvc(HttpResponseMessage answer) =>
        answer.Headers.NonValidated.TryGetValues("Alt-Svc", out HeaderStringValues values) ? [.. values] : [];

    /// <summary>HTTP/1.1 answers' heads over TLS, octet for octet: the requests sent one after another on one connection
    /// (an SslStream offering "http/1.1"; keep-alive, the last with "Connection: close"), each answer read whole - its
    /// head, then its body by its Content-Length (a 1xx has none: RFC 9112 6.3-2.1) - before the next request goes.</summary>
    /// <param name="port">The server's port.</param>
    /// <param name="targets">The request-targets, in order.</param>
    /// <returns>The heads, each with its last CRLF.</returns>
    /// <exception cref="Xunit.Sdk.XunitException">The connection ended within an answer, or a final answer's head named
    /// no Content-Length.</exception>
    private static async Task<List<string>> RawHeads(int port, params string[] targets)
    {
        using SslStream ssl = await HttpsServerTests.Open(port, "http/1.1");
        var heads = new List<string>();
        var pending = new StringBuilder();                          // octets read and not consumed yet
        byte[] buffer = new byte[4096];
        async Task Fill()
        {
            int n = await ssl.ReadAsync(buffer, TestContext.Current.CancellationToken);
            Assert.True(n > 0, $"the connection ended within an answer: {pending}");
            pending.Append(Encoding.Latin1.GetString(buffer, 0, n));
        }

        for (int i = 0; i < targets.Length; i++)
        {
            string close = i == targets.Length - 1 ? "Connection: close\r\n" : "";
            await ssl.WriteAsync(Encoding.ASCII.GetBytes($"GET {targets[i]} HTTP/1.1\r\nHost: localhost\r\n{close}\r\n"),
                TestContext.Current.CancellationToken);
            int end;
            while ((end = pending.ToString().IndexOf("\r\n\r\n", StringComparison.Ordinal)) < 0)
            {
                await Fill();
            }

            string head = pending.ToString()[..(end + 4)];
            // An interim answer (status-line "HTTP/1.1 1xx ...") ends at its head; a final one names its length.
            int total = end + 4;
            if (head[9] != '1')
            {
                string? length = head.Split("\r\n").FirstOrDefault(l => l.StartsWith("Content-Length: ", StringComparison.OrdinalIgnoreCase));
                Assert.NotNull(length);
                total += int.Parse(length["Content-Length: ".Length..], System.Globalization.CultureInfo.InvariantCulture);
            }

            while (pending.Length < total)
            {
                await Fill();
            }

            pending.Remove(0, total);
            heads.Add(head);
        }

        return heads;
    }

    /// <summary>
    /// An HTTPS server serving HTTP/3 advertises it on the first final answer of each HTTPS connection, HTTP/1.1's and
    /// HTTP/2's - whatever its status (RFC 7838 3: any), a 404 as a 200, and a deferred answer written off the worker as
    /// one written on it - with its own port, explicit (RFC 9114 3.1-5), its protocol-id "h3" as it is (RFC 7838 3-p7:
    /// token characters are never percent-encoded), and the lifetime written out (RFC 7838 2: every alternative has
    /// one); the connection's later answers go without it (the client cached it for the origin).
    /// A handler's own Alt-Svc goes alone (its "clear" never meets the advertisement in one list, which RFC 7838 3 makes
    /// invalid), and on a connection's first answer it takes the advertisement's place. A 1xx a handler answers with
    /// (HTTP/1.1's exchange lets one through, on the worker or deferred) carries none and leaves the advertisement to the
    /// connection's first final answer. HTTP/3's answers carry none. (M4 step 12a) The value takes two of RFC 7838 3's
    /// optional parts: its alt-authority leaves out the host (3-p10: the alternative is on the origin's own host) and one
    /// parameter follows the alt-value (3-p24: ma).
    /// </summary>
    /// <returns>A task.</returns>
    [Fact]
    [Requirement("RFC9114-3.1-5", "RFC7838-2-p18", "RFC7838-3-p18", "RFC7838-3-p7", "RFC7838-3-p10", "RFC7838-3-p24")]
    public async Task AdvertisesHttp3OnEachHttpsConnectionsFirstAnswer()
    {
        Platform.RequireLinuxX64();
        using HttpsConfig tls = HttpsServerTests.Config();
        using var quic = new QuicServerConfig(protocols: ["h3"]);
        using var server = new TestServer(Handler, tls: tls, edit: quic.Options());
        // HTTP/1.1, octet for octet: on one connection, the first answer alone; a first answer that is a 404 or deferred
        // (written off the worker, which then marks the connection all the same); a handler's own first.
        string line = $"\r\nAlt-Svc: h3=\":{server.Port}\"; ma=86400\r\n";
        static bool AnyAltSvc(string head) => head.Split("\r\n").Any(l => l.StartsWith("alt-svc:", StringComparison.OrdinalIgnoreCase));
        List<string> keptAlive = await RawHeads(server.Port, "/", "/", "/missing", "/later", "/own");
        Assert.Contains(line, keptAlive[0]);
        Assert.All(keptAlive.Skip(1).Take(3), h => Assert.False(AnyAltSvc(h), h));
        Assert.Contains("\r\nAlt-Svc: clear\r\n", keptAlive[4]);
        List<string> missingFirst = await RawHeads(server.Port, "/missing", "/");
        Assert.StartsWith("HTTP/1.1 404 ", missingFirst[0], StringComparison.Ordinal);
        Assert.Contains(line, missingFirst[0]);
        Assert.False(AnyAltSvc(missingFirst[1]));
        List<string> laterFirst = await RawHeads(server.Port, "/later", "/");
        Assert.Contains(line, laterFirst[0]);
        Assert.False(AnyAltSvc(laterFirst[1]));
        List<string> ownFirst = await RawHeads(server.Port, "/own", "/");
        Assert.Single(ownFirst[0].Split("\r\n"), l => l.StartsWith("alt-svc:", StringComparison.OrdinalIgnoreCase));
        Assert.Contains("\r\nAlt-Svc: clear\r\n", ownFirst[0]);
        Assert.False(AnyAltSvc(ownFirst[1]));
        // A handler's 1xx, written on the worker (ha_conn_respond) and deferred (the exchange's own writer): the writer
        // leaves the offered value out of an interim answer, so neither marks the connection - its first final answer
        // still advertises, and the one after it does not.
        List<string> earlyFirst = await RawHeads(server.Port, "/early", "/early-later", "/", "/");
        Assert.All(earlyFirst.Take(2), h => Assert.StartsWith("HTTP/1.1 103 ", h, StringComparison.Ordinal));
        Assert.All(earlyFirst.Take(2), h => Assert.False(AnyAltSvc(h), h));
        Assert.Contains(line, earlyFirst[2]);
        Assert.False(AnyAltSvc(earlyFirst[3]));
        // Both versions through HttpClient - a connection a client - whose parser gives the value back without the
        // default lifetime (AltSvc): the same port, and the lifetime the default (one of any other length would show).
        string parsed = $"h3=\":{server.Port}\"";
        foreach (Version version in new[] { HttpVersion.Version11, HttpVersion.Version20 })
        {
            using (HttpClient client = HttpsServerTests.Client(version))
            {
                using HttpResponseMessage ok = await client.GetAsync(server.Address, TestContext.Current.CancellationToken);
                Assert.Equal(version, ok.Version);
                Assert.Equal([parsed], AltSvc(ok));
                using HttpResponseMessage missing = await client.GetAsync(new Uri(server.Address, "missing"), TestContext.Current.CancellationToken);
                Assert.Equal(HttpStatusCode.NotFound, missing.StatusCode);
                Assert.Empty(AltSvc(missing));
                using HttpResponseMessage ownAnswer = await client.GetAsync(new Uri(server.Address, "own"), TestContext.Current.CancellationToken);
                Assert.Equal(["clear"], AltSvc(ownAnswer));
            }

            using (HttpClient fresh = HttpsServerTests.Client(version))
            {
                using HttpResponseMessage ownAnswer = await fresh.GetAsync(new Uri(server.Address, "own"), TestContext.Current.CancellationToken);
                Assert.Equal(["clear"], AltSvc(ownAnswer));
                using HttpResponseMessage after = await fresh.GetAsync(server.Address, TestContext.Current.CancellationToken);
                Assert.Empty(AltSvc(after));
            }
        }

        using var h3 = new H3Client(server.Port);
        Assert.True(h3.Connect());
        H3Answer answer = h3.Exchange(H3Client.Request("GET", "/"));
        Assert.Equal(200, answer.Code);
        Assert.Null(answer.Field("alt-svc"));
    }

    /// <summary>
    /// No advertisement where none belongs: a server serving HTTP/3 whose TCP side is cleartext (an http origin's
    /// answers, RFC 9114 3.1.2: HTTP/1.1 and HTTP/2 with prior knowledge), an HTTPS server whose QUIC side serves
    /// hq-interop alone, an HTTPS server without QUIC, and one that turned it off (HTTPASM_SERVER_NO_ALT_SVC).
    /// </summary>
    /// <param name="kind">Which server.</param>
    /// <returns>A task.</returns>
    [Theory]
    [InlineData("cleartext")]
    [InlineData("hq-interop")]
    [InlineData("no quic")]
    [InlineData("turned off")]
    public async Task AdvertisesNothingWhereNoneBelongs(string kind)
    {
        Platform.RequireLinuxX64();
        using HttpsConfig tls = HttpsServerTests.Config();
        using var quic = new QuicServerConfig(protocols: kind == "hq-interop" ? QuicServerConfig.HqInterop : ["h3"]);
        using var server = new TestServer(Handler, tls: kind == "cleartext" ? null : tls, flags: kind == "turned off" ? NoAltSvc : (ushort)0,
            edit: kind == "no quic" ? null : quic.Options());
        foreach (Version version in new[] { HttpVersion.Version11, HttpVersion.Version20 })
        {
            using HttpClient client = HttpsServerTests.Client(version);
            using HttpResponseMessage ok = await client.GetAsync(server.Address, TestContext.Current.CancellationToken);
            Assert.Equal(version, ok.Version);
            Assert.Empty(AltSvc(ok));
        }
    }

    /// <summary>
    /// A name that the server does not serve in HTTP/3, though it has it, is not offered: its TLS configuration says so (HTTPASM_TLS_NO_ALT_SVC), the one that the SNI callback chose, on the first answer of a connection and on every
    /// later one, whichever thread gives it. A handler's own Alt-Svc goes to its clients as to any. The next name's clients are offered HTTP/3 as ever.
    /// </summary>
    /// <param name="version">The version of HTTP.</param>
    /// <param name="first">The connection's first request: answered by the worker, or by another thread.</param>
    /// <returns>A task.</returns>
    [Theory]
    [InlineData("1.1", "/")]
    [InlineData("1.1", "/later")]
    [InlineData("2.0", "/")]
    [InlineData("2.0", "/later")]
    public async Task OffersNothingForANameWithoutHttp3(string version, string first)
    {
        Platform.RequireLinuxX64();
        using HttpsConfig plain = HttpsServerTests.Config(flags: TlsEngine.NoAltSvc);
        using HttpsConfig tls = ByName(plain);
        using var quic = new QuicServerConfig(protocols: ["h3"]);
        using var server = new TestServer(Handler, tls: tls, edit: quic.Options());
        foreach ((string name, string[] offered) in new[] { ("plain.example.org", Array.Empty<string>()), ("www.example.org", [$"h3=\":{server.Port}\""]) })
        {
            // (.NET's handler asks for the name that the address has, whatever SslOptions.TargetHost says: so the address has it, and the connection goes here.)
            using var client = new HttpClient(new SocketsHttpHandler
            {
                SslOptions = { RemoteCertificateValidationCallback = (_, _, _, _) => true },
                ConnectCallback = async (_, cancellation) =>
                {
                    var tcp = new TcpClient();
                    await tcp.ConnectAsync(IPAddress.Loopback, server.Port, cancellation);
                    return tcp.GetStream();
                },
            })
            {
                DefaultRequestVersion = Version.Parse(version),
                DefaultVersionPolicy = HttpVersionPolicy.RequestVersionExact,
                Timeout = TimeSpan.FromSeconds(30),
            };
            foreach ((string target, string[] expected) in new[] { (first, offered), ("/", []), ("/own", ["clear"]), ("/later", []) })
            {
                using HttpResponseMessage answer = await client.GetAsync($"https://{name}:{server.Port}{target}", TestContext.Current.CancellationToken);
                Assert.Equal(expected, AltSvc(answer));
            }
        }
    }

    /// <summary>A TLS configuration whose SNI callback has another one serve the name "plain.example.org".</summary>
    /// <param name="plain">That one. It has to outlive every server of this.</param>
    /// <returns>The configuration.</returns>
    private static unsafe HttpsConfig ByName(HttpsConfig plain) => HttpsServerTests.Config(configure: c =>
    {
        c->Sni = &OnName;
        c->SniContext = (void*)plain.Pointer;
    });

    /// <summary>The callback of <see cref="ByName"/>, on a worker.</summary>
    /// <param name="context">The configuration for that name.</param>
    /// <param name="name">The name's octets.</param>
    /// <param name="length">How many.</param>
    /// <param name="chosen">Where the configuration goes; left as it is for any other name.</param>
    /// <returns>0: the handshake goes on.</returns>
    [UnmanagedCallersOnly]
    private static unsafe int OnName(void* context, byte* name, nuint length, TlsServerConfig** chosen)
    {
        if (new ReadOnlySpan<byte>(name, (int)length).SequenceEqual("plain.example.org"u8))
        {
            *chosen = (TlsServerConfig*)context;
        }

        return 0;
    }

    /// <summary>A QUIC configuration may not say so: there is no advertisement on an answer over HTTP/3, and a word that counts for nothing is refused.</summary>
    [Fact]
    public unsafe void RefusesToHideHttp3InHttp3()
    {
        Platform.RequireLinuxX64();
        InvalidOperationException refused = Assert.Throws<InvalidOperationException>(() => new QuicServerConfig(protocols: ["h3"], tlsSettings: c => c->Flags |= TlsEngine.NoAltSvc));
        Assert.Equal("httpasm_tls13_server_config_init: -1", refused.Message);
    }

    /// <summary>HTTPASM_SERVER_NO_ALT_SVC where there is no advertisement to turn off - no QUIC, a QUIC side that serves
    /// no HTTP/3, a cleartext TCP side - would be ignored, so create refuses it (-EINVAL), as it refuses QUIC's options
    /// without QUIC; with all three it is taken.</summary>
    /// <param name="kind">What the server lacks ("nothing": it lacks nothing).</param>
    [Theory]
    [InlineData("quic")]
    [InlineData("h3")]
    [InlineData("tls")]
    [InlineData("nothing")]
    public void RefusesTurningOffWhatIsNotThere(string kind)
    {
        Platform.RequireLinuxX64();
        using HttpsConfig tls = HttpsServerTests.Config();
        using var quic = new QuicServerConfig(protocols: kind == "h3" ? QuicServerConfig.HqInterop : ["h3"]);
        TestServer Make() => new(Handler, tls: kind == "tls" ? null : tls, flags: NoAltSvc, edit: kind == "quic" ? null : quic.Options());
        if (kind == "nothing")
        {
            using TestServer server = Make();
            return;
        }

        InvalidOperationException refused = Assert.Throws<InvalidOperationException>(Make);
        Assert.Equal("httpasm_server_create: -22", refused.Message);
    }
}
