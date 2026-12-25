using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using System.Net.Http;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using HttpAsm.Net.Http;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) NTLM and Negotiate, which prove who asks for a connection: beside .NET's handler over both engines, against a server written from the protocols' own documents (<see cref="NtlmGuard"/>), which writes down every message that comes by another
/// connection than the one before it. The messages are .NET's in all three handlers, its managed NTLM, so that a machine without GSS-API runs these; Kerberos is proven on the lab, in a realm of its own (docs/DESIGN.md).
/// </summary>
public sealed partial class HttpClientNegotiateTests
{
    /// <summary>The switch is set before the first message is made, whichever test comes first.</summary>
    static HttpClientNegotiateTests() => UseManagedNtlm();

    /// <summary>
    /// .NET's own NTLM instead of GSS-API's, whose library a test machine need not have. And where it has one, gss-ntlmssp's, GSS-API is told to leave it out: with it .NET's own SPNEGO stops at its Kerberos' UnknownCredentials and never comes to NTLM.
    /// Both are read once, when the first of these messages is made: every class whose tests make one calls this first.
    /// </summary>
    internal static void UseManagedNtlm()
    {
        AppContext.SetSwitch("System.Net.Security.UseManagedNtlm", true);
        if (OperatingSystem.IsLinux())
        {
            // (the C library's environment, where MIT's GSS-API looks: .NET's own is a copy)
            _ = Native.SetEnv("GSS_MECH_CONFIG", "/dev/null", 1);
        }
    }

    /// <summary>The cancellation of the test itself.</summary>
    private static CancellationToken Ends => TestContext.Current.CancellationToken;

    /// <summary>The user that <see cref="NtlmGuard"/> knows.</summary>
    /// <returns>The credentials.</returns>
    private static NetworkCredential Right() => new("rightusername", "rightpassword", "rightdomain");

    /// <summary>A token of either scheme in a field, wherever it stands.</summary>
    /// <returns>The pattern: groups scheme and token.</returns>
    [GeneratedRegex("(?<scheme>NTLM|Negotiate) (?<token>[A-Za-z0-9+/=]+)", RegexOptions.CultureInvariant)]
    private static partial Regex Token();

    /// <summary>The NTLM message in a request's credentials, whatever wraps it.</summary>
    /// <param name="authorization">The field's value.</param>
    /// <returns>"1" or "3"; "-" without credentials; "?" for something else.</returns>
    private static string Message(string? authorization)
    {
        if (authorization is null)
        {
            return "-";
        }

        Match token = Token().Match(authorization);
        byte[] octets = token.Success ? Convert.FromBase64String(token.Groups["token"].Value) : [];
        int at = octets.AsSpan().IndexOf("NTLMSSP\0"u8);
        return at < 0 ? "?" : octets[at + 8].ToString(CultureInfo.InvariantCulture);
    }

    /// <summary>A run's requests in short.</summary>
    /// <param name="run">The run.</param>
    /// <returns>For each its method and target, the connection it came by, its message, its content's octets.</returns>
    private static string[] Requests(SideBySideRun run) => [.. run.Requests.Select(r => $"{r.Method} {r.Target} on {r.Connection}: {Message(r.Header("Authorization"))}{(r.Body.Length > 0 ? $", {r.Body.Length} octets" : "")}")];

    /// <summary>What the first messages of a run ask of the server: NTLM's flags ([MS-NLMP] 2.2.2.5), among them whether what follows is to be signed.</summary>
    /// <param name="run">The run.</param>
    /// <returns>Each first message's flags.</returns>
    private static string Flags(SideBySideRun run) => string.Join(' ', run.Requests.Select(r => r.Header("Authorization")).Where(authorization => Message(authorization) == "1").Select(authorization =>
    {
        ReadOnlySpan<byte> octets = Convert.FromBase64String(Token().Match(authorization!).Groups["token"].Value);
        return BinaryPrimitives.ReadUInt32LittleEndian(octets[(octets.IndexOf("NTLMSSP\0"u8) + 12)..]).ToString("x8", CultureInfo.InvariantCulture);
    }));

    /// <summary>A run as a text by which handlers can be compared, the messages by their numbers and the first ones' flags: each has random octets in it.</summary>
    /// <param name="run">The run.</param>
    /// <returns>The text.</returns>
    private static string Comparable(SideBySideRun run) =>
        $"{string.Join("\n", Requests(run))}\nflags {Flags(run)}\n{Token().Replace(run.Program, m => $"{m.Groups["scheme"].Value} token")}\n";

    /// <summary>Runs a case with the three handlers, each against a guard of its own, and holds ours to what .NET's did.</summary>
    /// <param name="make">Makes a guard.</param>
    /// <param name="program">What the program does.</param>
    /// <param name="settings">More settings; the credentials are the right ones.</param>
    /// <param name="script">The server's script around its guard; null: the guard's own answers.</param>
    /// <returns>.NET's run, and the three guards.</returns>
    /// <exception cref="Xunit.Sdk.XunitException">One of ours did something else, or a message came where none may.</exception>
    private static async Task<(SideBySideRun Run, IReadOnlyList<NtlmGuard> Guards)> AgreeAsync(Func<NtlmGuard> make, Func<HttpClient, Uri, Task<string>> program, Action<SocketsHttpHandler>? settings = null,
        Func<NtlmGuard, Func<UpstreamRequest, UpstreamReply>>? script = null)
    {
        SideBySideRun? expected = null;
        var guards = new List<NtlmGuard>();
        foreach (SideBySideHandler which in SideBySide.Every)
        {
            NtlmGuard guard = make();
            guards.Add(guard);
            SideBySideRun run = await SideBySide.RunAsync(which, () => script?.Invoke(guard) ?? guard.Answer, program, h =>
            {
                h.Credentials = Right();
                settings?.Invoke(h);
            });
            expected ??= run;
            Assert.True(Comparable(expected) == Comparable(run), $"{which} did not do as .NET's handler.\n--- .NET's\n{Comparable(expected)}--- {which}\n{Comparable(run)}");
            Assert.True(guard.Violations.IsEmpty, $"{which}: {string.Join("; ", guard.Violations)}\n{Comparable(run)}");
        }

        return (expected!, guards);
    }

    /// <summary>A program that sends some requests, one after the other.</summary>
    /// <param name="count">How many.</param>
    /// <param name="content">Each one's content; null: GETs.</param>
    /// <returns>The program: each answer's status and content.</returns>
    private static Func<HttpClient, Uri, Task<string>> Requests(int count, string? content = null) => async (client, origin) =>
    {
        var got = new List<string>();
        for (int i = 0; i < count; i++)
        {
            using var request = new HttpRequestMessage(content is null ? HttpMethod.Get : HttpMethod.Post, new Uri(origin, $"/{i}")) { Content = content is null ? null : new StringContent(content) };
            using HttpResponseMessage response = await client.SendAsync(request, Ends);
            got.Add($"{(int)response.StatusCode} {await response.Content.ReadAsStringAsync(Ends)}");
        }

        return string.Join(", ", got);
    };

    /// <summary>
    /// The user gets in with three requests over one connection, the content with each; and that connection is the user's from then on: the requests after go over it with no word about credentials (DefaultHandler_FakeServer_Success and more).
    /// </summary>
    /// <param name="scheme">The scheme.</param>
    /// <param name="content">The requests' content.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("NTLM", null)]
    [InlineData("NTLM", "some content")]
    [InlineData("Negotiate", null)]
    [InlineData("Negotiate", "some content")]
    public async Task LetsTheUserInOverOneConnection(string scheme, string? content)
    {
        Platform.RequireLinuxX64();
        (SideBySideRun run, IReadOnlyList<NtlmGuard> guards) = await AgreeAsync(() => new NtlmGuard(scheme), Requests(3, content));
        Assert.Equal("200 in, 200 in, 200 in", run.Program);
        Assert.Equal((string[])["/0 on 1: -", "/0 on 1: 1", "/0 on 1: 3", "/1 on 1: -", "/2 on 1: -"], Requests(run).Select(r => r.Split(' ', 2)[1].Split(',')[0]));
        foreach (NtlmGuard guard in guards)
        {
            // Each says which service it means, by the name that Kerberos would know it by; in the clear nothing binds the token to a connection.
            (string? service, byte[]? binding) = Assert.Single(guard.Admitted);
            Assert.Equal("HTTP/127.0.0.1", service);
            Assert.True(binding is null || binding.All(octet => octet == 0));
        }
    }

    /// <summary>The service is named by the request's own Host field where it has one, as it stands there.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task NamesTheServiceByTheHostField()
    {
        Platform.RequireLinuxX64();
        (_, IReadOnlyList<NtlmGuard> guards) = await AgreeAsync(() => new NtlmGuard("NTLM"), SideBySide.Send(origin => new HttpRequestMessage(HttpMethod.Get, origin) { Headers = { Host = "Service.example" } }));
        Assert.All(guards, guard => Assert.Equal("HTTP/Service.example", Assert.Single(guard.Admitted).Service));
    }

    /// <summary>A wrong password: the server says so after the third request, and its 401 is the program's. The next request begins anew.</summary>
    /// <param name="scheme">The scheme.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("NTLM")]
    [InlineData("Negotiate")]
    public async Task GivesUpAfterAWrongPassword(string scheme)
    {
        Platform.RequireLinuxX64();
        (SideBySideRun run, IReadOnlyList<NtlmGuard> guards) = await AgreeAsync(() => new NtlmGuard(scheme), Requests(2), h => h.Credentials = new NetworkCredential("rightusername", "wrong", "rightdomain"));
        Assert.Equal("401 no, 401 no", run.Program);
        Assert.Equal((string[])["-", "1", "3", "-", "1", "3"], run.Requests.Select(r => Message(r.Header("Authorization"))));
        Assert.All(guards, guard => Assert.Equal(["the proof is wrong", "the proof is wrong"], guard.Refused));
    }

    /// <summary>Another scheme beside it: the session scheme is answered, for it is the stronger; and once it was refused nothing weaker is tried with the same password.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task PrefersItToBasic()
    {
        Platform.RequireLinuxX64();
        static NtlmGuard Both() => new("NTLM") { Beside = "WWW-Authenticate: Basic realm=\"r\"\r\n" };
        (SideBySideRun run, _) = await AgreeAsync(Both, Requests(1));
        Assert.Equal("200 in", run.Program);
        (run, _) = await AgreeAsync(Both, Requests(1), h => h.Credentials = new NetworkCredential("rightusername", "wrong", "rightdomain"));
        Assert.Equal("401 no", run.Program);
        Assert.Equal(3, run.Requests.Count);
    }

    /// <summary>A program's own credentials: for each scheme its own.</summary>
    /// <param name="of">The credentials for a scheme's name.</param>
    private sealed class Chosen(Func<string, NetworkCredential?> of) : ICredentials
    {
        /// <inheritdoc/>
        public NetworkCredential? GetCredential(Uri uri, string authType) => of(authType);
    }

    /// <summary>
    /// A server that has heard enough of NTLM, at the first message or at the last, and offers Basic then: the program's credentials for that are sent, as with .NET's handler. And of a handler that keeps no connections each request says so, but for one in the middle of a
    /// conversation: what comes after it is in none.
    /// </summary>
    /// <param name="after">The message that the server has had enough at.</param>
    /// <param name="keeps">Whether the handler keeps connections.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("1", true)]
    [InlineData("1", false)]
    [InlineData("3", true)]
    [InlineData("3", false)]
    public async Task AnswersWhatIsOfferedInItsPlace(string after, bool keeps)
    {
        Platform.RequireLinuxX64();
        foreach (SideBySideHandler which in SideBySide.Every)
        {
            var guard = new NtlmGuard("NTLM");
            SideBySideRun run = await SideBySide.RunAsync(which, () => r => r.Header("Authorization") == "Basic dTpw" ? UpstreamReply.Ok("in by another way")
                : Message(r.Header("Authorization")) == after ? UpstreamReply.Raw("HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"r\"\r\nContent-Length: 2\r\n\r\nno") : guard.Answer(r), Requests(1), h =>
            {
                h.Credentials = new Chosen(scheme => scheme switch { "NTLM" => Right(), "Basic" => new NetworkCredential("u", "p"), _ => null });
                h.PooledConnectionIdleTimeout = keeps ? TimeSpan.FromMinutes(1) : TimeSpan.Zero;
            });
            Assert.Equal((which, "200 in by another way"), (which, run.Program));
            Assert.Equal(after == "1" ? ["-", "1", "?"] : (string[])["-", "1", "3", "?"], run.Requests.Select(r => Message(r.Header("Authorization"))));
            if (which != SideBySideHandler.DotNet)
            {
                Assert.Equal((which, keeps ? "" : after == "1" ? "- ?" : "- 3 ?"), (which, SaidToClose(run)));
            }
        }
    }

    /// <summary>
    /// A server that offers Basic or Digest beside NTLM, as IIS does, to a program that has no other credentials: the answer goes over the connection that the refusal came by, though that one was kept for NTLM's next message and the handler has four workers. Given back
    /// first it was its pool's only once its worker had heard of that, and some of the answers opened a connection of their own meanwhile.
    /// </summary>
    /// <param name="scheme">What is offered beside, and answered.</param>
    /// <param name="engine">The engine.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("Basic", HttpAsmClientEngine.Workers)]
    [InlineData("Digest", HttpAsmClientEngine.Workers)]
    [InlineData("Basic", HttpAsmClientEngine.Blocking)]
    [InlineData("Digest", HttpAsmClientEngine.Blocking)]
    public async Task AnswersWhatIsOfferedBesideOverTheSameConnection(string scheme, HttpAsmClientEngine engine)
    {
        Platform.RequireLinuxX64();
        using var server = new ScriptedUpstream(r => OffersBeside(r, scheme, closes: false));
        using var client = new HttpClient(new HttpAsmHandler(new HttpAsmClientOptions { Workers = 4, Engine = engine, Credentials = new Chosen(asked => asked == scheme ? new NetworkCredential("u", "p") : null) }));
        for (int i = 0; i < 100; i++)
        {
            Assert.Equal("in", await client.GetStringAsync($"http://127.0.0.1:{server.Port}/{i}", Ends));
        }

        Assert.Equal((1, 200), (server.Connections, server.Requests.Count));
    }

    /// <summary>The same server, closing behind each refusal without a word of that: the answer goes over another connection, and the program notices nothing.</summary>
    /// <param name="scheme">What is offered beside, and answered.</param>
    /// <param name="engine">The engine.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("Basic", HttpAsmClientEngine.Workers)]
    [InlineData("Digest", HttpAsmClientEngine.Workers)]
    [InlineData("Basic", HttpAsmClientEngine.Blocking)]
    [InlineData("Digest", HttpAsmClientEngine.Blocking)]
    public async Task AnswersOverAnotherConnectionWhereThatOneIsGone(string scheme, HttpAsmClientEngine engine)
    {
        Platform.RequireLinuxX64();
        using var server = new ScriptedUpstream(r => OffersBeside(r, scheme, closes: true));
        using var client = new HttpClient(new HttpAsmHandler(new HttpAsmClientOptions { Workers = 4, Engine = engine, Credentials = new Chosen(asked => asked == scheme ? new NetworkCredential("u", "p") : null) }));
        for (int i = 0; i < 30; i++)
        {
            Assert.Equal("in", await client.GetStringAsync($"http://127.0.0.1:{server.Port}/{i}", Ends));
        }
    }

    /// <summary>The two tests' server: a refusal that offers a scheme beside NTLM, and "in" for its answer.</summary>
    /// <param name="request">The request.</param>
    /// <param name="scheme">The scheme.</param>
    /// <param name="closes">Whether the connection closes behind the refusal, which does not say so.</param>
    /// <returns>The answer.</returns>
    private static UpstreamReply OffersBeside(UpstreamRequest request, string scheme, bool closes) =>
        request.Header("Authorization") is { } said && said.StartsWith(scheme, StringComparison.Ordinal)
            ? UpstreamReply.Ok("in")
            : UpstreamReply.Raw($"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: {scheme} realm=\"r\"{(scheme == "Digest" ? ", nonce=\"n\", qop=\"auth\"" : "")}\r\nWWW-Authenticate: NTLM\r\nContent-Length: 2\r\n\r\nno") with { Close = closes };

    /// <summary>The requests of a run that say that their connection is to close.</summary>
    /// <param name="run">The run.</param>
    /// <returns>Their messages (<see cref="Message"/>).</returns>
    private static string SaidToClose(SideBySideRun run) =>
        string.Join(' ', run.Requests.Where(r => r.Header("Connection") == "close").Select(r => Message(r.Header("Authorization"))));

    /// <summary>
    /// A connection that breaks under a message: nobody knows what the server made of the request, so the conversation begins anew only with one that does no more twice than once (RFC 9110 9.2.2), and has no content; any other fails.
    /// </summary>
    /// <param name="method">The method.</param>
    /// <param name="content">Whether the request has content.</param>
    /// <param name="again">Whether it may go again.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("GET", false, true)]
    [InlineData("DELETE", false, true)]
    [InlineData("PUT", true, false)]
    [InlineData("POST", false, false)]
    public async Task BeginsAnewAfterAResetWithWhatMayGoTwice(string method, bool content, bool again)
    {
        Platform.RequireLinuxX64();
        foreach (SideBySideHandler which in new[] { SideBySideHandler.Workers, SideBySideHandler.Blocking })
        {
            var guard = new NtlmGuard("NTLM");
            SideBySideRun run = await SideBySide.RunAsync(which, () => r => r is { Connection: 1, Index: 2 } ? new UpstreamReply(null, Close: true) { Reset = true } : guard.Answer(r), async (client, origin) =>
            {
                using var request = new HttpRequestMessage(new HttpMethod(method), origin) { Content = content ? new StringContent("content") : null };
                using HttpResponseMessage response = await client.SendAsync(request, Ends);
                return $"{(int)response.StatusCode}";
            }, h => h.Credentials = Right());
            Assert.Equal((which, again ? "200" : "HttpRequestException"), (which, run.Program.Split(':')[0]));
            Assert.Equal((which, again ? "- 1 - 1 3" : "- 1"), (which, string.Join(' ', run.Requests.Select(r => Message(r.Header("Authorization"))))));
        }
    }

    /// <summary>
    /// A refusal that closes its connection: the first one may, for the messages can go over another; a challenge may not, since its answer has to come over the same one, and the program is told what is wrong with the server.
    /// </summary>
    /// <param name="scheme">The scheme.</param>
    /// <param name="closes">Which answer says "Connection: close".</param>
    /// <param name="program">What the program gets.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("NTLM", 1, "200 in")]
    [InlineData("Negotiate", 1, "200 in")]
    [InlineData("NTLM", 3, "200 in")]
    [InlineData("Negotiate", 3, "200 in")]
    public async Task GoesOverAnotherConnectionWhereTheFirstCloses(string scheme, int closes, string program)
    {
        Platform.RequireLinuxX64();
        // (the first connection alone: a server that closed every one after its first answer would never let anybody in)
        (SideBySideRun run, _) = await AgreeAsync(() => new NtlmGuard(scheme), Requests(1), script: guard => r => r.Connection == 1 && r.Index == closes ? Closing(guard.Answer(r)) : guard.Answer(r));
        Assert.Equal(program, run.Program);
        Assert.Equal(closes == 1 ? ["GET /0 on 1: -", "GET /0 on 2: 1", "GET /0 on 2: 3"] : (string[])["GET /0 on 1: -", "GET /0 on 1: 1", "GET /0 on 1: 3"], Requests(run));
    }

    /// <summary>An answer that says that its connection closes, and closes it.</summary>
    /// <param name="reply">The answer.</param>
    /// <returns>It.</returns>
    private static UpstreamReply Closing(UpstreamReply reply) =>
        UpstreamReply.Raw(Encoding.Latin1.GetString(reply.Bytes!).Replace("Content-Length:", "Connection: close\r\nContent-Length:", StringComparison.Ordinal), close: true);

    /// <summary>A challenge that closes its connection cannot be answered. .NET's handler sends the last message all the same, over a connection that is gone, and reports what it finds then; ours says what it is (UserAuthenticationError).</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task SaysWhyAClosingChallengeCannotBeAnswered()
    {
        Platform.RequireLinuxX64();
        foreach (SideBySideHandler which in SideBySide.Every)
        {
            var guard = new NtlmGuard("NTLM");
            SideBySideRun run = await SideBySide.RunAsync(which, () => r => r.Index == 2 ? Closing(guard.Answer(r)) : guard.Answer(r), Requests(1), h => h.Credentials = Right());
            Assert.StartsWith("HttpRequestException", run.Program, StringComparison.Ordinal);
            if (which != SideBySideHandler.DotNet)
            {
                Assert.Equal("HttpRequestException: UserAuthenticationError", run.Program);
                Assert.Equal((string[])["GET /0 on 1: -", "GET /0 on 1: 1"], Requests(run));
            }
        }
    }

    /// <summary>
    /// A connection that its server closes without a word between two messages: the conversation begins anew over another one. .NET's handler begins anew too, but its first request there still carries the message that was meant for the connection before; against this
    /// server it then ends with an ArgumentOutOfRangeException, a 401 or an HttpRequestException, whichever comes first.
    /// </summary>
    /// <param name="scheme">The scheme.</param>
    /// <param name="after">The answer after which the first connection closes.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("NTLM", 1)]
    [InlineData("NTLM", 2)]
    [InlineData("Negotiate", 1)]
    [InlineData("Negotiate", 2)]
    public async Task BeginsAnewWhereItsConnectionIsGone(string scheme, int after)
    {
        Platform.RequireLinuxX64();
        foreach (SideBySideHandler which in new[] { SideBySideHandler.Workers, SideBySideHandler.Blocking })
        {
            var guard = new NtlmGuard(scheme);
            SideBySideRun run = await SideBySide.RunAsync(which, () => r => r.Connection == 1 && r.Index == after ? guard.Answer(r) with { Close = true } : guard.Answer(r), Requests(1), h => h.Credentials = Right());
            Assert.Equal((which, "200 in"), (which, run.Program));
            Assert.Empty(guard.Violations);
            Assert.Equal([.. after == 1 ? ["GET /0 on 1: -"] : (string[])["GET /0 on 1: -", "GET /0 on 1: 1"], "GET /0 on 2: -", "GET /0 on 2: 1", "GET /0 on 2: 3"], Requests(run));
        }
    }

    /// <summary>
    /// A server that grows tired of a connection while the program thinks about its credentials - asks a person, say -, and says so before it closes it: 408 (Request Timeout), which nobody asked for (RFC 9110 15.5.9). It is no answer to the message that was to go there, so the
    /// conversation begins anew over another connection. Over the blocking client, which looks at its connection before it sends; the workers hear of it as it comes.
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task BeginsAnewWhereItsServerGrewTired()
    {
        Platform.RequireLinuxX64();
        var guard = new NtlmGuard("NTLM");
        using ManualResetEventSlim asked = new(), tired = new();
        using var server = new RawUpstream((socket, connection) =>
        {
            var reader = new RequestReader(socket);
            for (int index = 1; reader.ReadHead(); index++)
            {
                socket.Send(Encoding.Latin1.GetBytes(guard.Text(connection, index, reader.Field("Authorization"), "/").Text));
                if (connection == 1)
                {
                    asked.Wait(TimeSpan.FromSeconds(30));
                    socket.Send("HTTP/1.1 408 Request Timeout\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"u8);
                    tired.Set();
                    return;
                }
            }
        });
        using HttpClient client = SideBySide.Client(SideBySideHandler.Blocking, h => h.Credentials = new Chosen(_ =>
        {
            asked.Set();
            Assert.True(tired.Wait(TimeSpan.FromSeconds(30)));
            return Right();
        }));
        Assert.Equal("in", await client.GetStringAsync(new Uri($"http://127.0.0.1:{server.Port}/"), Ends));
        Assert.Empty(guard.Violations);
        Assert.Single(guard.Admitted);
    }

    /// <summary>A server that closes every connection in the middle: the conversation begins four times, as often as .NET's handler begins it, and then the request fails, and says that the server went without an answer.</summary>
    /// <returns>The test.</returns>
    /// <remarks>.NET's begins anew only where it finds the connection closed before it sends: on a busy machine the close may come a moment later, and it gives up at once.</remarks>
    [Fact]
    public async Task DoesNotBeginAnewForGood()
    {
        Platform.RequireLinuxX64();
        foreach (SideBySideHandler which in SideBySide.Every)
        {
            var guard = new NtlmGuard("NTLM");
            SideBySideRun run = await SideBySide.RunAsync(which, () => r => guard.Answer(r) with { Close = true }, Requests(1), h => h.Credentials = Right());
            Assert.StartsWith("HttpRequestException", run.Program, StringComparison.Ordinal);
            int connections = run.Requests.Max(r => r.Connection);
            Assert.Equal((which, 4), (which, which == SideBySideHandler.DotNet && connections is >= 1 and < 4 ? 4 : connections));
            if (which != SideBySideHandler.DotNet)
            {
                // Whether the connection was found gone before a message was sent over it or went away under one: no answer came either way.
                Assert.Equal((which, "HttpRequestException: ResponseEnded"), (which, run.Program));
            }
        }
    }

    /// <summary>Without a user name there is nothing to say: .NET's NTLM knows no user of the system's (DefaultHandler_FakeServer_DefaultCredentials), and the 401 is the program's.</summary>
    /// <param name="scheme">The scheme.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("NTLM")]
    [InlineData("Negotiate")]
    public async Task LeavesTheSystemsUserToGssApi(string scheme)
    {
        Platform.RequireLinuxX64();
        (SideBySideRun run, _) = await AgreeAsync(() => new NtlmGuard(scheme), Requests(1), h => h.Credentials = CredentialCache.DefaultCredentials);
        Assert.Equal("401 no", run.Program);
        Assert.Single(run.Requests);
    }

    /// <summary>
    /// A challenge that is none ends the conversation: the 401 it came with is the program's (Credentials_BrokenNtlmFromServer, whose challenge is Cyrus'). One that is cut short, or not even Base64, or not there at all,
    /// since the server forgot the conversation, makes .NET's handler throw what its reader threw, at a server's word; ours takes each for what the first is.
    /// </summary>
    /// <param name="token">What the server says after NTLM's name in the middle of the conversation.</param>
    /// <param name="theirs">What the program gets from .NET's handler.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("TlRMTVNTUAACAAAAHAAcADAAAACV/wIAUwCrhitz1vsAAAAAAAAAAAAAAAAAAAAASgAuAEUATQBDAEwASQBFAE4AVAAuAEMATwBNAA==", "401 no")]
    [InlineData("", "ArgumentOutOfRangeException")]
    [InlineData("AAAA", "ArgumentOutOfRangeException")]
    [InlineData("TlRMTVNTUAACAAAA", "ArgumentOutOfRangeException")]
    [InlineData("TlRMTVNTUAAC===", "FormatException")]
    [InlineData("nothing%of%that%kind", "FormatException")]
    public async Task GivesUpOnABrokenChallenge(string token, string theirs)
    {
        Platform.RequireLinuxX64();
        foreach (SideBySideHandler which in SideBySide.Every)
        {
            SideBySideRun run = await SideBySide.RunAsync(which,
                () => r => UpstreamReply.Raw($"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: NTLM{(r.Header("Authorization") is null ? "" : " " + token)}\r\nContent-Length: 2\r\n\r\nno"), Requests(1), h => h.Credentials = Right());
            Assert.Equal((which, which == SideBySideHandler.DotNet ? theirs : "401 no"), (which, run.Program));
            Assert.Equal(2, run.Requests.Count);
        }
    }

    /// <summary>
    /// Negotiate's last word is the server's, by which it can prove itself. NTLM's client is done with its own last message and asks for no proof, so whatever that word is, here it is passed over, as by .NET's handler, and the connection is the user's: the next requests go
    /// over it. Kerberos' client asks for one, and with it a wrong one is a failed request over a connection that nobody uses again: shown on the lab, for it takes a realm (docs/DESIGN.md).
    /// </summary>
    /// <param name="proof">What the server says.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(true)]
    [InlineData(null)]
    [InlineData(false)]
    public async Task AsksNoProofOfNtlmsServer(bool? proof)
    {
        Platform.RequireLinuxX64();
        (SideBySideRun run, _) = await AgreeAsync(() => new NtlmGuard("Negotiate") { Proof = proof }, Requests(3));
        Assert.Equal("200 in, 200 in, 200 in", run.Program);
        Assert.Equal(5, run.Requests.Count);
        Assert.All(run.Requests, r => Assert.Equal(1, r.Connection));
    }

    /// <summary>
    /// A server that lets the request in while its own word refuses, or is none that can be read: whoever answered has not shown who they are, so the request fails, as with .NET's handler, and nothing else ever goes over that connection. The handler may have one at a time, and
    /// the next request gets another all the same. (The word comes early here, in the place of NTLM's challenge, while the client still waits for one: a wrong proof at the end of a conversation takes Kerberos, and a realm, <see cref="HttpClientCredentialsInteropTests"/>.)
    /// </summary>
    /// <param name="word">What stands behind "Negotiate" in the 200: SPNEGO's answer with the state "reject" (RFC 4178 4.2.2), or octets that are no token.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("oQcwBaADCgEC")]
    [InlineData("AAAA")]
    public async Task BelievesNoServerWhoseOwnWordRefuses(string word)
    {
        Platform.RequireLinuxX64();
        foreach (SideBySideHandler which in SideBySide.Every)
        {
            SideBySideRun run = await SideBySide.RunAsync(which, () => r => UpstreamReply.Raw(
                r.Target == "/open" ? "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nin"
                : r.Header("Authorization") is null ? "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Negotiate\r\nContent-Length: 2\r\n\r\nno"
                : $"HTTP/1.1 200 OK\r\nWWW-Authenticate: Negotiate {word}\r\nContent-Length: 2\r\n\r\nin"),
                async (client, origin) =>
                {
                    Exception refused = await Assert.ThrowsAnyAsync<Exception>(() => client.GetStringAsync(new Uri(origin, "/"), Ends));
                    return $"{SideBySide.Describe(refused)}; {await client.GetStringAsync(new Uri(origin, "/open"), Ends)}";
                }, h => (h.Credentials, h.MaxConnectionsPerServer) = (Right(), 1));
            Assert.Equal((which, "HttpRequestException: UserAuthenticationError, status 401; in"), (which, run.Program));
            Assert.Equal((string[])["GET / on 1: -", "GET / on 1: 1", "GET /open on 2: -"], Requests(run));
        }
    }

    /// <summary>A server that has a word of Negotiate's in every answer, whether or not anybody spoke of it: nothing is made of it, and every request goes over the one connection there may be.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task MakesNothingOfAWordThatNobodyAskedFor()
    {
        Platform.RequireLinuxX64();
        foreach (SideBySideHandler which in SideBySide.Every)
        {
            SideBySideRun run = await SideBySide.RunAsync(which, () => _ => UpstreamReply.Raw("HTTP/1.1 200 OK\r\nWWW-Authenticate: Negotiate oQcwBaADCgEA\r\nContent-Length: 2\r\n\r\nin"), Requests(5), h => (h.Credentials, h.MaxConnectionsPerServer) = (Right(), 1));
            Assert.Equal((which, "200 in, 200 in, 200 in, 200 in, 200 in"), (which, run.Program));
            Assert.All(run.Requests, r => Assert.Equal((which, 1, null), (which, r.Connection, r.Header("Authorization"))));
        }
    }

    /// <summary>
    /// A request that expects 100 (Continue) and is refused on its head alone: its content goes all the same, whatever its size, for the connection has to carry the next message (PostAsync_NtAuthServer_UseExpect100Header_Success, whose sizes stand around .NET's
    /// limit of 1,024 octets). The blocking engine says no such thing, and its content goes at once.
    /// </summary>
    /// <param name="size">The content's octets.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(1023)]
    [InlineData(1024)]
    [InlineData(1025)]
    [InlineData(300_000)]
    public async Task SendsAnExpectedContentWithEachMessage(int size)
    {
        Platform.RequireLinuxX64();
        byte[] content = [.. Enumerable.Range(0, size).Select(i => (byte)(i * 11))];
        foreach (SideBySideHandler which in SideBySide.Every)
        {
            var guard = new NtlmGuard("NTLM");
            var seen = new ConcurrentQueue<string>();
            using var server = new RawUpstream((socket, connection) =>
            {
                var reader = new RequestReader(socket);
                for (int index = 1; reader.ReadHead(); index++)
                {
                    (string text, _) = guard.Text(connection, index, reader.Field("Authorization"), "/");
                    bool refused = text.StartsWith("HTTP/1.1 401", StringComparison.Ordinal);
                    bool expects = reader.Field("Expect") == "100-continue";
                    // refused on the head alone, or told to go on
                    socket.Send(Encoding.Latin1.GetBytes(refused ? text : expects ? "HTTP/1.1 100 Continue\r\n\r\n" : ""));
                    byte[]? body = reader.ReadBody();
                    seen.Enqueue($"{connection} {Message(reader.Field("Authorization"))} {(expects ? "expects" : "")} {(body is not null && body.AsSpan().SequenceEqual(content) ? "whole" : "broken")}");
                    if (!refused)
                    {
                        socket.Send(Encoding.Latin1.GetBytes(text));
                    }
                }
            });
            using HttpClient client = SideBySide.Client(which, h => (h.Credentials, h.Expect100ContinueTimeout) = (Right(), TimeSpan.FromSeconds(20)));
            using var request = new HttpRequestMessage(HttpMethod.Post, $"http://127.0.0.1:{server.Port}/") { Content = new ByteArrayContent(content), Headers = { ExpectContinue = true } };
            using HttpResponseMessage response = await client.SendAsync(request, Ends);
            Assert.Equal((which, "in"), (which, await response.Content.ReadAsStringAsync(Ends)));
            string expects = which == SideBySideHandler.Blocking ? "" : "expects";
            Assert.Equal((string[])[$"1 - {expects} whole", $"1 1 {expects} whole", $"1 3 {expects} whole"], seen);
            Assert.Empty(guard.Violations);
        }
    }

    /// <summary>
    /// Over TLS the messages are bound to the connection by the hash of the server's certificate (RFC 5929's tls-server-end-point), so that a server which asks for that refuses whoever passes them on over a connection of their own: the same binding from all three handlers,
    /// and the right one - where the first refusal closed its connection too, whose certificate is then the one that is known.
    /// </summary>
    /// <param name="scheme">The scheme.</param>
    /// <param name="protocol">The version of TLS.</param>
    /// <param name="closes">Whether the first refusal closes its connection.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("NTLM", SslProtocols.Tls13, false)]
    [InlineData("NTLM", SslProtocols.Tls12, false)]
    [InlineData("Negotiate", SslProtocols.Tls13, false)]
    [InlineData("NTLM", SslProtocols.Tls13, true)]
    public async Task BindsItsMessagesToTheTlsConnection(string scheme, SslProtocols protocol, bool closes)
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki();
        string service = "HTTP/" + (await Dns.GetHostEntryAsync("localhost", Ends)).HostName;
        foreach (SideBySideHandler which in SideBySide.Every)
        {
            var guard = new NtlmGuard(scheme);
            using var server = new TlsOrigin(pki.Server, c =>
            {
                for (int index = 1; TlsOrigin.ReadHead(c.Stream) is { } head; index++)
                {
                    TlsOrigin.ReadBody(c.Stream, head);
                    const string Field = "Authorization: ";
                    (string text, _) = guard.Text(c.Number, index, head.Split("\r\n").FirstOrDefault(l => l.StartsWith(Field, StringComparison.OrdinalIgnoreCase))?[Field.Length..], "/");
                    bool last = closes && c.Number == 1;
                    c.Stream.Write(Encoding.Latin1.GetBytes(last ? text.Replace("Content-Length:", "Connection: close\r\nContent-Length:", StringComparison.Ordinal) : text));
                    if (last)
                    {
                        return;
                    }
                }
            }, protocol);
            using HttpClient client = SideBySide.Client(which, h => h.Credentials = Right(), root: pki.Root);
            for (int i = 0; i < 2; i++)
            {
                Assert.Equal((which, "in"), (which, await client.GetStringAsync(new Uri($"https://localhost:{server.Port}/"), Ends)));
            }

            Assert.Empty(guard.Violations);
            Assert.Empty(server.Failures);
            (string? said, byte[]? binding) = Assert.Single(guard.Admitted);
            Assert.Equal((which, service, Convert.ToHexString(NtlmServer.BindingOf(SHA256.HashData(pki.Server.RawData)))), (which, said, Convert.ToHexString(binding ?? [])));
        }
    }

    /// <summary>Many requests at once over few connections: each conversation has its connection for itself, and every user gets in.</summary>
    /// <param name="scheme">The scheme.</param>
    /// <param name="connections">How many connections there may be.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("NTLM", 1)]
    [InlineData("NTLM", 4)]
    [InlineData("Negotiate", 4)]
    [InlineData("NTLM", 200)]
    public async Task KeepsConversationsApart(string scheme, int connections)
    {
        Platform.RequireLinuxX64();
        foreach (SideBySideHandler which in SideBySide.Every)
        {
            var guard = new NtlmGuard(scheme);
            SideBySideRun run = await SideBySide.RunAsync(which, () => guard.Answer, async (client, origin) =>
            {
                string[] all = await Task.WhenAll(Enumerable.Range(0, 200).Select(async i =>
                {
                    await Task.Yield();
                    using HttpResponseMessage response = await client.PostAsync(new Uri(origin, $"/{i}"), new StringContent($"content {i}"), Ends);
                    return $"{(int)response.StatusCode} {await response.Content.ReadAsStringAsync(Ends)}";
                }));
                return string.Join(", ", all.Distinct());
            }, h => (h.Credentials, h.MaxConnectionsPerServer) = (Right(), connections));
            Assert.Equal((which, "200 in"), (which, run.Program));
            Assert.Empty(guard.Violations);
            Assert.True(run.Requests.Max(r => r.Connection) <= connections);
        }
    }

    /// <summary>A handler that keeps no connections (a zero idle timeout, a zero lifetime) keeps this one for as long as the conversation lasts, the server's last word included, and closes it then.</summary>
    /// <param name="scheme">The scheme; Negotiate's server has the last word.</param>
    /// <param name="lifetime">Which of the two is zero.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("NTLM", true)]
    [InlineData("NTLM", false)]
    [InlineData("Negotiate", true)]
    [InlineData("Negotiate", false)]
    public async Task ConversesThoughNoConnectionIsKept(string scheme, bool lifetime)
    {
        Platform.RequireLinuxX64();
        foreach (SideBySideHandler which in SideBySide.Every)
        {
            var guard = new NtlmGuard(scheme) { Proof = scheme == "Negotiate" ? true : null };
            SideBySideRun run = await SideBySide.RunAsync(which, () => guard.Answer, Requests(2), h =>
            {
                h.Credentials = Right();
                if (lifetime)
                {
                    h.PooledConnectionLifetime = TimeSpan.Zero;
                }
                else
                {
                    h.PooledConnectionIdleTimeout = TimeSpan.Zero;
                }
            });
            Assert.Equal((which, "200 in, 200 in"), (which, run.Program));
            Assert.Empty(guard.Violations);
            // The second request cannot come by the connection that the first one opened: each has a conversation of its own.
            Assert.Equal((which, 2), (which, guard.Admitted.Count));
            if (which != SideBySideHandler.DotNet)
            {
                // every request says that its connection is to close, but the one whose answer has to be answered over it
                Assert.Equal((which, "- 3 - 3"), (which, SaidToClose(run)));
            }
        }
    }

    /// <summary>
    /// Such a handler keeps none that a conversation held open either, where that breaks off: a server that has forgotten what it was told, and asks for the scheme anew without a challenge to answer. The program gets the 401, and the connection closes behind it. (Given back, the
    /// library would leave it a millisecond where the handler allows none, and a request that comes right behind would find it. The blocking client would wait among its pool's idle ones, open, until somebody looked at them.)
    /// </summary>
    /// <param name="engine">The engine.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(HttpAsmClientEngine.Workers)]
    [InlineData(HttpAsmClientEngine.Blocking)]
    public async Task LeavesNoConnectionBehindAConversationThatBreaksOff(HttpAsmClientEngine engine)
    {
        Platform.RequireLinuxX64();
        const int Many = 200;
        using var server = new ScriptedUpstream(_ => UpstreamReply.Raw("HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: NTLM\r\nContent-Length: 2\r\n\r\nno"));
        var handler = new HttpAsmHandler(new HttpAsmClientOptions { Engine = engine, Workers = 1, Credentials = Right(), IdleTimeout = TimeSpan.Zero });
        using var client = new HttpClient(handler);
        for (int i = 0; i < Many; i++)
        {
            using HttpResponseMessage response = await client.GetAsync($"http://127.0.0.1:{server.Port}/{i}", Ends);
            Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
            if (engine == HttpAsmClientEngine.Blocking)
            {
                handler.Engine!.Pools.ForEach(pool => Assert.False(pool.IsOpen, "a client waits among the idle ones of a handler that keeps none"));
            }
        }

        // (each request goes twice, without credentials and with NTLM's first message: the first refusal closes its connection, for the handler asks for that, and the second one is kept for a message that never comes)
        Assert.Equal((2 * Many, 2 * Many), (server.Requests.Count, server.Connections));
    }

    /// <summary>A refusal with a long content is read to its end, however it is framed, and the conversation goes on over the connection it came by, as with .NET's handler: up to what a handler reads for nothing (MaxResponseDrainSize, 1 MiB).</summary>
    /// <param name="length">The content's octets.</param>
    /// <param name="chunked">Whether it is framed by chunks, and by its length otherwise.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(100_000, false)]
    [InlineData(100_000, true)]
    [InlineData(1_000_000, false)]
    [InlineData(1_000_000, true)]
    public async Task ReadsALongRefusalToItsEnd(int length, bool chunked)
    {
        Platform.RequireLinuxX64();
        string text = new('x', length);
        string refusal = "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: NTLM\r\n" + (chunked ? $"Transfer-Encoding: chunked\r\n\r\n{length:x}\r\n{text}\r\n0\r\n\r\n" : $"Content-Length: {length}\r\n\r\n{text}");
        (SideBySideRun run, _) = await AgreeAsync(() => new NtlmGuard("NTLM"), Requests(2), script: guard => r => r is { Connection: 1, Index: 1 } ? UpstreamReply.Raw(refusal) : guard.Answer(r));
        Assert.Equal("200 in, 200 in", run.Program);
        Assert.All(run.Requests, r => Assert.Equal(1, r.Connection));
    }

    /// <summary>A refusal longer than the handler reads for nothing: .NET's gives the request up; ours, whose first message may go over any connection, closes that one and goes on over another. (The blocking client reads every answer whole, and goes on over the same.)</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task GoesOnAfterAnEndlessRefusal()
    {
        Platform.RequireLinuxX64();
        foreach (SideBySideHandler which in SideBySide.Every)
        {
            var guard = new NtlmGuard("NTLM");
            SideBySideRun run = await SideBySide.RunAsync(which, () => r => r is { Connection: 1, Index: 1 }
                ? UpstreamReply.Raw($"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: NTLM\r\nContent-Length: 9000000\r\n\r\n{new string('x', 9_000_000)}") : guard.Answer(r), Requests(1), h => h.Credentials = Right());
            if (which == SideBySideHandler.DotNet)
            {
                Assert.StartsWith("HttpRequestException", run.Program, StringComparison.Ordinal);
            }
            else
            {
                Assert.Equal((which, "200 in"), (which, run.Program));
                Assert.Empty(guard.Violations);
                // (nothing is tried over the connection that was given up)
                Assert.Equal((which, which == SideBySideHandler.Workers ? "- on 1, 1 on 2, 3 on 2" : "- on 1, 1 on 1, 3 on 1"),
                    (which, string.Join(", ", run.Requests.Select(r => $"{Message(r.Header("Authorization"))} on {r.Connection}"))));
            }
        }
    }

    /// <summary>
    /// A request given up anywhere in its conversation leaves its place to the next one, which gets in, over the one connection there may be; and nothing ever comes where it may not, a request without credentials in the middle of a conversation either: a connection
    /// whose server waits for a message that nobody will send is closed.
    /// </summary>
    /// <param name="which">Whose handler.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(SideBySideHandler.Workers)]
    [InlineData(SideBySideHandler.Blocking)]
    public async Task LeavesNothingBehindWhereItIsGivenUp(SideBySideHandler which)
    {
        Platform.RequireLinuxX64();
        var guard = new NtlmGuard("NTLM");
        SideBySideRun run = await SideBySide.RunAsync(which, () => r =>
        {
            UpstreamReply reply = guard.Answer(r);
            // whoever was let in is let go of, so that every request has a conversation of its own
            return (reply.Bytes.AsSpan().StartsWith("HTTP/1.1 200"u8) ? Closing(reply) : reply) with { DelayMs = r.Target == "/slow" ? 2 : 0 };
        }, async (client, origin) =>
        {
            int ended = 0;
            for (int i = 0; i < 120; i++)
            {
                using var cancel = new CancellationTokenSource(TimeSpan.FromMilliseconds(i % 12));
                try
                {
                    using HttpResponseMessage response = await client.PostAsync(new Uri(origin, "/slow"), new StringContent("content"), cancel.Token);
                    Assert.Equal(HttpStatusCode.OK, response.StatusCode);
                }
                catch (OperationCanceledException)
                {
                    ended++;
                }

                Assert.Equal("in", await client.GetStringAsync(origin, Ends));
            }

            return ended >= 10 ? "enough" : $"{ended} given up: too few to say anything";
        }, h => (h.Credentials, h.MaxConnectionsPerServer) = (Right(), 1));
        Assert.Equal("enough", run.Program);
        Assert.Empty(guard.Violations);
        Assert.Empty(guard.Refused);
    }

    /// <summary>A handler disposed in the middle of a conversation: the request ends, one way or the other, and soon.</summary>
    /// <param name="which">Whose handler.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(SideBySideHandler.Workers)]
    [InlineData(SideBySideHandler.Blocking)]
    public async Task EndsWithItsHandler(SideBySideHandler which)
    {
        Platform.RequireLinuxX64();
        for (int i = 0; i < 40; i++)
        {
            var guard = new NtlmGuard("NTLM");
            using var server = new ScriptedUpstream(r => guard.Answer(r) with { DelayMs = 1 });
            HttpClient client = SideBySide.Client(which, h => h.Credentials = Right());
            Task<HttpResponseMessage> request = client.GetAsync($"http://127.0.0.1:{server.Port}/", Ends);
            await Task.Delay(i % 8, Ends);
            client.Dispose();
            try
            {
                (await request.WaitAsync(TimeSpan.FromSeconds(10), Ends)).Dispose();
            }
            catch (Exception e) when (e is HttpRequestException or OperationCanceledException or ObjectDisposedException)
            {
                // (whichever it was in: HttpClient's own disposal cancels what is under way)
            }

            Assert.Empty(guard.Violations);
        }
    }

    /// <summary>A caller that blocks its thread gets the same.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task LetsACallerInThatBlocks()
    {
        Platform.RequireLinuxX64();
        (SideBySideRun run, _) = await AgreeAsync(() => new NtlmGuard("Negotiate"), (client, origin) => Task.Run(() =>
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, origin) { Content = new StringContent("text") };
            using HttpResponseMessage response = client.Send(request, Ends);
            using var reader = new StreamReader(response.Content.ReadAsStream(Ends));
            return $"{(int)response.StatusCode} {reader.ReadToEnd()}";
        }));
        Assert.Equal("200 in", run.Program);
    }
}

/// <summary>(M5's client, C5) <see cref="NtlmServer"/> against the document it was written from: [MS-NLMP] 4.2's example, and RFC 1320's digests. A judge that is wrong itself would hold a right client for wrong, and two wrongs could agree.</summary>
public sealed class NtlmServerTests
{
    /// <summary>RFC 1320 A.5's test suite.</summary>
    /// <param name="text">The octets hashed.</param>
    /// <param name="digest">Their MD4.</param>
    [Theory]
    [InlineData("", "31D6CFE0D16AE931B73C59D7E0C089C0")]
    [InlineData("a", "BDE52CB31DE33E46245E05FBDBD6FB24")]
    [InlineData("abc", "A448017AAF21D8525FC10AE87AA6729D")]
    [InlineData("message digest", "D9130A8164549FE818874806E1C7014B")]
    [InlineData("abcdefghijklmnopqrstuvwxyz", "D79E1C308AA5BBCDEEA8ED63DF412DA9")]
    [InlineData("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789", "043F8582F241DB351CE627E153E7F0E4")]
    [InlineData("12345678901234567890123456789012345678901234567890123456789012345678901234567890", "E33B4DDC9C38F2199C3E7B164FCC0536")]
    public void HashesAsMd4(string text, string digest) => Assert.Equal(digest, Convert.ToHexString(NtlmServer.Md4(Encoding.ASCII.GetBytes(text))));

    /// <summary>[MS-NLMP] 4.2.2.1.2: the NT hash of "Password".</summary>
    [Fact]
    public void HashesAPasswordAsTheDocumentDoes() => Assert.Equal("A4F49C406510BDCAB6824EE7C30FD852", Convert.ToHexString(NtlmServer.Md4(Encoding.Unicode.GetBytes("Password"))));
}
