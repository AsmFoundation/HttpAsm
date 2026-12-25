using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Text.RegularExpressions;
using HttpAsm.Net.Http;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) The handler answers a 401 with Basic and with Digest: beside .NET's handler over both engines wherever the two are meant to do the same (<see cref="SideBySide"/>), each handler held to its own where ours departs on purpose, and
/// alone for what .NET's does not do. .NET's own tests of the same (HttpClientHandlerTest.Authentication.cs and what goes with it) say what to ask; NTLM and Negotiate are <see cref="HttpClientNegotiateTests"/>'.
/// </summary>
public sealed partial class HttpClientAuthenticationTests
{
    /// <summary>The user name every server here knows, and the password (.NET's tests have the same).</summary>
    private const string User = "testusername", Password = "testpassword";

    /// <summary>A domain, which Basic sends in front of the name and Digest leaves out.</summary>
    private const string Domain = "testdomain";

    /// <summary>The cancellation of the test itself.</summary>
    private static CancellationToken Ends => TestContext.Current.CancellationToken;

    /// <summary>The credentials as .NET's tests have them.</summary>
    /// <returns>New ones.</returns>
    private static NetworkCredential Right() => new(User, Password, Domain);

    /// <summary>What a Digest answer has that is another one each time, or stands in another place with .NET's handler: its value.</summary>
    /// <returns>The pattern: group value.</returns>
    [GeneratedRegex(@"(?<=(?:proxy-)?authorization: Digest )(?<value>.*)$", RegexOptions.Multiline | RegexOptions.CultureInvariant)]
    private static partial Regex DigestValue();

    /// <summary>The fields that frame a request's content, a line each.</summary>
    /// <returns>The pattern.</returns>
    [GeneratedRegex(@"^  (?:content-length: [0-9]+|transfer-encoding: chunked)\n", RegexOptions.Multiline | RegexOptions.CultureInvariant)]
    private static partial Regex Framing();

    /// <summary>A run as a text by which handlers can be compared that make a cnonce of their own: each Digest answer as its parameters by name, without the cnonce and the response, which the server's side checked.</summary>
    /// <param name="run">The run.</param>
    /// <returns>The text.</returns>
    private static string Comparable(SideBySideRun run) => DigestValue().Replace(run.ToString(), m => string.Join(", ", CredentialCheck.Parameters(m.Groups["value"].Value)
        .OrderBy(p => p.Key, StringComparer.Ordinal).Select(p => p.Key is "cnonce" or "response" ? p.Key : $"{p.Key}={p.Value}")));

    /// <summary><see cref="SideBySide.AgreeAsync(Func{Func{UpstreamRequest, UpstreamReply}}, Func{HttpClient, Uri, Task{string}}, Action{SocketsHttpHandler}?, Action{HttpAsmClientOptions}?)"/> for cases with Digest in them.</summary>
    /// <param name="server">Makes the server's script, once for each handler.</param>
    /// <param name="program">What the program does.</param>
    /// <param name="settings">The settings, on .NET's handler.</param>
    /// <param name="framing">False: how a request's content was framed is not compared. Ours sends one of unknown length with its length where it is short, .NET's always chunked (docs/DESIGN.md, C2's uploads).</param>
    /// <returns>.NET's run.</returns>
    /// <exception cref="Xunit.Sdk.XunitException">One of ours did something else.</exception>
    private static async Task<SideBySideRun> AgreeAsync(Func<Func<UpstreamRequest, UpstreamReply>> server, Func<HttpClient, Uri, Task<string>> program, Action<SocketsHttpHandler> settings, bool framing = true)
    {
        string Text(SideBySideRun run) => framing ? Comparable(run) : Framing().Replace(Comparable(run), "");
        SideBySideRun expected = await SideBySide.RunAsync(SideBySideHandler.DotNet, server, program, settings);
        foreach (SideBySideHandler which in new[] { SideBySideHandler.Workers, SideBySideHandler.Blocking })
        {
            SideBySideRun run = await SideBySide.RunAsync(which, server, program, settings);
            Assert.True(Text(expected) == Text(run), $"{which} did not do as .NET's handler.\n--- .NET's\n{Text(expected)}--- {which}\n{Text(run)}");
        }

        return expected;
    }

    /// <summary>A 401 with these fields.</summary>
    /// <param name="fields">The fields, "\r\n" behind each.</param>
    /// <param name="close">Whether the connection closes, and says so.</param>
    /// <returns>It.</returns>
    private static UpstreamReply Refused(string fields, bool close = false) =>
        UpstreamReply.Raw($"HTTP/1.1 401 Unauthorized\r\n{fields}Content-Length: 2\r\n{(close ? "Connection: close\r\n" : "")}\r\nno", close);

    /// <summary>A server that lets in whoever has the right credentials for its challenge, whatever scheme they are of, and refuses everybody else with the same challenge again.</summary>
    /// <param name="fields">The challenge's fields, "\r\n" behind each.</param>
    /// <returns>Its script.</returns>
    private static Func<UpstreamRequest, UpstreamReply> Asks(string fields) => r => IsRight(r, fields) ? UpstreamReply.Ok("in") : Refused(fields);

    /// <summary>Whether a request has the right credentials: Basic's, or a right answer to one of the Digest challenges in some fields.</summary>
    /// <param name="r">The request.</param>
    /// <param name="fields">The fields.</param>
    /// <returns>True when it does.</returns>
    private static bool IsRight(UpstreamRequest r, string fields)
    {
        if (r.Header("Authorization") is not { } authorization)
        {
            return false;
        }

        if (authorization.StartsWith("Basic ", StringComparison.Ordinal))
        {
            return CredentialCheck.Wrong(authorization, "", $"{Domain}\\{User}", Password, r.Method, r.Target, r.Body) is null;
        }

        // (each challenge of the fields, one line or several: a Digest answer names its nonce, so the others' do not fit)
        return Regex.Split(fields, "digest ", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant).Skip(1)
            .Any(challenge => CredentialCheck.Parameters(challenge).ContainsKey("nonce") && CredentialCheck.Wrong(authorization, challenge, User, Password, r.Method, r.Target, r.Body) is null);
    }

    /// <summary>The challenges .NET's own tests ask its handler with, and one or two more: whatever it makes of each, ours makes too (SocketsHttpHandler_Authentication_Succeeds, HttpClientHandler_Authentication_Succeeds).</summary>
    /// <returns>Each challenge, and whether .NET's handler gets in.</returns>
    public static TheoryData<string, bool> SameChallenges() => new()
    {
        { "Basic realm=\"testrealm\"", true },
        { "Basic ", true },
        { "Basic realm=PLACEHOLDERwithoutquotes", true },
        { "basic ", true },
        { "bAsiC ", true },
        { "basic", true },
        { "Basic realm=\"testrealm1\" basic realm=\"testrealm1\"", true },
        { "Basic something digest something", true },
        { "Digest realm=\"testrealm\", nonce=\"MjQuMTIuMjAyNiAxMjowMDowMCArMDA6MDA6WE1oO3orJDV8YGk2SHh9XCIsIHFvcD1hdXRoLWludCwgYWxnb3JpdGhtPU1ENQ==\"", true },
        { "Basic realm=\"testrealm\", Digest realm=\"testrealm\", nonce=\"MjQuMTIuMjAyNiAxMjowMDowMCArMDA6MDA6\", algorithm=MD5", true },
        { "Digest realm=\"api@example.org\", qop=\"auth\", algorithm=MD5-sess, nonce=\"5TsQWLVdgBdmrQ0XsxbDODV+57QdFR34I9HAbC/RVvkK\", opaque=\"HRPCssKJSGjCrkzDg8OhwpzCiGPChXYjwrI2QmXDnsOS\", charset=UTF-8, userhash=true", true },
        { "dIgEsT realm=\"api@example.org\", qop=\"auth\", algorithm=MD5-sess, nonce=\"5TsQWLVdgBdmrQ0XsxbDODV+57QdFR34I9HAbC/RVvkK\", opaque=\"HRPCssKJSGjCrkzDg8OhwpzCiGPChXYjwrI2QmXDnsOS\", charset=UTF-8, userhash=true", true },
        { "Digest ", false },
        { "Digest realm=\"testrealm\", nonce=\"testnonce\", algorithm=\"myown\"", false },
        { "Digest realm=\"testrealm\", algorithm=md5-Sess, nonce=\"testnonce\", qop=\"auth\"", true },
        { "Digest realm=\"testrealm\", algorithm=sha-256, nonce=\"testnonce\"", true },
        { "Digest realm=\"testrealm\", algorithm=sha-256-SESS, nonce=\"testnonce\", qop=\"auth\"", true },
        { "Digest realm=\"testrealm\",nonce=\"6afd170437eb5144258b308f7c491d96\",opaque=\"\",stale=FALSE,algorithm=MD5,qop=\"auth\"", true },
        { "Digest realm=\"testrealm\", domain=\"\", nonce=\"NA42+vpOFQd1GwCyVRZuhhy+jDn4BMRl\", algorithm=MD5, qop=\"auth\", stale=false", true },
        { "Digest realm=\"\", nonce=\"NA42+vpOFQd1GwCyVRZuhhy+jDn4BMRl\", algorithm=MD5, qop=\"auth\", stale=false", true },
        { "Digest realm=\"testrealm\", nonce=\"testnonce\", qop=\"auth,auth-int\"", true },
        { "Digest realm=\"testrealm\", nonce=\"testnonce\", qop=\"auth-int\"", true },
        { "Digest realm=\"testrealm1\", nonce=\"testnonce1\" Digest realm=\"testrealm2\", nonce=\"testnonce2\"", false },
        { "Digest realm=\"testrealm\", nonce=\"testnonce\", algorithm=MD5 Basic realm=\"testrealm\"", false },
        { "CustomAuth realm=\"testrealm\"", false },
        { "", false },
    };

    /// <summary>Whatever .NET's handler makes of a challenge, ours makes too: the same requests, the same parameters, the same answer.</summary>
    /// <param name="challenge">The WWW-Authenticate value; "": no such field at all.</param>
    /// <param name="succeeds">Whether .NET's handler gets in, as its own tests have it.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(SameChallenges))]
    [Requirement("RFC9110-15.5.2-2#1")]
    public async Task AnswersAsDotNetDoes(string challenge, bool succeeds)
    {
        Platform.RequireLinuxX64();
        string fields = challenge.Length == 0 ? "" : $"WWW-Authenticate: {challenge}\r\n";
        SideBySideRun run = await AgreeAsync(() => Asks(fields), SideBySide.Get("/a?b=c"), h => h.Credentials = Right());
        Assert.Contains(succeeds ? "HTTP/1.1 200" : "HTTP/1.1 401", run.Program, StringComparison.Ordinal);
        Assert.Equal(succeeds ? 2 : 1, run.Requests.Count);
        Assert.Null(run.Requests[0].Header("Authorization"));
    }

    /// <summary>Several challenges in fields of their own (HttpClientHandler_MultipleAuthenticateHeaders_WithSameAuth_Succeeds, _Succeeds): the strongest scheme is answered, and of two alike the first.</summary>
    /// <param name="fields">The fields.</param>
    /// <param name="scheme">The scheme answered.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("WWW-Authenticate: Basic realm=\"hello1\"\r\nWWW-Authenticate: Basic realm=\"hello2\"\r\n", "Basic")]
    [InlineData("WWW-Authenticate: Basic realm=\"hello\"\r\nWWW-Authenticate: Basic realm=\"hello\"\r\n", "Basic")]
    [InlineData("WWW-Authenticate: Digest realm=\"hello\", nonce=\"hello\", algorithm=MD5\r\nWWW-Authenticate: Digest realm=\"hello\", nonce=\"hello\", algorithm=MD5\r\n", "Digest")]
    [InlineData("WWW-Authenticate: Digest realm=\"hello1\", nonce=\"hello\", algorithm=MD5\r\nWWW-Authenticate: Digest realm=\"hello\", nonce=\"hello\", algorithm=MD5\r\n", "Digest")]
    [InlineData("WWW-Authenticate: Basic realm=\"hello\"\r\nWWW-Authenticate: Digest realm=\"hello\", nonce=\"hello\", algorithm=MD5\r\n", "Digest")]
    [InlineData("WWW-Authenticate: Digest realm=\"hello\", nonce=\"hello\", algorithm=MD5\r\nWWW-Authenticate: Basic realm=\"hello\"\r\n", "Digest")]
    public async Task ChoosesAmongSeveralAsDotNetDoes(string fields, string scheme)
    {
        Platform.RequireLinuxX64();
        SideBySideRun run = await AgreeAsync(() => Asks(fields), SideBySide.Get("/"), h => h.Credentials = Right());
        Assert.Equal(2, run.Requests.Count);
        Assert.StartsWith(scheme + " ", run.Requests[1].Header("Authorization"), StringComparison.Ordinal);
        Assert.Contains("HTTP/1.1 200", run.Program, StringComparison.Ordinal);
    }

    /// <summary>A scheme that the program has no credentials for is passed over, though it be stronger (HttpClientHandler_MultipleAuthenticateHeaders_PicksSupported).</summary>
    /// <param name="fields">The fields.</param>
    /// <param name="supported">The scheme that the program has credentials for, beside Negotiate, which the server does not offer.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("WWW-Authenticate: Basic realm=\"hello\"\r\nWWW-Authenticate: NTLM\r\n", "Basic")]
    [InlineData("WWW-Authenticate: Basic realm=\"hello\"\r\nWWW-Authenticate: Digest realm=\"hello\", nonce=\"hello\", algorithm=MD5\r\nWWW-Authenticate: NTLM\r\n", "Digest")]
    [InlineData("WWW-Authenticate: Basic realm=\"hello\"\r\nWWW-Authenticate: Digest realm=\"hello\", nonce=\"hello\", algorithm=MD5\r\nWWW-Authenticate: NTLM\r\n", "Basic")]
    public async Task PicksWhatThereAreCredentialsFor(string fields, string supported)
    {
        Platform.RequireLinuxX64();
        // (the server's port is another one for each handler, and the cache is asked by the whole URI: a cache for all three would name none of them. One connection: that of a refusal which offers NTLM waits for its first message, and must not when there is none.)
        SideBySideRun run = await AgreeAsync(() => Asks(fields), SideBySide.Get("/"), h => (h.Credentials, h.MaxConnectionsPerServer) = (new Schemes { [supported] = Right(), ["Negotiate"] = Right() }, 1));
        Assert.Equal(2, run.Requests.Count);
        Assert.StartsWith(supported + " ", run.Requests[1].Header("Authorization"), StringComparison.Ordinal);
        Assert.Contains("HTTP/1.1 200", run.Program, StringComparison.Ordinal);
    }

    /// <summary>A program's own credentials: by the scheme's name alone, whatever the place, and what was asked for is kept.</summary>
    private sealed class Schemes : ICredentials
    {
        /// <summary>The credentials by scheme.</summary>
        private readonly Dictionary<string, NetworkCredential> credentials = [];

        /// <summary>Each scheme that was asked for, in order.</summary>
        public ConcurrentQueue<string> Asked { get; } = new();

        /// <summary>Sets a scheme's credentials.</summary>
        /// <param name="scheme">Its name.</param>
        public NetworkCredential this[string scheme] { set => credentials[scheme] = value; }

        /// <inheritdoc/>
        public NetworkCredential? GetCredential(Uri uri, string authType)
        {
            Asked.Enqueue(authType);
            return credentials.GetValueOrDefault(authType);
        }
    }

    /// <summary>Wrong credentials are sent once, and the second 401 is the program's (HttpClientHandler_IncorrectCredentials_Fails).</summary>
    /// <param name="fields">The challenge.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("WWW-Authenticate: Basic realm=\"hello\"\r\n")]
    [InlineData("WWW-Authenticate: Digest realm=\"hello\", nonce=\"testnonce\"\r\n")]
    [Requirement("RFC9110-15.5.2-2#2", "RFC7616-3.3-p17#2")]
    public async Task GivesUpAfterWrongCredentials(string fields)
    {
        Platform.RequireLinuxX64();
        SideBySideRun run = await AgreeAsync(() => Asks(fields), SideBySide.Get("/"), h => h.Credentials = new NetworkCredential("wronguser", "wrongpassword"));
        Assert.Equal(2, run.Requests.Count);
        Assert.Contains("HTTP/1.1 401", run.Program, StringComparison.Ordinal);
    }

    // ---- where ours answers and .NET's gives up

    /// <summary>
    /// Challenges that .NET's reader gives up on, though a browser and curl answer them: values without their quotes, a comma missing between two parameters, no realm; and a Digest that nobody can answer, which .NET's
    /// chooses all the same, where Basic stands beside it.
    /// </summary>
    /// <param name="challenge">The WWW-Authenticate value.</param>
    /// <param name="scheme">What ours answers it with.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("Digest realm=withoutquotes, nonce=withoutquotes", "Digest")]
    [InlineData("Digest realm=\"testrealm\" nonce=\"testnonce\"", "Digest")]
    [InlineData("Digest nonce=\"testnonce\"", "Digest")]
    [InlineData("Basic something, Digest something", "Basic")]
    [InlineData("Digest realm=\"testrealm\", nonce=\"testnonce\", algorithm=\"myown\", Basic realm=\"testrealm\"", "Basic")]
    [InlineData("Digest realm=\"testrealm\", nonce=\"testnonce\", algorithm=SHA-512-256, qop=\"auth\"", "Digest")]
    public async Task AnswersWhereDotNetGivesUp(string challenge, string scheme)
    {
        Platform.RequireLinuxX64();
        string fields = $"WWW-Authenticate: {challenge}\r\n";
        foreach (SideBySideHandler which in SideBySide.Every)
        {
            SideBySideRun run = await SideBySide.RunAsync(which, () => Asks(fields), SideBySide.Get("/a"), h => h.Credentials = Right());
            bool ours = which != SideBySideHandler.DotNet;
            Assert.True(ours == run.Program.StartsWith("HTTP/1.1 200", StringComparison.Ordinal), $"{which} {(ours ? "did not get in" : "got in")}:\n{run}");
            if (ours)
            {
                Assert.Equal(2, run.Requests.Count);
                Assert.StartsWith(scheme + " ", run.Requests[1].Header("Authorization"), StringComparison.Ordinal);
            }
        }
    }

    /// <summary>Of several Digest challenges .NET's handler takes the first, ours the one with the stronger hash, as RFC 7616 3.7 lets a client choose: a server that offers MD5 first, for old clients, is answered with SHA-256.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task PrefersTheStrongerDigest()
    {
        Platform.RequireLinuxX64();
        const string Fields = "WWW-Authenticate: Digest realm=\"r\", nonce=\"old\", algorithm=MD5, qop=\"auth\"\r\nWWW-Authenticate: Digest realm=\"r\", nonce=\"new\", algorithm=SHA-256, qop=\"auth\"\r\n";
        foreach (SideBySideHandler which in SideBySide.Every)
        {
            SideBySideRun run = await SideBySide.RunAsync(which, () => Asks(Fields), SideBySide.Get("/"), h => h.Credentials = Right());
            Assert.Contains($"nonce=\"{(which == SideBySideHandler.DotNet ? "old" : "new")}\"", run.Requests[1].Header("Authorization"), StringComparison.Ordinal);
            Assert.StartsWith("HTTP/1.1 200", run.Program, StringComparison.Ordinal);
        }
    }

    // ---- what a program gives, and what it sees

    /// <summary>The system's own credentials have no name and no password, so Basic and Digest are not answered with them (UseDefaultCredentials_OneRequestForBasicAndDigestAuth).</summary>
    /// <param name="fields">The challenge.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("WWW-Authenticate: Basic realm=\"hello\"\r\n")]
    [InlineData("WWW-Authenticate: Digest realm=\"hello\", nonce=\"testnonce\"\r\n")]
    public async Task SendsNoNameForTheSystemsCredentials(string fields)
    {
        Platform.RequireLinuxX64();
        SideBySideRun run = await AgreeAsync(() => Asks(fields), SideBySide.Get("/"), h => h.Credentials = CredentialCache.DefaultCredentials);
        Assert.Single(run.Requests);
        // Handed out by the program's own object they are the same ones. (.NET's handler sends an empty name and password then: "Basic Og==".)
        foreach (SideBySideHandler which in SideBySide.Every)
        {
            run = await SideBySide.RunAsync(which, () => Asks(fields), SideBySide.Get("/"),
                h => h.Credentials = new Schemes { ["Basic"] = CredentialCache.DefaultNetworkCredentials, ["Digest"] = CredentialCache.DefaultNetworkCredentials });
            Assert.Equal((which, which == SideBySideHandler.DotNet ? 2 : 1), (which, run.Requests.Count));
        }
    }

    /// <summary>The program's own credentials object is asked for the schemes that the server offers and nothing else, the strongest first, each once for an answer; where it has none for any, the 401 is the program's, its content whole.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task AsksTheProgramOnceForEachScheme()
    {
        Platform.RequireLinuxX64();
        const string Fields = "WWW-Authenticate: Basic realm=\"hello\"\r\nWWW-Authenticate: Digest realm=\"hello\", nonce=\"hello\"\r\nWWW-Authenticate: Other\r\n";
        foreach (SideBySideHandler which in new[] { SideBySideHandler.Workers, SideBySideHandler.Blocking })
        {
            var none = new Schemes();
            SideBySideRun run = await SideBySide.RunAsync(which, () => Asks(Fields), SideBySide.Get("/"), h => h.Credentials = none);
            Assert.Single(run.Requests);
            Assert.Contains("its content: \"no\"", run.Program, StringComparison.Ordinal);
            Assert.Equal(["Digest", "Basic"], none.Asked);

            var basic = new Schemes { ["Basic"] = Right() };
            run = await SideBySide.RunAsync(which, () => Asks(Fields), SideBySide.Get("/"), h => h.Credentials = basic);
            Assert.StartsWith("HTTP/1.1 200", run.Program, StringComparison.Ordinal);
            Assert.Equal(["Digest", "Basic"], basic.Asked);
        }
    }

    /// <summary>Credentials that throw: the program's exception is the program's, as it is, and the connection that the 401 came by serves the next request.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task LetsTheProgramsOwnExceptionOut()
    {
        Platform.RequireLinuxX64();
        await SideBySide.AgreeAsync(() => r => r.Target == "/" ? Refused("WWW-Authenticate: Basic realm=\"hello\"\r\n") : UpstreamReply.Ok("open"), async (client, origin) =>
        {
            FormatException thrown = await Assert.ThrowsAsync<FormatException>(() => client.GetAsync(origin, Ends));
            return $"{thrown.Message}, then {await client.GetStringAsync(new Uri(origin, "/open"), Ends)}";
        }, h => h.Credentials = new Throwing());
    }

    /// <summary>A program's credentials that fail.</summary>
    private sealed class Throwing : ICredentials
    {
        /// <inheritdoc/>
        public NetworkCredential? GetCredential(Uri uri, string authType) => throw new FormatException("no vault here");
    }

    /// <summary>
    /// A refusal that comes to nothing - the program's credentials throw, or the content cannot be read for the digest that the server wants of it - holds its connection no longer than any other: the next request goes, though the server has one connection to give and the
    /// refusal was far from read.
    /// </summary>
    /// <param name="which">Whose handler.</param>
    /// <param name="challenge">The challenge: one that the program's credentials are asked for, or one that only the whole content answers.</param>
    /// <param name="ends">What the request ends with.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(SideBySideHandler.Workers, "Basic realm=\"r\"", "FormatException")]
    [InlineData(SideBySideHandler.Workers, "Digest realm=\"r\", nonce=\"n\", qop=\"auth-int\"", "HttpRequestException: Unknown")]
    [InlineData(SideBySideHandler.Blocking, "Basic realm=\"r\"", "FormatException")]
    [InlineData(SideBySideHandler.Blocking, "Digest realm=\"r\", nonce=\"n\", qop=\"auth-int\"", "HttpRequestException: Unknown")]
    public async Task LetsGoOfARefusalItCannotAnswer(SideBySideHandler which, string challenge, string ends)
    {
        Platform.RequireLinuxX64();
        SideBySideRun run = await SideBySide.RunAsync(which, () => r => r.Target != "/" ? UpstreamReply.Ok("open")
            : UpstreamReply.Raw($"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: {challenge}\r\nContent-Length: 3000000\r\n\r\n{new string('x', 3_000_000)}"), async (client, origin) =>
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, origin) { Content = new StreamContent(new ReadOnce([1, 2, 3])) };
            Exception thrown = await Assert.ThrowsAnyAsync<Exception>(() => client.SendAsync(request, Ends));
            return $"{SideBySide.Describe(thrown)}, then {await client.GetStringAsync(new Uri(origin, "/open"), Ends)}";
        }, h => (h.Credentials, h.MaxConnectionsPerServer) = (challenge.StartsWith("Basic", StringComparison.Ordinal) ? (ICredentials)new Throwing() : Right(), 1));
        Assert.Equal($"{ends}, then open", run.Program);
    }

    /// <summary>
    /// The credentials are nowhere in the request that the program gets back with its answer: .NET's handler leaves the Authorization field there, where a log of the request shows it (Basic's is the password). A field that the program wrote itself is sent as it is, gives way
    /// after a 401, and stays the program's.
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task LeavesNoCredentialsInTheRequest()
    {
        Platform.RequireLinuxX64();
        foreach (SideBySideHandler which in SideBySide.Every)
        {
            SideBySideRun run = await SideBySide.RunAsync(which, () => Asks("WWW-Authenticate: Basic realm=\"hello\"\r\n"), async (client, origin) =>
            {
                using var request = new HttpRequestMessage(HttpMethod.Get, origin);
                using HttpResponseMessage response = await client.SendAsync(request, Ends);
                using var own = new HttpRequestMessage(HttpMethod.Get, origin) { Headers = { Authorization = new("Bearer", "my-token") } };
                using HttpResponseMessage second = await client.SendAsync(own, Ends);
                Assert.Same(request, response.RequestMessage);
                return $"{(int)response.StatusCode} {request.Headers.Authorization?.Scheme ?? "none"}, {(int)second.StatusCode} {own.Headers.Authorization}";
            }, h => h.Credentials = new NetworkCredential("u", "p"));
            string basic = "Basic " + Convert.ToBase64String("u:p"u8);
            Assert.Equal(which == SideBySideHandler.DotNet ? $"401 Basic, 401 {basic}" : "401 none, 401 Bearer my-token", run.Program);
            Assert.Equal([null, basic, "Bearer my-token", basic], run.Requests.Select(r => r.Header("Authorization")));
            Assert.All(run.Requests.Skip(1), r => Assert.Single(r.All("Authorization")));
        }
    }

    /// <summary>A name that Basic and Digest cannot carry - a colon in it, after which a server reads the password, or a control character - is not sent: the 401 is the program's. (.NET's handler sends it, and the server reads another name.)</summary>
    /// <param name="user">The user name.</param>
    /// <param name="scheme">The scheme.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("a:b", "Basic")]
    [InlineData("a\nb", "Basic")]
    [InlineData("a:b", "Digest")]
    public async Task SendsNoNameThatItsSchemeCannotCarry(string user, string scheme)
    {
        Platform.RequireLinuxX64();
        foreach (SideBySideHandler which in SideBySide.Every)
        {
            SideBySideRun run = await SideBySide.RunAsync(which, () => Asks($"WWW-Authenticate: {scheme} realm=\"hello\", nonce=\"n\"\r\n"), SideBySide.Get("/"), h => h.Credentials = new NetworkCredential(user, "p"));
            Assert.Equal((which, which == SideBySideHandler.DotNet ? 2 : 1), (which, run.Requests.Count));
            Assert.StartsWith("HTTP/1.1 401", run.Program, StringComparison.Ordinal);
        }
    }

    /// <summary>
    /// Names and passwords past US-ASCII go in UTF-8, as .NET's handler sends them. Where the server asks for it (charset="UTF-8"), Unicode's form C comes first (RFC 7617 2.1): an accent that was typed on its own reaches the server as the one character that it knows the password by.
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task SendsUtf8InTheFormTheServerAsksFor()
    {
        Platform.RequireLinuxX64();
        // "Zo", an e, a diaeresis of its own; "caf", an e, an acute accent of its own - and each as one character
        const string User = "Zoe\u0308", Password = "cafe\u0301", Composed = "Zo\u00eb", ComposedPassword = "caf\u00e9";
        static string Said(SideBySideRun run) => Encoding.UTF8.GetString(Convert.FromBase64String(run.Requests[1].Header("Authorization")!["Basic ".Length..]));
        foreach (string? charset in new[] { null, "charset=\"UTF-8\"", "charset=utf-8" })
        {
            foreach (SideBySideHandler which in SideBySide.Every)
            {
                SideBySideRun run = await SideBySide.RunAsync(which, () => _ => Refused($"WWW-Authenticate: Basic realm=\"r\"{(charset is null ? "" : ", " + charset)}\r\n"), SideBySide.Get("/"),
                    h => h.Credentials = new NetworkCredential(User, Password));
                Assert.Equal(charset is null || which == SideBySideHandler.DotNet ? $"{User}:{Password}" : $"{Composed}:{ComposedPassword}", Said(run));
            }
        }

        foreach (SideBySideHandler which in new[] { SideBySideHandler.Workers, SideBySideHandler.Blocking })
        {
            var guard = new DigestGuard { User = Composed, Password = ComposedPassword, More = ", charset=UTF-8", Algorithm = "SHA-256" };
            SideBySideRun run = await SideBySide.RunAsync(which, () => guard.Answer, SideBySide.Get("/"), h => h.Credentials = new NetworkCredential(User, Password));
            Assert.StartsWith("HTTP/1.1 200", run.Program, StringComparison.Ordinal);
            Assert.Contains("username*=UTF-8''Zo%C3%AB", run.Requests[1].Header("Authorization"), StringComparison.Ordinal);
        }
    }

    // ---- the content, sent again

    /// <summary>Names, passwords and targets longer than the first room of any buffer they pass through go whole, each scheme's as .NET's handler sends it; and so does a long name that has to be brought into Unicode's form C, which .NET's does not do.</summary>
    /// <param name="challenge">The challenge.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("Basic realm=\"r\"")]
    [InlineData("Digest realm=\"r\", nonce=\"n\", qop=\"auth\"")]
    public async Task SendsLongCredentialsWhole(string challenge)
    {
        Platform.RequireLinuxX64();
        foreach (int length in new[] { 255, 256, 257, 1023, 1024, 6000 })
        {
            string user = new('u', length), password = new('p', length);
            SideBySideRun run = await AgreeAsync(() => r => r.Header("Authorization") is not { } authorization
                ? Refused($"WWW-Authenticate: {challenge}\r\n")
                : UpstreamReply.Ok(CredentialCheck.Wrong(authorization, challenge, user, password, r.Method, r.Target, r.Body) ?? "in"), (client, origin) => client.GetStringAsync(new Uri(origin, new string('t', length)), Ends), h => h.Credentials = new NetworkCredential(user, password));
            Assert.Equal((length, "in"), (length, run.Program));
        }

        foreach (SideBySideHandler which in new[] { SideBySideHandler.Workers, SideBySideHandler.Blocking })
        {
            string typed = string.Concat(Enumerable.Repeat("e\u0301", 1000)), known = new('\u00E9', 1000), asks = challenge + ", charset=\"UTF-8\"";
            SideBySideRun run = await SideBySide.RunAsync(which, () => r => r.Header("Authorization") is not { } authorization
                ? Refused($"WWW-Authenticate: {asks}\r\n")
                : UpstreamReply.Ok(CredentialCheck.Wrong(authorization, asks, known, known, r.Method, r.Target, r.Body) ?? "in"), (client, origin) => client.GetStringAsync(origin, Ends), h => h.Credentials = new NetworkCredential(typed, typed));
            Assert.Equal((which, "in"), (which, run.Program));
        }
    }

    /// <summary>
    /// A request with content is sent whole again (PostRewindableContentUsingAuth_NoPreAuthenticate_Success), a content that can be read once fails there (PostNonRewindableContentUsingAuth_NoPreAuthenticate_ThrowsHttpRequestException), and goes where credentials are sent
    /// unasked (PostNonRewindableContentUsingAuth_PreAuthenticate_Success).
    /// </summary>
    /// <param name="fields">The challenge.</param>
    /// <param name="content">What kind of content.</param>
    /// <param name="known">Whether the server took the credentials for a request before, and the handler sends them unasked.</param>
    /// <param name="succeeds">Whether the request gets through.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("Basic realm=\"r\"", "text", false, true)]
    [InlineData("Basic realm=\"r\"", "seekable", false, true)]
    [InlineData("Basic realm=\"r\"", "once", false, false)]
    [InlineData("Basic realm=\"r\"", "once", true, true)]
    [InlineData("Digest realm=\"r\", nonce=\"n\", qop=\"auth\"", "text", false, true)]
    [InlineData("Digest realm=\"r\", nonce=\"n\", qop=\"auth\"", "seekable", false, true)]
    [InlineData("Digest realm=\"r\", nonce=\"n\", qop=\"auth\"", "once", false, false)]
    public async Task SendsTheContentAgain(string fields, string content, bool known, bool succeeds)
    {
        Platform.RequireLinuxX64();
        fields = $"WWW-Authenticate: {fields}\r\n";
        byte[] octets = Encoding.ASCII.GetBytes(string.Concat(Enumerable.Range(0, 40_000).Select(i => (char)('a' + (i % 26)))));
        SideBySideRun run = await AgreeAsync(() => Asks(fields), async (client, origin) =>
        {
            if (known)
            {
                Assert.Equal("in", await client.GetStringAsync(origin, Ends));
            }

            using HttpContent body = content switch
            {
                "text" => new StringContent(Encoding.ASCII.GetString(octets)),
                "seekable" => new StreamContent(new MemoryStream(octets)),
                _ => new StreamContent(new ReadOnce(octets)),
            };
            using HttpResponseMessage response = await client.PostAsync(origin, body, Ends);
            return $"{(int)response.StatusCode} {await response.Content.ReadAsStringAsync(Ends)}";
        }, h => (h.Credentials, h.PreAuthenticate) = (Right(), known), framing: content != "once");
        Assert.Equal(succeeds ? "200 in" : "HttpRequestException: Unknown", run.Program);
        Assert.All(run.Requests.Where(r => r.Method == "POST"), r => Assert.Equal(octets, r.Body));
        Assert.Equal(known || !succeeds ? 1 : 2, run.Requests.Count(r => r.Method == "POST"));
    }

    /// <summary>A stream that can be read once, from its beginning to its end.</summary>
    /// <param name="octets">What it holds.</param>
    private sealed class ReadOnce(byte[] octets) : MemoryStream(octets)
    {
        /// <inheritdoc/>
        public override bool CanSeek => false;
    }

    /// <summary>A 407 is a proxy's question. From an origin, with no proxy before it, it is an answer as any other, whatever it offers: the program's credentials are for the origin's own 401 (RFC 9110 15.5.8), and with .NET's handler too.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task LeavesAProxysQuestionUnanswered()
    {
        Platform.RequireLinuxX64();
        const string Asks = "Basic realm=\"r\"";
        SideBySideRun run = await AgreeAsync(() => _ => UpstreamReply.Raw($"HTTP/1.1 407 Proxy Authentication Required\r\nWWW-Authenticate: {Asks}\r\nProxy-Authenticate: {Asks}\r\nContent-Length: 2\r\n\r\nno"), async (client, origin) =>
        {
            using HttpResponseMessage response = await client.GetAsync(origin, Ends);
            return $"{(int)response.StatusCode} {await response.Content.ReadAsStringAsync(Ends)}";
        }, h => (h.Credentials, h.PreAuthenticate) = (Right(), true));
        Assert.Equal("407 no", run.Program);
        Assert.Null(Assert.Single(run.Requests).Header("Authorization"));
    }

    /// <summary>
    /// A content that can be read once gets past a challenge with a request that expects 100 (Continue): the server refuses the head alone, so nothing of the content was read, and it goes with the credentials, once. The blocking engine sends no expectation: its content went with
    /// the refused request, and the next one fails, as it does without the expectation.
    /// </summary>
    /// <param name="challenge">The challenge.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("Basic realm=\"r\"")]
    [InlineData("Digest realm=\"r\", nonce=\"n\", qop=\"auth\"")]
    public async Task SendsWhatIsReadOnceWhereItsHeadIsRefusedFirst(string challenge)
    {
        Platform.RequireLinuxX64();
        byte[] octets = [.. Enumerable.Range(0, 40_000).Select(i => (byte)(i * 13))];
        string name = challenge.StartsWith("Basic", StringComparison.Ordinal) ? $"{Domain}\\{User}" : User;
        foreach (SideBySideHandler which in SideBySide.Every)
        {
            var seen = new ConcurrentQueue<string>();
            using var server = new RawUpstream((socket, _) =>
            {
                var reader = new RequestReader(socket);
                while (reader.ReadHead())
                {
                    string? authorization = reader.Field("Authorization");
                    socket.Send(Encoding.ASCII.GetBytes(authorization is null ? $"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: {challenge}\r\nContent-Length: 0\r\n\r\n" : "HTTP/1.1 100 Continue\r\n\r\n"));
                    // null where the client closes its connection in place of sending it
                    byte[]? content = reader.ReadBody();
                    if (authorization is null)
                    {
                        seen.Enqueue(content is null ? "refused" : "refused with its content");
                        continue;
                    }

                    seen.Enqueue(CredentialCheck.Wrong(authorization, challenge[(challenge.IndexOf(' ', StringComparison.Ordinal) + 1)..], name, Password, "POST", "/", content ?? [])
                        ?? (content.AsSpan().SequenceEqual(octets) ? "in" : "in, with another content"));
                    socket.Send("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nin"u8);
                }
            });
            using HttpClient client = SideBySide.Client(which, h => (h.Credentials, h.Expect100ContinueTimeout) = (Right(), TimeSpan.FromSeconds(20)));
            using var request = new HttpRequestMessage(HttpMethod.Post, $"http://127.0.0.1:{server.Port}/") { Content = new StreamContent(new ReadOnce(octets)), Headers = { ExpectContinue = true } };
            string[] expected = which == SideBySideHandler.Blocking ? ["refused with its content"] : ["in", "refused"];
            if (which == SideBySideHandler.Blocking)
            {
                await Assert.ThrowsAsync<HttpRequestException>(() => client.SendAsync(request, Ends));
            }
            else
            {
                using HttpResponseMessage response = await client.SendAsync(request, Ends);
                Assert.Equal((which, "in"), (which, await response.Content.ReadAsStringAsync(Ends)));
            }

            // (the refused connection's end may reach the server after all the rest)
            SpinWait.SpinUntil(() => seen.Count >= expected.Length, 20_000);
            Assert.Equal((which, string.Join(" ", expected)), (which, string.Join(" ", seen.Order(StringComparer.Ordinal))));
        }
    }

    /// <summary>
    /// A server that takes nothing but answers which cover the content (qop=auth-int) gets the digest of the octets that are sent, whatever they are and wherever they come from. .NET's handler hashes them read as text, which is right for text alone; and it cannot read a
    /// content twice that is read once, as nobody can.
    /// </summary>
    /// <param name="algorithm">The algorithm.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("MD5")]
    [InlineData("SHA-256-sess")]
    public async Task CoversTheContentWhereTheServerWantsThat(string algorithm)
    {
        Platform.RequireLinuxX64();
        string fields = $"WWW-Authenticate: Digest realm=\"r\", nonce=\"n\", algorithm={algorithm}, qop=\"auth-int\"\r\n";
        byte[] octets = Enumerable.Range(0, 70_000).Select(i => (byte)(i * 7)).ToArray();
        foreach (SideBySideHandler which in SideBySide.Every)
        {
            foreach ((Func<HttpContent?> make, bool text) in new (Func<HttpContent?>, bool)[]
                     {
                         (() => new ByteArrayContent(octets), false), (() => new StreamContent(new MemoryStream(octets)), false), (() => new StringContent("only text"), true), (() => null, true),
                     })
            {
                SideBySideRun run = await SideBySide.RunAsync(which, () => Asks(fields), SideBySide.Send(origin => new HttpRequestMessage(HttpMethod.Post, origin) { Content = make() }), h => h.Credentials = Right());
                Assert.Equal((which, text, which != SideBySideHandler.DotNet || text), (which, text, run.Program.StartsWith("HTTP/1.1 200", StringComparison.Ordinal)));
                Assert.Contains("qop=auth-int", run.Requests[1].Header("Authorization"), StringComparison.Ordinal);
            }

            SideBySideRun once = await SideBySide.RunAsync(which, () => Asks(fields), SideBySide.Send(origin => new HttpRequestMessage(HttpMethod.Post, origin) { Content = new StreamContent(new ReadOnce(octets)) }),
                h => h.Credentials = Right());
            Assert.Single(once.Requests);
            Assert.Equal(which == SideBySideHandler.DotNet ? "InvalidOperationException" : "HttpRequestException: Unknown", once.Program);
        }
    }

    /// <summary>A content that writes something else each time, as one that has the time in it.</summary>
    private sealed class Changing : HttpContent
    {
        /// <summary>How often it was written.</summary>
        private int times;

        /// <inheritdoc/>
        protected override Task SerializeToStreamAsync(Stream stream, System.Net.TransportContext? context) => stream.WriteAsync(Encoding.ASCII.GetBytes($"written {++times} times")).AsTask();

        /// <inheritdoc/>
        protected override bool TryComputeLength(out long length)
        {
            length = 0;
            return false;
        }
    }

    /// <summary>
    /// Where a session is kept whose server wants contents covered, a request's first sending is covered already. A content that can be read once is sent then, though it was read for its digest before: it is kept in memory meanwhile. And one that writes something else each
    /// time is sent as it was when it was hashed.
    /// </summary>
    /// <param name="which">Whose handler. (.NET's keeps no session.)</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(SideBySideHandler.Workers)]
    [InlineData(SideBySideHandler.Blocking)]
    public async Task CoversAContentThatIsReadOnce(SideBySideHandler which)
    {
        Platform.RequireLinuxX64();
        const string Fields = "WWW-Authenticate: Digest realm=\"r\", nonce=\"n\", qop=\"auth-int\"\r\n";
        byte[] octets = [.. Enumerable.Range(0, 70_000).Select(i => (byte)(i * 7))];
        SideBySideRun run = await SideBySide.RunAsync(which, () => Asks(Fields), async (client, origin) =>
        {
            Assert.Equal("in", await client.GetStringAsync(origin, Ends));
            using HttpResponseMessage once = await client.PostAsync(origin, new StreamContent(new ReadOnce(octets)), Ends);
            using HttpResponseMessage changing = await client.PostAsync(origin, new Changing(), Ends);
            return $"{(int)once.StatusCode} {(int)changing.StatusCode}";
        }, h => (h.Credentials, h.PreAuthenticate) = (Right(), true));
        Assert.Equal("200 200", run.Program);
        Assert.Equal(["GET", "GET", "POST", "POST"], run.Requests.Select(r => r.Method));
        Assert.Equal(octets, run.Requests[2].Body);
        Assert.Equal("written 1 times"u8.ToArray(), run.Requests[3].Body);
    }

    // ---- what goes unasked: PreAuthenticate

    /// <summary>A program's credentials by place: the server's port is known only once it listens, so the cache is filled by the program.</summary>
    /// <param name="scheme">The scheme they are for; null for credentials without a place.</param>
    /// <returns>The settings, and what the program does first.</returns>
    private static (Action<SocketsHttpHandler> Settings, Action<Uri> Begin) PreAuthenticating(string? scheme)
    {
        CredentialCache? cache = null;
        return (h =>
        {
            h.PreAuthenticate = true;
            h.Credentials = scheme is null ? Right() : cache = [];
        }, origin => cache?.Add(origin, scheme!, Right()));
    }

    /// <summary>Nothing goes to a server that never asked (PreAuthenticate_NoPreviousAuthenticatedRequests_NoCredentialsSent).</summary>
    /// <param name="scheme">What the program's credentials are for.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(null)]
    [InlineData("Basic")]
    [InlineData("Digest")]
    [InlineData("NTLM")]
    [InlineData("Kerberos")]
    [InlineData("Negotiate")]
    public async Task SendsNothingToWhoeverNeverAsked(string? scheme)
    {
        Platform.RequireLinuxX64();
        (Action<SocketsHttpHandler> settings, Action<Uri> begin) = PreAuthenticating(scheme);
        SideBySideRun run = await AgreeAsync(() => _ => UpstreamReply.Ok("hello world"), async (client, origin) =>
        {
            begin(origin);
            return string.Join(" ", await client.GetStringAsync(origin, Ends), await client.GetStringAsync(origin, Ends), await client.GetStringAsync(origin, Ends));
        }, settings);
        Assert.Equal(3, run.Requests.Count);
        Assert.All(run.Requests, r => Assert.Null(r.Header("Authorization")));
    }

    /// <summary>What a server took goes with the next request at once (PreAuthenticate_FirstRequestNoHeaderAndAuthenticates_SecondRequestPreauthenticates).</summary>
    /// <param name="scheme">What the program's credentials are for.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(null)]
    [InlineData("Basic")]
    [Requirement("RFC7617-2.2-p2#1", "RFC9110-11.5-3")]
    public async Task SendsBasicUnaskedOnceItWasTaken(string? scheme)
    {
        Platform.RequireLinuxX64();
        (Action<SocketsHttpHandler> settings, Action<Uri> begin) = PreAuthenticating(scheme);
        SideBySideRun run = await AgreeAsync(() => Asks("WWW-Authenticate: Basic realm=\"hello\"\r\n"), async (client, origin) =>
        {
            begin(origin);
            return $"{await client.GetStringAsync(origin, Ends)} {await client.GetStringAsync(origin, Ends)}";
        }, settings);
        Assert.Equal("in in", run.Program);
        Assert.Equal([false, true, true], run.Requests.Select(r => r.Header("Authorization") is not null));
    }

    /// <summary>Every status but 401 (and a proxy's 407) says that the credentials were taken: the resource may not be there, the server may have failed, but it knew who asked (PreAuthenticate_FirstRequestNoHeader_SecondRequestVariousStatusCodes_ThirdRequestPreauthenticates).</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task TakesEveryOtherStatusForAWelcome()
    {
        Platform.RequireLinuxX64();
        int[] statuses = [200, 201, 202, 203, 204, 205, 206, 207, 208, 226, 300, 304, 305, 306, 400, 402, 403, 404, 405, 406, 408, 409, 410, 411, 412, 413, 414, 415, 416, 417, 421, 422, 423, 424, 426, 428, 429, 431, 451,
            500, 501, 502, 503, 504, 505, 506, 507, 508, 510, 511];
        await Task.WhenAll(statuses.Select(async status =>
        {
            using var known = new HttpResponseMessage((HttpStatusCode)status);
            string answer = $"HTTP/1.1 {status} {known.ReasonPhrase}\r\nContent-Length: 0\r\n\r\n";
            SideBySideRun run = await AgreeAsync(() => r => r.Header("Authorization") is null ? Refused("WWW-Authenticate: Basic realm=\"hello\"\r\n") : r.Target == "/" ? UpstreamReply.Raw(answer) : UpstreamReply.Ok("hello world"),
                async (client, origin) =>
                {
                    using HttpResponseMessage response = await client.GetAsync(origin, Ends);
                    return $"{(int)response.StatusCode} {await client.GetStringAsync(new Uri(origin, "/again"), Ends)}";
                }, h => (h.PreAuthenticate, h.Credentials, h.AllowAutoRedirect) = (true, Right(), false));
            Assert.Equal($"{status} hello world", run.Program);
            Assert.Equal(3, run.Requests.Count);
            Assert.NotNull(run.Requests[2].Header("Authorization"));
        }));
    }

    /// <summary>
    /// Basic's credentials go unasked to the space around the path that took them, and nowhere else (PreAuthenticate_AuthenticatedUrl_ThenTryDifferentUrl_SendsAuthHeaderOnlyIfPrefixMatches). .NET's handler takes "/something" for the beginning of "/somethingelse/" and has no
    /// eye for case; ours keeps to whole segments, as RFC 7617 2.2 has it, for the neighbour may be somebody else's.
    /// </summary>
    /// <param name="first">The path that took them.</param>
    /// <param name="second">The path asked for next.</param>
    /// <param name="theirs">Whether .NET's handler sends them there unasked.</param>
    /// <param name="ours">Whether ours does.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("/something/hello.html", "/something/hello.html", true, true)]
    [InlineData("/something/hello.html", "/something/world.html", true, true)]
    [InlineData("/something/hello.html", "/something/", true, true)]
    [InlineData("/something/hello.html", "/something/deeper/still.html?a=b", true, true)]
    [InlineData("/something/hello.html?a=/b/c", "/something/world.html", true, true)]
    [InlineData("/something/hello.html", "/", false, false)]
    [InlineData("/something/hello.html", "/hello.html", false, false)]
    [InlineData("/something/hello.html", "/world.html", false, false)]
    [InlineData("/something/hello.html", "/another/", false, false)]
    [InlineData("/something/hello.html", "/another/hello.html", false, false)]
    [InlineData("/something/hello.html", "/somethingelse/hello.html", true, false)]
    [InlineData("/something/hello.html", "/SomeThing/hello.html", true, false)]
    [Requirement("RFC7617-2.2-p1")]
    public async Task SendsBasicUnaskedWithinItsSpace(string first, string second, bool theirs, bool ours)
    {
        Platform.RequireLinuxX64();
        foreach (SideBySideHandler which in SideBySide.Every)
        {
            SideBySideRun run = await SideBySide.RunAsync(which, () => Asks("WWW-Authenticate: Basic realm=\"hello\"\r\n"),
                async (client, origin) => $"{await client.GetStringAsync(new Uri(origin, first), Ends)} {await client.GetStringAsync(new Uri(origin, second), Ends)}", h => (h.PreAuthenticate, h.Credentials) = (true, Right()));
            Assert.Equal("in in", run.Program);
            Assert.Equal((which, which == SideBySideHandler.DotNet ? theirs : ours), (which, run.Requests[2].Header("Authorization") is not null));
        }
    }

    /// <summary>Credentials that were taken, went unasked and were refused are not sent a second time (PreAuthenticate_SuccessfulBasicButThenFails_DoesntLoopInfinitely), and a server that wants Digest then gets it (PreAuthenticate_SuccessfulBasic_ThenDigestChallenged).</summary>
    /// <param name="then">What the server asks from its third request on.</param>
    /// <param name="requests">How many requests it reads in all.</param>
    /// <param name="status">What the second answer is.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("Basic realm=\"hello\"", 3, 401)]
    [InlineData("Digest realm=\"hello\", nonce=\"testnonce\"", 4, 200)]
    public async Task AnswersARefusalOfWhatWentUnasked(string then, int requests, int status)
    {
        Platform.RequireLinuxX64();
        SideBySideRun run = await AgreeAsync(() =>
        {
            int count = 0;
            return r => ++count <= 2 ? Asks("WWW-Authenticate: Basic realm=\"hello\"\r\n")(r)
                : then.StartsWith("Digest", StringComparison.Ordinal) && r.Header("Authorization")!.StartsWith("Digest", StringComparison.Ordinal) ? Asks($"WWW-Authenticate: {then}\r\n")(r) : Refused($"WWW-Authenticate: {then}\r\n");
        }, async (client, origin) =>
        {
            Assert.Equal("in", await client.GetStringAsync(origin, Ends));
            using HttpResponseMessage response = await client.GetAsync(origin, Ends);
            return ((int)response.StatusCode).ToString(CultureInfo.InvariantCulture);
        }, h => (h.PreAuthenticate, h.Credentials) = (true, Right()));
        Assert.Equal(status.ToString(CultureInfo.InvariantCulture), run.Program);
        Assert.Equal(requests, run.Requests.Count);
        Assert.StartsWith("Basic ", run.Requests[2].Header("Authorization"), StringComparison.Ordinal);
    }

    /// <summary>A program whose credentials change: what is kept is sent, refused, and the new ones take its place (HttpClientHandlerTest.BasicAuth.cs, RefreshesPreAuthCredentialsOnChange).</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task TakesNewCredentialsForOldOnes()
    {
        Platform.RequireLinuxX64();
        string password = "";                                               // the user's, at the server and at the program's side
        var credentials = new Schemes();
        SideBySideRun run = await AgreeAsync(
            () => r => r.Header("Authorization") == "Basic " + Convert.ToBase64String(Encoding.ASCII.GetBytes($"u:{password}")) ? UpstreamReply.Ok("in") : Refused("WWW-Authenticate: Basic realm=\"hello\"\r\n"),
            async (client, origin) =>
            {
                string all = "";
                foreach (string now in new[] { "one", "one", "two", "two" })
                {
                    if (password != now)
                    {
                        (password, credentials["Basic"]) = (now, new NetworkCredential("u", now));
                    }

                    all += await client.GetStringAsync(origin, Ends);
                }

                return all;
            }, h => (h.PreAuthenticate, h.Credentials) = (true, credentials));
        Assert.Equal("inininin", run.Program);
        string Sent(string which) => "Basic " + Convert.ToBase64String(Encoding.ASCII.GetBytes($"u:{which}"));
        // refused and answered; unasked; unasked with the old one, refused and answered with the new one; which goes unasked then
        Assert.Equal([null, Sent("one"), Sent("one"), Sent("one"), Sent("two"), Sent("two")], run.Requests.Select(r => r.Header("Authorization")));
    }

    /// <summary>What a server refused is not kept: the next request comes as the first did, with nothing, though PreAuthenticate is on.</summary>
    /// <param name="challenge">The challenge.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("Basic realm=\"hello\"")]
    [InlineData("Digest realm=\"hello\", nonce=\"testnonce\", qop=\"auth\"")]
    public async Task KeepsNothingThatWasRefused(string challenge)
    {
        Platform.RequireLinuxX64();
        SideBySideRun run = await AgreeAsync(() => _ => Refused($"WWW-Authenticate: {challenge}\r\n"), async (client, origin) =>
        {
            using HttpResponseMessage first = await client.GetAsync(origin, Ends), second = await client.GetAsync(origin, Ends);
            return $"{(int)first.StatusCode} {(int)second.StatusCode}";
        }, h => (h.PreAuthenticate, h.Credentials) = (true, Right()));
        Assert.Equal("401 401", run.Program);
        Assert.Equal([false, true, false, true], run.Requests.Select(r => r.Header("Authorization") is not null));
    }

    /// <summary>A program's own credentials by place. (A <see cref="CredentialCache"/> would be asked again before each request, and say itself which are for it.)</summary>
    /// <param name="of">The credentials for a place.</param>
    private sealed class Places(Func<Uri, NetworkCredential?> of) : ICredentials
    {
        /// <inheritdoc/>
        public NetworkCredential? GetCredential(Uri uri, string authType) => of(uri);
    }

    /// <summary>
    /// A site whose one folder lets in others than the rest of it, read here and there in turn: each request carries what is for the closest space, whichever was taken last, and nothing is refused after the first time. As with .NET's handler, which keeps Basic's alone.
    /// Digest's server names its next nonce with each answer, so that every session is soon another one, for the same space.
    /// </summary>
    /// <param name="wide">What the server asks for, but for one folder.</param>
    /// <param name="narrow">What it asks for in that.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("Basic realm=\"r\"", "Basic realm=\"s\"")]
    [InlineData("Digest realm=\"r\", nonce=\"n\", qop=\"auth\"", "Digest realm=\"s\", domain=\"/deeper/\", nonce=\"m\", qop=\"auth\"")]
    [InlineData("Digest realm=\"r\", domain=\"/abc/ http://127.0.0.1:PORT/\", nonce=\"n\", qop=\"auth\"", "Digest realm=\"s\", domain=\"/n /deeper/\", nonce=\"m\", qop=\"auth\"")]
    public async Task SendsWhatIsForTheClosestSpace(string wide, string narrow)
    {
        Platform.RequireLinuxX64();
        string scheme = wide.Split(' ')[0];
        foreach (SideBySideHandler which in SideBySide.Every)
        {
            if (which == SideBySideHandler.DotNet && scheme == "Digest")
            {
                continue;
            }

            NetworkCredential one = new("one", Password), two = new("two", Password);
            SideBySideRun run = await SideBySide.RunAsync(which, () => r =>
            {
                bool deeper = r.Target.StartsWith("/deeper/", StringComparison.Ordinal);
                string challenge = (deeper ? narrow : wide).Replace("127.0.0.1:PORT", r.Header("Host"), StringComparison.Ordinal);
                return r.Header("Authorization") is { } sent && CredentialCheck.Wrong(sent, challenge[(scheme.Length + 1)..], deeper ? "two" : "one", Password, r.Method, r.Target, r.Body) is null
                    ? UpstreamReply.Ok("in", scheme == "Digest" ? $"Authentication-Info: nextnonce=\"{(deeper ? "m" : "n")}\"" : "") : Refused($"WWW-Authenticate: {challenge}\r\n");
            }, async (client, origin) =>
            {
                string all = "";
                foreach (string path in new[] { "/deeper/a", "/a?b=/c/d/e/f/g", "/deeper/b", "/b", "/deeper/still/c" })
                {
                    all += await client.GetStringAsync(new Uri(origin, path), Ends);
                }

                return all;
            }, h => (h.PreAuthenticate, h.Credentials) = (true, new Places(uri => uri.AbsolutePath.StartsWith("/deeper/", StringComparison.Ordinal) ? two : one)));
            Assert.Equal((which, "ininininin"), (which, run.Program));
            Assert.Equal((which, "none some none some some some some"), (which, string.Join(' ', run.Requests.Select(r => r.Header("Authorization") is null ? "none" : "some"))));
        }
    }

    /// <summary>
    /// What was refused goes for all of its space once others were taken in its place, though theirs is a part of it: nobody can tell any more where it is still good, and what goes nowhere unasked costs a refusal, where a wrong password may cost the account. As with .NET's
    /// handler, which keeps Basic's alone.
    /// </summary>
    /// <param name="wide">What the server asks for at first, for all of its paths.</param>
    /// <param name="narrow">What it asks for below /deeper/, where another user is let in.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("Basic realm=\"r\"", "Basic realm=\"s\"")]
    [InlineData("Digest realm=\"r\", domain=\"/\", nonce=\"n\", qop=\"auth\"", "Digest realm=\"s\", domain=\"/deeper/\", nonce=\"m\", qop=\"auth\"")]
    public async Task DropsWhatWasRefusedForAllItsSpace(string wide, string narrow)
    {
        Platform.RequireLinuxX64();
        string scheme = wide.Split(' ')[0];
        foreach (SideBySideHandler which in SideBySide.Every)
        {
            if (which == SideBySideHandler.DotNet && scheme == "Digest")
            {
                continue;
            }

            var credentials = new Schemes();
            SideBySideRun run = await SideBySide.RunAsync(which, () => r =>
            {
                (string user, string challenge) = r.Target.StartsWith("/deeper/", StringComparison.Ordinal) ? ("two", narrow) : ("one", wide);
                return r.Header("Authorization") is { } sent && CredentialCheck.Wrong(sent, challenge[(scheme.Length + 1)..], user, Password, r.Method, r.Target, r.Body) is null
                    ? UpstreamReply.Ok("in") : Refused($"WWW-Authenticate: {challenge}\r\n");
            }, async (client, origin) =>
            {
                string all = "";
                foreach ((string path, string user) in new[] { ("/a", "one"), ("/deeper/b", "two"), ("/a", "one") })
                {
                    credentials[scheme] = new NetworkCredential(user, Password);
                    all += await client.GetStringAsync(new Uri(origin, path), Ends);
                }

                return all;
            }, h => (h.PreAuthenticate, h.Credentials) = (true, credentials));
            Assert.Equal((which, "ininin"), (which, run.Program));
            // refused and let in; unasked with the first user's, refused and let in with the second's; and the first one's go unasked no more
            Assert.Equal((which, "none some some some none some"), (which, string.Join(' ', run.Requests.Select(r => r.Header("Authorization") is null ? "none" : "some"))));
        }
    }

    /// <summary>
    /// Credentials that the program took out of its <see cref="CredentialCache"/> are not sent any more: its user logged out. .NET's handler goes on sending them until the server refuses them.
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task ForgetsWhatTheProgramTookOut()
    {
        Platform.RequireLinuxX64();
        foreach (SideBySideHandler which in SideBySide.Every)
        {
            CredentialCache cache = [];
            SideBySideRun run = await SideBySide.RunAsync(which, () => r => r.Header("Authorization") is null && r.Target != "/open" ? Refused("WWW-Authenticate: Basic realm=\"hello\"\r\n") : UpstreamReply.Ok("ok"), async (client, origin) =>
            {
                cache.Add(origin, "Basic", Right());
                await client.GetStringAsync(origin, Ends);
                await client.GetStringAsync(new Uri(origin, "/open"), Ends);
                cache.Remove(origin, "Basic");
                await client.GetStringAsync(new Uri(origin, "/open"), Ends);
                return "";
            }, h => (h.PreAuthenticate, h.Credentials) = (true, cache));
            Assert.Equal((which, true, which == SideBySideHandler.DotNet), (which, run.Requests[2].Header("Authorization") is not null, run.Requests[3].Header("Authorization") is not null));
        }
    }

    /// <summary>
    /// What a program writes into a request's Authorization field itself is sent, though the handler has credentials for that place: a bearer token beside a password. .NET's handler writes its own over it. And another server at the same address, named by the request's own
    /// Host field, is another place: .NET's sends it the first one's password.
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task KeepsToTheRequestAndItsServer()
    {
        Platform.RequireLinuxX64();
        foreach (SideBySideHandler which in SideBySide.Every)
        {
            SideBySideRun run = await SideBySide.RunAsync(which, () => r => r.Header("Authorization") is null && r.Header("Host") != "other.example" ? Refused("WWW-Authenticate: Basic realm=\"hello\"\r\n") : UpstreamReply.Ok("ok"), async (client, origin) =>
            {
                await client.GetStringAsync(origin, Ends);
                using var own = new HttpRequestMessage(HttpMethod.Get, origin) { Headers = { Authorization = new("Bearer", "my-token") } };
                (await client.SendAsync(own, Ends)).Dispose();
                using var other = new HttpRequestMessage(HttpMethod.Get, origin) { Headers = { Host = "other.example" } };
                (await client.SendAsync(other, Ends)).Dispose();
                return "";
            }, h => (h.PreAuthenticate, h.Credentials) = (true, Right()));
            bool dotnet = which == SideBySideHandler.DotNet;
            Assert.Equal((which, dotnet ? "Basic" : "Bearer"), (which, run.Requests[2].Header("Authorization")!.Split(' ')[0]));
            Assert.Equal((which, dotnet), (which, run.Requests[3].Header("Authorization") is not null));
        }
    }

    /// <summary>What one server took goes to no other: not to another port of the same host, nor to the same address and port by another name, which may be another server's. With .NET's handler too, each of whose pools of connections keeps its own.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task KeepsWhatAServerTookToThatServer()
    {
        Platform.RequireLinuxX64();
        foreach (SideBySideHandler which in SideBySide.Every)
        {
            using var other = new ScriptedUpstream(_ => UpstreamReply.Ok("open"));
            SideBySideRun run = await SideBySide.RunAsync(which, () => r => r.Header("Authorization") is null && r.Target == "/" ? Refused("WWW-Authenticate: Basic realm=\"hello\"\r\n") : UpstreamReply.Ok("ok"), async (client, origin) =>
            {
                string all = await client.GetStringAsync(origin, Ends);
                all += await client.GetStringAsync(new UriBuilder(origin) { Host = "localhost", Path = "/open" }.Uri, Ends);
                all += await client.GetStringAsync(new Uri($"http://127.0.0.1:{other.Port}/"), Ends);
                return all + await client.GetStringAsync(new Uri(origin, "/open"), Ends);
            }, h => (h.PreAuthenticate, h.Credentials) = (true, Right()));
            Assert.Equal((which, "okokopenok"), (which, run.Program));
            Assert.Equal((which, "none some none some"), (which, string.Join(' ', run.Requests.Select(r => r.Header("Authorization") is null ? "none" : "some"))));
            Assert.Null(Assert.Single(other.Requests).Header("Authorization"));
        }
    }

    // ---- a Digest session, kept

    /// <summary>
    /// With PreAuthenticate a Digest session is kept for its space and counted on: one refusal, then every request goes in at its first try, each with the next count of the server's nonce. .NET's handler has each request refused first, and uses each nonce once.
    /// </summary>
    /// <param name="algorithm">The algorithm.</param>
    /// <param name="next">Whether the server names its next nonce with every answer.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(null, false)]
    [InlineData("MD5-sess", true)]
    [InlineData("SHA-256", true)]
    [InlineData("SHA-256-sess", false)]
    [Requirement("RFC7616-3.6-p3#1", "RFC7616-3.6-p3#2", "RFC7616-3.5-p5#2")]
    public async Task KeepsADigestSession(string? algorithm, bool next)
    {
        Platform.RequireLinuxX64();
        foreach (SideBySideHandler which in SideBySide.Every)
        {
            var guard = new DigestGuard { Algorithm = algorithm, NextNonce = next, Proof = true };
            SideBySideRun run = await SideBySide.RunAsync(which, () => guard.Answer, async (client, origin) =>
            {
                string all = "";
                for (int i = 0; i < 5; i++)
                {
                    all += await client.GetStringAsync(new Uri(origin, $"/{i}?q={i}"), Ends);
                }

                return all;
            }, h => (h.PreAuthenticate, h.Credentials) = (true, Right()));
            Assert.Equal("ininininin", run.Program);
            Assert.Empty(guard.Violations);
            Assert.Equal((which, which == SideBySideHandler.DotNet ? 5 : 1), (which, guard.Refusals));
            if (which != SideBySideHandler.DotNet)
            {
                Assert.Equal(next ? ["00000001", "00000001", "00000001", "00000001", "00000001"] : ["00000001", "00000002", "00000003", "00000004", "00000005"],
                    run.Requests.Skip(1).Select(r => CredentialCheck.Parameters(r.Header("Authorization")!)["nc"]));
            }
        }
    }

    /// <summary>Without PreAuthenticate ours does as .NET's: every request is refused first, and answered with the nonce that came.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task KeepsNoSessionUnlessAskedTo()
    {
        Platform.RequireLinuxX64();
        SideBySideRun run = await AgreeAsync(() => new DigestGuard().Answer, async (client, origin) => $"{await client.GetStringAsync(origin, Ends)} {await client.GetStringAsync(origin, Ends)}", h => h.Credentials = Right());
        Assert.Equal(4, run.Requests.Count);
        Assert.Equal([null, "nonce-1", null, "nonce-2"], run.Requests.Select(r => r.Header("Authorization") is { } a ? CredentialCheck.Parameters(a)["nonce"] : null));
    }

    /// <summary>
    /// A nonce that grew old (stale=true), and a server that forgot its nonces and cannot say so: the password is right all the same, so the request goes once more with the new challenge, and the session goes on with that one.
    /// </summary>
    /// <param name="forgets">Whether the server forgets them.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task GoesOnAfterAnOldNonce(bool forgets)
    {
        Platform.RequireLinuxX64();
        foreach (SideBySideHandler which in new[] { SideBySideHandler.Workers, SideBySideHandler.Blocking })
        {
            var guard = new DigestGuard { Uses = forgets ? int.MaxValue : 2, Qop = "auth" };
            SideBySideRun run = await SideBySide.RunAsync(which, () => guard.Answer, async (client, origin) =>
            {
                string all = "";
                for (int i = 0; i < 6; i++)
                {
                    if (forgets && i is 2 or 4)
                    {
                        guard.Forget();
                    }

                    all += await client.GetStringAsync(origin, Ends);
                }

                return all;
            }, h => (h.PreAuthenticate, h.Credentials) = (true, Right()));
            Assert.Equal("inininininin", run.Program);
            Assert.Empty(guard.Violations);
            Assert.Equal((which, 3, 9), (which, guard.Refusals, run.Requests.Count));
        }
    }

    /// <summary>A server that calls every nonce old: the request is sent three times at most, and the last 401 is the program's (RFC 7616 3.3: whoever looped here would loop for good). .NET's handler does the same.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task StopsWhereEveryNonceIsOld()
    {
        Platform.RequireLinuxX64();
        SideBySideRun run = await AgreeAsync(() =>
        {
            int count = 0;
            return _ => Refused($"WWW-Authenticate: Digest realm=\"r\", nonce=\"n{++count}\", qop=\"auth\", stale=true\r\n");
        }, SideBySide.Get("/"), h => h.Credentials = Right());
        Assert.Equal(3, run.Requests.Count);
        Assert.StartsWith("HTTP/1.1 401", run.Program, StringComparison.Ordinal);
    }

    /// <summary>
    /// A wrong proof (rspauth): whoever answered does not know the password. The answer is the program's all the same - a server need not prove anything, and the RFC names no consequence -, but nothing is learnt from it: no next nonce, and the session ends, so that the next
    /// request asks anew.
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task LearnsNothingFromAWrongProof()
    {
        Platform.RequireLinuxX64();
        foreach (SideBySideHandler which in new[] { SideBySideHandler.Workers, SideBySideHandler.Blocking })
        {
            var guard = new DigestGuard { Proof = true };
            SideBySideRun run = await SideBySide.RunAsync(which, () => guard.Answer, async (client, origin) =>
            {
                string all = await client.GetStringAsync(origin, Ends) + await client.GetStringAsync(origin, Ends);
                guard.Proof = false;
                all += await client.GetStringAsync(origin, Ends);           // in the session, which its answer ends
                all += await client.GetStringAsync(origin, Ends);           // refused, answered - and the new session ends at once
                guard.Proof = true;
                return all + await client.GetStringAsync(origin, Ends) + await client.GetStringAsync(origin, Ends);
            }, h => (h.PreAuthenticate, h.Credentials) = (true, Right()));
            Assert.Equal("inininininin", run.Program);
            Assert.Equal([false, true, true, true, false, true, false, true, true], run.Requests.Select(r => r.Header("Authorization") is not null));
        }
    }

    /// <summary>A session goes unasked to its protection space alone (domain), or to the whole origin where the challenge names none.</summary>
    /// <returns>The test.</returns>
    [Fact]
    [Requirement("RFC7616-3.3-p5#1", "RFC7616-3.3-p5#2")]
    public async Task KeepsADigestSessionToItsSpace()
    {
        Platform.RequireLinuxX64();
        foreach (SideBySideHandler which in new[] { SideBySideHandler.Workers, SideBySideHandler.Blocking })
        {
            foreach (string more in new[] { "", ", domain=\"/in /also/here http://elsewhere.example/\"" })
            {
                var guard = new DigestGuard { More = more };
                SideBySideRun run = await SideBySide.RunAsync(which, () => guard.Answer, async (client, origin) =>
                {
                    string all = "";
                    foreach (string path in new[] { "/in/a", "/in/b", "/also/here", "/out" })
                    {
                        all += await client.GetStringAsync(new Uri(origin, path), Ends);
                    }

                    return all;
                }, h => (h.PreAuthenticate, h.Credentials) = (true, Right()));
                Assert.Equal("inininin", run.Program);
                Assert.Equal([false, true, true, true, .. more.Length == 0 ? new[] { true } : [false, true]], run.Requests.Select(r => r.Header("Authorization") is not null));
            }
        }
    }

    /// <summary>Many requests at once in one session: each has a count of its own, and the server, which takes none twice, lets them all in.</summary>
    /// <param name="next">Whether the server names its next nonce with every answer: then only one request of those under way has the good one.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task CountsOnUnderManyRequestsAtOnce(bool next)
    {
        Platform.RequireLinuxX64();
        foreach (SideBySideHandler which in new[] { SideBySideHandler.Workers, SideBySideHandler.Blocking })
        {
            var guard = new DigestGuard { NextNonce = next, Algorithm = "SHA-256-sess", Proof = true };
            SideBySideRun run = await SideBySide.RunAsync(which, () => guard.Answer, async (client, origin) =>
            {
                await client.GetStringAsync(origin, Ends);
                string[] all = await Task.WhenAll(Enumerable.Range(0, 200).Select(async i =>
                {
                    await Task.Yield();
                    using HttpResponseMessage response = await client.GetAsync(new Uri(origin, $"/{i}"), Ends);
                    return ((int)response.StatusCode).ToString(CultureInfo.InvariantCulture);
                }));
                return string.Join(" ", all.Distinct());
            }, h => (h.PreAuthenticate, h.Credentials, h.MaxConnectionsPerServer) = (true, Right(), 16));
            Assert.Empty(guard.Violations);
            // (a request is answered three times at most: with a next nonce at every answer some of so many find every nonce old by the time they arrive)
            Assert.Equal(next ? "200" : "200", run.Program.Split(' ')[0]);
            if (!next)
            {
                Assert.Equal(("200", 1), (run.Program, guard.Refusals));
            }
        }
    }

    // ---- a request that a redirect led here

    /// <summary>The mark that the redirects' stage leaves where the program's credentials name no place: the 401 is the program's, and nothing goes unasked either.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task GivesNothingToAPlaceItWasSentTo()
    {
        Platform.RequireLinuxX64();
        foreach (SideBySideHandler which in new[] { SideBySideHandler.Workers, SideBySideHandler.Blocking })
        {
            SideBySideRun run = await SideBySide.RunAsync(which, () => Asks("WWW-Authenticate: Basic realm=\"hello\"\r\n"), async (client, origin) =>
            {
                string all = "";
                foreach (bool withheld in new[] { true, false, true })
                {
                    using var request = new HttpRequestMessage(HttpMethod.Get, origin);
                    if (withheld)
                    {
                        request.Options.Set(HttpAsm.Net.Http.Stages.RequestMarks.CredentialsWithheld, true);
                    }

                    using HttpResponseMessage response = await client.SendAsync(request, Ends);
                    all += $"{(int)response.StatusCode} ";
                }

                return all;
            }, h => (h.PreAuthenticate, h.Credentials) = (true, Right()));
            Assert.Equal("401 200 401 ", run.Program);
            Assert.Equal([false, false, true, false], run.Requests.Select(r => r.Header("Authorization") is not null));
        }
    }

    /// <summary>
    /// A message that a redirect has changed names the last place from then on, and a program that sends messages itself (<see cref="HttpMessageInvoker"/>) may send it again as it is: straight to where a server pointed. Credentials that name no place stay away from there the
    /// second time too, and whatever else that place answers is gone on with as ever.
    /// </summary>
    /// <param name="which">Whose handler.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(SideBySideHandler.DotNet)]
    [InlineData(SideBySideHandler.Workers)]
    [InlineData(SideBySideHandler.Blocking)]
    public async Task WithholdsFromAMessageThatIsSentAgain(SideBySideHandler which)
    {
        Platform.RequireLinuxX64();
        int asked = 0;
        using var there = new ScriptedUpstream(_ => Interlocked.Increment(ref asked) switch
        {
            1 => Refused("WWW-Authenticate: Basic realm=\"r\"\r\n"),
            2 => UpstreamReply.Raw("HTTP/1.1 302 Found\r\nLocation: /on\r\nContent-Length: 0\r\n\r\n"),
            _ => UpstreamReply.Ok("there"),
        });
        using var here = new ScriptedUpstream(_ => UpstreamReply.Raw($"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{there.Port}/\r\nContent-Length: 0\r\n\r\n"));
        using var client = new HttpMessageInvoker(which == SideBySideHandler.DotNet
            ? new SocketsHttpHandler { Credentials = Right() }
            : new HttpAsmHandler(new HttpAsmClientOptions { Credentials = Right(), Engine = which == SideBySideHandler.Workers ? HttpAsmClientEngine.Workers : HttpAsmClientEngine.Blocking }));
        using var request = new HttpRequestMessage(HttpMethod.Get, $"http://127.0.0.1:{here.Port}/");
        using (HttpResponseMessage first = await client.SendAsync(request, Ends))
        {
            Assert.Equal(HttpStatusCode.Unauthorized, first.StatusCode);
        }

        Assert.Equal(there.Port, request.RequestUri!.Port);
        using HttpResponseMessage second = await client.SendAsync(request, Ends);
        Assert.Equal("there", await second.Content.ReadAsStringAsync(Ends));
        Assert.Equal(["/", "/", "/on"], there.Requests.Select(r => r.Target));
        Assert.All(there.Requests, r => Assert.Null(r.Header("Authorization")));
        Assert.Single(here.Requests);
    }

    // ---- the connection under it

    /// <summary>A challenge over several lines, as old servers fold a long one: read as one value, for the folds are spaces to whoever reads an answer (RFC 9112 5.2; HttpClientHandlerTest's folded fields, this one among them).</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task ReadsAFoldedChallenge()
    {
        Platform.RequireLinuxX64();
        const string Unfolded = "WWW-Authenticate: Digest realm=\"r\", nonce=\"n\", qop=\"auth\"\r\n", Folded = "WWW-Authenticate:\r\n Digest realm=\"r\",\r\n\tnonce=\"n\",\r\n   qop=\"auth\"\r\n";
        SideBySideRun run = await AgreeAsync(() => r => IsRight(r, Unfolded) ? UpstreamReply.Ok("in") : Refused(Folded), SideBySide.Get("/"), h => h.Credentials = Right());
        Assert.StartsWith("HTTP/1.1 200", run.Program, StringComparison.Ordinal);
        Assert.Equal(2, run.Requests.Count);
    }

    /// <summary>A request given up anywhere between its first sending and the answer to its last one leaves its place to the next, which gets in - with one connection for all of them, so that whatever was not given back would hold every request after it.</summary>
    /// <param name="which">Whose handler.</param>
    /// <param name="scheme">What the server asks for.</param>
    /// <param name="kept">With PreAuthenticate: what was taken before goes with the request that is given up.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(SideBySideHandler.Workers, "Basic", false)]
    [InlineData(SideBySideHandler.Workers, "Digest", false)]
    [InlineData(SideBySideHandler.Workers, "Digest", true)]
    [InlineData(SideBySideHandler.Blocking, "Basic", false)]
    [InlineData(SideBySideHandler.Blocking, "Digest", false)]
    [InlineData(SideBySideHandler.Blocking, "Digest", true)]
    public async Task LeavesNothingBehindWhereItIsGivenUp(SideBySideHandler which, string scheme, bool kept)
    {
        Platform.RequireLinuxX64();
        string fields = scheme == "Basic" ? "WWW-Authenticate: Basic realm=\"r\"\r\n" : "WWW-Authenticate: Digest realm=\"r\", nonce=\"n\", qop=\"auth\"\r\n";
        SideBySideRun run = await SideBySide.RunAsync(which, () => r => Asks(fields)(r) with { DelayMs = r.Target == "/slow" ? 2 : 0 }, async (client, origin) =>
        {
            int ended = 0;
            for (int i = 0; i < 120; i++)
            {
                using var cancel = new CancellationTokenSource(TimeSpan.FromMilliseconds(i % 8));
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
        }, h => (h.Credentials, h.PreAuthenticate, h.MaxConnectionsPerServer) = (Right(), kept, 1));
        Assert.Equal("enough", run.Program);
    }

    /// <summary>
    /// However the refusal comes - closed with its connection, chunked, a piece at a time, longer than the handler reads for nothing -, the request is answered; and where its connection can live on, it serves the repeat. The server has one connection to give, so a
    /// refusal that the handler had not let go of would hold the request that answers it.
    /// </summary>
    /// <param name="how">How it comes.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("close")]
    [InlineData("chunked")]
    [InlineData("pieces")]
    [InlineData("long")]
    [InlineData("until close")]
    [InlineData("nothing")]
    public async Task AnswersHoweverTheRefusalComes(string how)
    {
        Platform.RequireLinuxX64();
        foreach (string fields in new[] { "WWW-Authenticate: Digest realm=\"r\", nonce=\"n\", qop=\"auth\"\r\n", "WWW-Authenticate: Basic realm=\"r\"\r\n" })
        {
            string head = $"HTTP/1.1 401 Unauthorized\r\n{fields}";
            SideBySideRun run = await AgreeAsync(() => r => r.Header("Authorization") is not null
                ? Asks(fields)(r)
                : how switch
                {
                    "close" => UpstreamReply.Raw($"{head}Connection: close\r\nContent-Length: 2\r\n\r\nno", close: true),
                    "chunked" => UpstreamReply.Raw($"{head}Transfer-Encoding: chunked\r\n\r\n2\r\nno\r\n0\r\n\r\n"),
                    "pieces" => UpstreamReply.InPieces(30, $"{head}Content-Length: 6\r\n\r\nno", ", ", "no"),
                    "long" => UpstreamReply.Raw($"{head}Content-Length: 3000000\r\n\r\n{new string('x', 3_000_000)}"),
                    "until close" => UpstreamReply.Raw($"{head}\r\nno", close: true),
                    _ => UpstreamReply.Raw($"{head}Content-Length: 0\r\n\r\n"),
                }, SideBySide.Get("/"), h => (h.Credentials, h.MaxConnectionsPerServer) = (Right(), 1));
            Assert.StartsWith("HTTP/1.1 200", run.Program, StringComparison.Ordinal);
            Assert.Equal(2, run.Requests.Count);
            if (how is "chunked" or "nothing")
            {
                Assert.All(run.Requests, r => Assert.Equal(1, r.Connection));
            }
        }
    }

    /// <summary>A caller that blocks its thread (<see cref="HttpClient.Send(HttpRequestMessage)"/>) gets the same.</summary>
    /// <param name="fields">The challenge.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("WWW-Authenticate: Basic realm=\"hello\"\r\n")]
    [InlineData("WWW-Authenticate: Digest realm=\"hello\", nonce=\"testnonce\", qop=\"auth\"\r\n")]
    public async Task AnswersForACallerThatBlocks(string fields)
    {
        Platform.RequireLinuxX64();
        SideBySideRun run = await AgreeAsync(() => Asks(fields), (client, origin) => Task.Run(() =>
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, origin) { Content = new StringContent("text") };
            using HttpResponseMessage response = client.Send(request, Ends);
            using var reader = new StreamReader(response.Content.ReadAsStream(Ends));
            return $"{(int)response.StatusCode} {reader.ReadToEnd()}";
        }), h => h.Credentials = Right());
        Assert.Equal("200 in", run.Program);
    }
}
