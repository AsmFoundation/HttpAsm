using System.Globalization;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text;
using System.Text.RegularExpressions;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) Everything above the wire at once, in cases that nobody thought of. A number makes a scenario: a handler's settings, a program's requests one after the other, and a server that answers each by what it asks
/// for and by how often that was asked before - with redirects, cookies, challenges, codings, interim answers, in every framing, cut into reads anywhere. The three handlers run it, and ours have to do what .NET's does
/// (<see cref="SideBySide"/>): the server reads the same requests, the program gets the same answers. Each feature has its own tests; this one is for what happens where they meet.
/// </summary>
/// <remarks>
/// <para>
/// Where ours departs from .NET's handler on purpose the scenarios keep off, and say so where they do; those cases are in the tests of the feature, with .NET's side of each held too.
/// </para>
/// <para>
/// HTTPASM_SCENARIOS=FROM:COUNT has the first case of each way to the server run these in place of its own, and tell every one that differs rather than the first: some thousands after a change to a stage, by hand. A number
/// says the same scenario for as long as nobody changes the generator below, whichever way its requests go.
/// </para>
/// </remarks>
public sealed partial class HttpClientScenarioTests
{
    /// <summary>Scenarios in one case of the suite.</summary>
    private const int InACase = 30;

    /// <summary>The user every server here knows.</summary>
    private const string User = "ada", Password = "open sesame";

    /// <summary>The cancellation of the test itself.</summary>
    private static CancellationToken Ends => TestContext.Current.CancellationToken;

    /// <summary>What a Digest answer says: its cnonce is another one each time, and its parameters stand in an order of each handler's own.</summary>
    /// <returns>The pattern: group value.</returns>
    [GeneratedRegex(@"(?<=\n  authorization: Digest )(?<value>.*)$", RegexOptions.Multiline | RegexOptions.CultureInvariant)]
    private static partial Regex DigestValue();

    /// <summary>The fields that frame a request's content, a line each.</summary>
    /// <returns>The pattern.</returns>
    [GeneratedRegex(@"^  (?:content-length: [0-9]+|transfer-encoding: chunked)\n", RegexOptions.Multiline | RegexOptions.CultureInvariant)]
    private static partial Regex Framing();

    /// <summary>Scenarios one after the other, each by all three handlers.</summary>
    /// <param name="part">Which: this many times <see cref="InACase"/> and the ones behind.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(4)]
    [InlineData(5)]
    [InlineData(6)]
    [InlineData(7)]
    public Task ThreeHandlersAgree(int part) => AgreeAsync(Way.Directly, part, part == 0);

    /// <summary>
    /// The same behind a proxy, whose way there every feature of a handler has to go along with: a redirect's next place, a challenge's next sending, a connection that is kept or is not. Over the engine that goes through proxies, and
    /// .NET's handler.
    /// </summary>
    /// <param name="reads">The proxy reads the requests, each of which names the whole URI to it then: it is the server itself here, so nothing stands between that would change what either says. Else a SOCKS 5 one, whose tunnel carries them
    /// as they would go directly.</param>
    /// <param name="part">Which scenarios, as <see cref="ThreeHandlersAgree"/> has them.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(true, 0)]
    [InlineData(true, 1)]
    [InlineData(true, 2)]
    [InlineData(false, 0)]
    [InlineData(false, 3)]
    [InlineData(false, 4)]
    public Task TwoHandlersAgreeBehindAProxy(bool reads, int part) => AgreeAsync(reads ? Way.ReadByAProxy : Way.OverSocks, part, part == 0);

    /// <summary>One case: its scenarios one after the other, or those that HTTPASM_SCENARIOS names.</summary>
    /// <param name="way">How the requests reach the server.</param>
    /// <param name="part">Which: this many times <see cref="InACase"/> and the ones behind.</param>
    /// <param name="first">The first case of this way, which runs all that HTTPASM_SCENARIOS names.</param>
    /// <returns>The case.</returns>
    private static async Task AgreeAsync(Way way, int part, bool first)
    {
        Platform.RequireLinuxX64();
        if (Environment.GetEnvironmentVariable("HTTPASM_SCENARIOS") is { } others)
        {
            if (!first)
            {
                return;                                                     // (the first case runs them all)
            }

            int[] range = [.. others.Split(':').Select(n => int.Parse(n, CultureInfo.InvariantCulture))];
            var differences = new SortedDictionary<int, string>();
            await Parallel.ForEachAsync(Enumerable.Range(range[0], range[1]), new ParallelOptions { MaxDegreeOfParallelism = 8, CancellationToken = Ends }, async (seed, _) =>
            {
                if (await new Scenario(seed, way).DifferenceAsync() is { } difference)
                {
                    lock (differences)
                    {
                        differences.Add(seed, difference);
                    }
                }
            });
            Assert.True(differences.Count == 0, $"{differences.Count} of {range[1]} scenarios differ:\n{string.Join("\n", differences.Values)}");
            return;
        }

        for (int seed = part * InACase; seed < (part + 1) * InACase; seed++)
        {
            string? difference = await new Scenario(seed, way).DifferenceAsync();
            Assert.True(difference is null, difference);
        }
    }

    /// <summary>The generator can tell a difference: a handler that is given another setting is found out by some scenario of a case, so the ones that agree say something.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task TellsAHandlerThatDoesOtherwise()
    {
        Platform.RequireLinuxX64();
        (string What, Action<HttpAsm.Net.Http.HttpAsmClientOptions> Otherwise)[] others =
        [
            ("keeps no cookies", options => options.Cookies = null),
            ("follows no redirects", options => options.MaxRedirects = 0),
            ("answers no challenge", options => options.Credentials = null),
            ("undoes no coding", options => options.Decompression = DecompressionMethods.None),
        ];
        foreach ((string what, Action<HttpAsm.Net.Http.HttpAsmClientOptions> otherwise) in others)
        {
            int seed = 0;
            while (await new Scenario(seed).DifferenceAsync(otherwise) is null)
            {
                Assert.True(++seed < InACase, $"a handler that {what} passes a whole case's scenarios");
            }
        }
    }

    /// <summary>How a scenario's requests reach the server.</summary>
    private enum Way
    {
        /// <summary>Nothing stands between.</summary>
        Directly,

        /// <summary>The server is the proxy as well: it reads what a proxy is asked.</summary>
        ReadByAProxy,

        /// <summary>A SOCKS 5 proxy carries them.</summary>
        OverSocks,
    }

    /// <summary>How a program's request has its content.</summary>
    private enum Kind
    {
        /// <summary>It has none.</summary>
        None,

        /// <summary>A text, with its type and charset.</summary>
        Text,

        /// <summary>Octets without a type.</summary>
        Octets,

        /// <summary>A form.</summary>
        Form,

        /// <summary>A form in parts.</summary>
        Parts,

        /// <summary>Octets whose number the content does not know before it wrote them.</summary>
        Unknown,
    }

    /// <summary>How a program reads an answer.</summary>
    private enum Reading
    {
        /// <summary>Whole, before it looks at anything.</summary>
        Whole,

        /// <summary>Whole, once it saw the head.</summary>
        AfterTheHead,

        /// <summary>By the stream, a few octets at a time.</summary>
        ByTheStream,

        /// <summary>Not at all: it looks at the head and drops the rest.</summary>
        NotAtAll,
    }

    /// <summary>A request of the program's, as the number made it.</summary>
    /// <param name="Method">Its method.</param>
    /// <param name="Host">The server's name in its URI: the address, or the name, which is another origin.</param>
    /// <param name="Target">Its path and query, perhaps with a fragment behind them.</param>
    /// <param name="Content">What it carries.</param>
    /// <param name="Length">How much of that.</param>
    /// <param name="Fields">Fields of its own.</param>
    /// <param name="Version">The version it asks for. (Over http everything that may be HTTP/1.1 is.)</param>
    /// <param name="Reading">How its answer is read.</param>
    private sealed record Ask(string Method, string Host, string Target, Kind Content, int Length, (string Name, string Value)[] Fields, Version Version, Reading Reading);

    /// <summary>A scenario: all that a number says.</summary>
    private sealed class Scenario
    {
        /// <summary>The places of the server.</summary>
        private static readonly string[] Targets = ["/", "/a", "/a/", "/a/b", "/a/b/c", "/d?x=1", "/d?x=1&y=%20z", "/e%2Ff", "/g.html"];

        /// <summary>Fields that an answer may have besides the ones that mean something here: of the answer and of its content, once and several times, empty, oddly spaced, unreadable.</summary>
        private static readonly string[] Fields =
        [
            "Server: scripted/1.0 (Linux)", "Date: Thu, 24 Dec 2026 10:00:00 GMT", "Cache-Control: no-store, max-age=0", "cache-control: private", "Vary: Accept-Encoding", "Vary: Cookie", "ETag: \"abc\"", "ETag: W/\"d\"",
            "X-Empty:", "X-Spaces:   a  b   ", "X-One: 1", "X-One: 2", "X-Colon: a:b:c", "Age: 12", "Allow: GET, HEAD", "Allow: POST", "Content-Language: en, de", "Content-Type: text/plain; charset=utf-8",
            "Content-Type: application/json", "content-type: text/html", "Expires: 0", "Expires: Thu, 24 Dec 2026 10:00:00 GMT", "Last-Modified: Thu, 24 Dec 2026 10:00:00 GMT", "Link: </style.css>; rel=preload", "Retry-After: 3",
            "Via: 1.1 one", "Warning: 199 - \"a\"", "Content-Disposition: attachment; filename=\"a b.txt\"", "Content-Location: /else", "Accept-Ranges: bytes", "Strict-Transport-Security: max-age=1", "Upgrade: h2c", "Pragma: no-cache",
            "Trailer: X-Behind", "P3P: CP=\"x\"",
        ];

        /// <summary>A cookie's attributes that both stores read alike. (Not Secure, which an answer over http may not set here; not quoted values, nor two of an attribute: docs/architecture/http/cookies.md, Beside CookieContainer.)</summary>
        private static readonly string[] CookieAttributes =
        [
            "", "; Path=/", "; Path=/a", "; path=/a/b", "; Path=/d", "; Max-Age=3600", "; Max-Age=0", "; Expires=Thu, 01 Jan 1970 00:00:00 GMT", "; Expires=Wed, 23 Dec 2099 10:00:00 GMT", "; HttpOnly", "; Path=/; SameSite=Lax",
            "; Path=/; HttpOnly; Max-Age=100",
        ];

        /// <summary>The number.</summary>
        private readonly int seed;

        /// <summary>How its requests reach the server.</summary>
        private readonly Way way;

        /// <summary>The port of the SOCKS proxy that carries them, while the scenario runs.</summary>
        private int socks;

        /// <summary>An answer of the server's ended its connection without saying so, as HTTP/1.0's do (RFC 9112 9.3): .NET's handler may have sent its next request into that end.</summary>
        private volatile bool endsUnsaid;

        /// <summary>The handler's settings.</summary>
        private readonly Action<SocketsHttpHandler> settings;

        /// <summary>The settings in words.</summary>
        private readonly string said;

        /// <summary>The program's requests, in their order.</summary>
        private readonly Ask[] asks;

        /// <summary>The places that let only the user in, each with its challenge's scheme.</summary>
        private readonly Dictionary<string, string> guarded = [];

        /// <summary>Redirects lead to the server's other name as well.</summary>
        private readonly bool twoHosts;

        /// <summary>Makes the scenario of a number.</summary>
        /// <param name="seed">The number.</param>
        /// <param name="way">How its requests reach the server, which changes nothing else about it.</param>
        public Scenario(int seed, Way way = Way.Directly)
        {
            this.seed = seed;
            this.way = way;
            var random = new Random(seed);
            twoHosts = random.Next(3) == 0;

            bool follows = random.Next(8) > 0, cookies = random.Next(6) > 0, first = random.Next(4) == 0;
            int most = Pick(random, 1, 2, 5, 50);
            // (named one by one: "All" has zstd in it with .NET 11, and with ours today)
            DecompressionMethods codings = Pick(random, DecompressionMethods.None, DecompressionMethods.GZip, DecompressionMethods.GZip | DecompressionMethods.Deflate | DecompressionMethods.Brotli,
                DecompressionMethods.GZip | DecompressionMethods.Deflate | DecompressionMethods.Brotli);
            int who = random.Next(4);
            string password = random.Next(5) == 0 ? "wrong" : Password;
            int drained = Pick(random, 1 << 20, 1 << 20, 0, 100);
            settings = handler =>
            {
                handler.AllowAutoRedirect = follows;
                handler.MaxAutomaticRedirections = most;
                handler.UseCookies = cookies;
                handler.AutomaticDecompression = codings;
                handler.MaxResponseDrainSize = drained;
                handler.UseProxy = way != Way.Directly;
                handler.Proxy = way switch
                {
                    Way.Directly => null,
                    Way.ReadByAProxy => new AskedProxy(uri => new Uri($"http://127.0.0.1:{uri.Port}")),
                    _ => new AskedProxy(_ => new Uri($"socks5://127.0.0.1:{socks}")),
                };
                handler.PreAuthenticate = first;
                handler.Credentials = who switch
                {
                    0 => null,
                    1 => new NetworkCredential(User, password),
                    _ => Everywhere(password),
                };
            };
            said = $"redirects {(follows ? most : 0)}, cookies {cookies}, codings {codings}, credentials {who switch { 0 => "none", 1 => "one for all", _ => "by place" }} ({password}), unasked {first}, drains {drained}, {(twoHosts ? "two hosts" : "one host")}";

            foreach (string target in Targets)
            {
                if (random.Next(4) == 0)
                {
                    // PreAuthenticate has Digest's sessions go on here, which .NET's knows for Basic alone.
                    guarded[PathOf(target)] = first ? "Basic" : Pick(random, "Basic", "Basic", "Digest", "Digest SHA-256", "Digest without qop");
                }
            }

            asks = [.. Enumerable.Range(0, random.Next(1, 7)).Select(_ => MakeAsk(random, first))];
        }

        /// <summary>One of several.</summary>
        /// <typeparam name="T">Of what.</typeparam>
        /// <param name="random">Who chooses.</param>
        /// <param name="of">Them; one that is there twice is chosen twice as often.</param>
        /// <returns>The one.</returns>
        private static T Pick<T>(Random random, params ReadOnlySpan<T> of) => of[random.Next(of.Length)];

        /// <summary>A target's path.</summary>
        /// <param name="target">The target.</param>
        /// <returns>What is before its query.</returns>
        private static string PathOf(string target) => target.Split('?')[0];

        /// <summary>The user for both names of the server and both schemes: credentials that go along with a redirect, since they name their places. One NetworkCredential alone does not (RedirectHandler).</summary>
        /// <param name="password">The password the program believes in.</param>
        /// <returns>The credentials, by a place's scheme and host; the port is any, for nobody knows it yet.</returns>
        private static AnyPort Everywhere(string password) => new(new NetworkCredential(User, password));

        /// <summary>A request of the program's.</summary>
        /// <param name="random">Who chooses.</param>
        /// <param name="unasked">The handler sends Basic's unasked: then no Authorization of the program's own, which .NET's handler overwrites.</param>
        /// <returns>It.</returns>
        private Ask MakeAsk(Random random, bool unasked)
        {
            string method = Pick(random, "GET", "GET", "GET", "GET", "GET", "HEAD", "POST", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "REPORT");
            Kind content = method is "POST" or "PUT" or "PATCH" ? Pick(random, Kind.None, Kind.Text, Kind.Text, Kind.Octets, Kind.Form, Kind.Parts, Kind.Unknown)
                : method is "DELETE" or "REPORT" && random.Next(3) == 0 ? Kind.Text : Kind.None;
            var fields = new List<(string, string)>();
            void Sometimes(int oneIn, string name, string value)
            {
                if (random.Next(oneIn) == 0)
                {
                    fields.Add((name, value));
                }
            }

            Sometimes(5, "X-Mine", "one");
            Sometimes(9, "X-Mine", "two, three");
            Sometimes(6, "Accept", "text/html, */*; q=0.1");
            Sometimes(6, "User-Agent", "scenario/1.0 (a test)");
            Sometimes(9, "Accept-Encoding", Pick(random, "gzip", "br, gzip;q=0.5", "identity", "*"));
            Sometimes(9, "If-None-Match", "\"abc\"");
            Sometimes(12, "Connection", "close");
            if (!unasked)
            {
                Sometimes(12, "Authorization", "Bearer token");
            }

            if (!twoHosts)
            {
                // These are the program's for one place: ours leaves them behind where a redirect goes to another origin, .NET's does not.
                Sometimes(8, "Cookie", "mine=1");
                Sometimes(8, "Referer", "http://from.example/page");
                Sometimes(10, "Origin", "http://from.example");
            }

            return new Ask(method, twoHosts && random.Next(3) == 0 ? "localhost" : "127.0.0.1", Pick<string>(random, Targets) + (random.Next(8) == 0 ? "#part" : ""), content, Pick(random, 0, 1, 20, 300, 5_000, 70_000), [.. fields],
                Pick(random, HttpVersion.Version11, HttpVersion.Version11, HttpVersion.Version20, HttpVersion.Version30), Pick(random, Reading.Whole, Reading.Whole, Reading.AfterTheHead, Reading.ByTheStream, Reading.NotAtAll));
        }

        /// <summary>Runs the scenario with the three handlers, behind a proxy with the two that go through one.</summary>
        /// <param name="otherwise">What only ours is told, for the test of the test; null for nothing.</param>
        /// <returns>What one of ours did otherwise than .NET's in each of three runs, beginning with the first line that says so; null: nothing.</returns>
        public async Task<string?> DifferenceAsync(Action<HttpAsm.Net.Http.HttpAsmClientOptions>? otherwise = null)
        {
            // (each run's server listens on a port of its own, which the client names)
            using ScriptedProxy? relay = way != Way.OverSocks ? null : new ScriptedProxy(hop =>
            {
                ProxyHop.SocksHeard heard = hop.ReadSocks();
                hop.GrantSocks(heard);
                hop.Relay(heard.Port);
            });
            socks = relay?.Port ?? 0;
            string expected = Comparable(await SideBySide.RunAsync(SideBySideHandler.DotNet, Server, ProgramAsync, settings));
            foreach (SideBySideHandler which in way == Way.Directly ? new[] { SideBySideHandler.Workers, SideBySideHandler.Blocking } : [SideBySideHandler.Workers])
            {
                string got = Comparable(await SideBySide.RunAsync(which, Server, ProgramAsync, settings, otherwise));
                // .NET's handler itself does not do the same each time: a connection that its server closes in the moment of the next request fails that request now and then (2 of the first 2,000 scenarios, on a busy
                // machine, and neither again in 8 runs). So it is asked twice more; ours never is: what it does otherwise once is told.
                for (int again = 0; again < 2 && got != expected; again++)
                {
                    expected = Comparable(await SideBySide.RunAsync(SideBySideHandler.DotNet, Server, ProgramAsync, settings));
                }

                // And where it fails a request each time that ours has an answer to, there is nothing to compare: its handler sends the next request into a connection that the server is closing - after an HTTP/1.0 answer
                // above all, which ends its connection without saying so - and can send no content twice (2 of 60,000 scenarios). Behind the SOCKS proxy that end comes a moment later, and is ResponseEnded (2 of 4,000);
                // so it is where the server's thread was held up between its answer and its close (scenarios 30, 50 and 109, 2026-12-27).
                if (got != expected && !got.Contains("HttpRequestException", StringComparison.Ordinal)
                    && (expected.Contains("HttpRequestException: Unknown", StringComparison.Ordinal) || ((way == Way.OverSocks || endsUnsaid) && expected.Contains("HttpRequestException: ResponseEnded", StringComparison.Ordinal))))
                {
                    continue;
                }

                if (got != expected)
                {
                    string[] theirs = expected.Split('\n'), ours = got.Split('\n');
                    int at = theirs.Zip(ours).TakeWhile(lines => lines.First == lines.Second).Count();
                    return $"""
                        scenario {seed}, {which}, {way}: {said}
                        guarded: {string.Join(", ", guarded.Select(g => $"{g.Key} {g.Value}"))}
                        line {at}, .NET's: {theirs.ElementAtOrDefault(at)}
                        line {at}, ours:   {ours.ElementAtOrDefault(at)}
                        --- .NET's
                        {expected}--- {which}
                        {got}
                        """;
                }
            }

            return null;
        }

        /// <summary>A run as a text by which handlers can be compared: Digest's answers without what is another each time - the server checked it -, and contents of unknown length without how they were framed (ours sends a short one with its
        /// length, .NET's always in chunks: docs/DESIGN.md, C2's uploads). A Location's scheme in small letters: .NET's handler reads the field, and what it read writes itself so; ours leaves the server's text to the program.</summary>
        /// <param name="run">The run.</param>
        /// <returns>The text.</returns>
        private string Comparable(SideBySideRun run)
        {
            string text = DigestValue().Replace(run.ToString().Replace("Location: HTTP://", "Location: http://", StringComparison.Ordinal), m => string.Join(", ", CredentialCheck.Parameters(m.Groups["value"].Value)
                .OrderBy(p => p.Key, StringComparer.Ordinal).Select(p => p.Key is "cnonce" or "response" ? p.Key : $"{p.Key}={p.Value}")));
            return asks.Any(ask => ask.Content == Kind.Unknown) ? Framing().Replace(text, "") : text;
        }

        // ------------------------------------------------------------------------------------------------- the program

        /// <summary>The program: its requests one after the other, whatever becomes of each.</summary>
        /// <param name="client">The client.</param>
        /// <param name="origin">The server.</param>
        /// <returns>What it got, each answer or failure in its turn.</returns>
        private async Task<string> ProgramAsync(HttpClient client, Uri origin)
        {
            var got = new StringBuilder();
            for (int i = 0; i < asks.Length; i++)
            {
                Ask ask = asks[i];
                got.Append(CultureInfo.InvariantCulture, $"-- {i + 1}, {ask.Method} {ask.Host} {ask.Target}, read {ask.Reading}\n");
                try
                {
                    using HttpRequestMessage request = Make(ask, origin);
                    using HttpResponseMessage response = await client.SendAsync(request, ask.Reading == Reading.Whole ? HttpCompletionOption.ResponseContentRead : HttpCompletionOption.ResponseHeadersRead, Ends);
                    byte[]? content = ask.Reading switch
                    {
                        Reading.ByTheStream => await ReadAsync(response),
                        Reading.NotAtAll => [],
                        _ => null,
                    };
                    got.Append(await SideBySide.DescribeAsync(response, content)).Append('\n');
                    if (ask.Reading != Reading.NotAtAll)
                    {
                        got.Append(CultureInfo.InvariantCulture, $"behind it: {string.Join("; ", response.TrailingHeaders.NonValidated.Select(field => $"{field.Key}: {field.Value}"))}\n");
                    }
                }
                catch (Exception e) when (e is not Xunit.Sdk.IAssertionException && !Ends.IsCancellationRequested)
                {
                    got.Append(SideBySide.Describe(e)).Append('\n');
                }
            }

            return got.ToString();
        }

        /// <summary>Reads an answer's content as a program does that has little room.</summary>
        /// <param name="response">The answer.</param>
        /// <returns>The content.</returns>
        private static async Task<byte[]> ReadAsync(HttpResponseMessage response)
        {
            await using Stream stream = await response.Content.ReadAsStreamAsync(Ends);
            var all = new MemoryStream();
            byte[] room = new byte[777];
            int read;
            while ((read = await stream.ReadAsync(room, Ends)) > 0)
            {
                all.Write(room, 0, read);
            }

            return all.ToArray();
        }

        /// <summary>A request as the program would build it.</summary>
        /// <param name="ask">What it is to be.</param>
        /// <param name="origin">The server.</param>
        /// <returns>The request, new for each run: one is sent once.</returns>
        private static HttpRequestMessage Make(Ask ask, Uri origin)
        {
            var request = new HttpRequestMessage(new HttpMethod(ask.Method), $"http://{ask.Host}:{origin.Port}{ask.Target}")
            {
                Version = ask.Version,
                VersionPolicy = HttpVersionPolicy.RequestVersionOrLower,
                Content = ask.Content switch
                {
                    Kind.None => null,
                    Kind.Text => new StringContent(Letters(ask.Length), Encoding.UTF8, "text/plain"),
                    Kind.Octets => new ByteArrayContent(Encoding.ASCII.GetBytes(Letters(ask.Length))),
                    Kind.Form => new FormUrlEncodedContent([new("a", Letters(ask.Length)), new("b", "1 & 2")]),
                    Kind.Parts => new MultipartFormDataContent("b0undary") { { new StringContent(Letters(ask.Length)), "a" }, { new ByteArrayContent([1, 2, 3]), "file", "f.bin" } },
                    _ => new OfUnknownLength(Encoding.ASCII.GetBytes(Letters(ask.Length))),
                },
            };
            foreach ((string name, string value) in ask.Fields)
            {
                Assert.True(request.Headers.TryAddWithoutValidation(name, value));
            }

            return request;
        }

        /// <summary>A text of some length.</summary>
        /// <param name="length">The length.</param>
        /// <returns>The text.</returns>
        private static string Letters(int length) => string.Create(length, 0, static (text, _) =>
        {
            for (int i = 0; i < text.Length; i++)
            {
                text[i] = (char)('a' + (i % 26));
            }
        });

        // ------------------------------------------------------------------------------------------------- the server

        /// <summary>The server for one run. What it answers goes by the request, and by how many came for the same place before it: handlers that ask the same are answered the same.</summary>
        /// <returns>Its script.</returns>
        private Func<UpstreamRequest, UpstreamReply> Server()
        {
            // (one request comes after the other, but on connections with threads of their own)
            var gate = new Lock();
            var times = new Dictionary<string, int>();
            var challenges = new Dictionary<string, string>();
            return asked =>
            {
                // What it was asked as a proxy it answers as the server: the place is the same, and so is what a Digest covers.
                UpstreamRequest request = way == Way.ReadByAProxy && asked.Target.StartsWith("http://", StringComparison.Ordinal) ? asked with { Target = asked.Target[asked.Target.IndexOf('/', 7)..] } : asked;
                lock (gate)
                {
                    int time = times.GetValueOrDefault(request.Target);
                    times[request.Target] = time + 1;
                    return Answer(request, time, challenges);
                }
            };
        }

        /// <summary>The answer to a request.</summary>
        /// <param name="request">The request.</param>
        /// <param name="time">How many asked for its target before it.</param>
        /// <param name="challenges">The Digest challenges of this run, by their nonces.</param>
        /// <returns>It.</returns>
        private UpstreamReply Answer(UpstreamRequest request, int time, Dictionary<string, string> challenges)
        {
            var random = new Random(Mix(request.Target, time));
            if (guarded.TryGetValue(PathOf(request.Target), out string? scheme) && !IsLetIn(request, scheme, challenges))
            {
                return Reply(random, request, "401 Unauthorized", $"WWW-Authenticate: {Challenge(scheme, challenges)}\r\n");
            }

            int kind = random.Next(100);
            if (kind < 30)
            {
                string status = Pick(random, "300 Multiple Choices", "301 Moved Permanently", "302 Found", "302 Found", "303 See Other", "307 Temporary Redirect", "308 Permanent Redirect");
                return Reply(random, request, status, Location(random, request));
            }

            return Reply(random, request, kind switch
            {
                < 34 => "204 No Content",
                < 37 => "304 Not Modified",
                < 41 => "404 Nothing here",
                < 43 => "500 ",
                < 45 => "201 Created",
                < 46 => "403 Forbidden",
                _ => "200 OK",
            }, "");
        }

        /// <summary>A number for a place and a time that is the same in every run and every process.</summary>
        /// <param name="target">The target.</param>
        /// <param name="time">How often it was asked for.</param>
        /// <returns>The number (FNV-1a's).</returns>
        private int Mix(string target, int time)
        {
            uint hash = 2166136261;
            foreach (char c in $"{seed} {time} {target}")
            {
                hash = (hash ^ c) * 16777619;
            }

            return (int)(hash & int.MaxValue);
        }

        /// <summary>A place's challenge.</summary>
        /// <param name="scheme">Its scheme, as <see cref="guarded"/> has it.</param>
        /// <param name="challenges">Where a Digest challenge is noted by its nonce, a new one each time.</param>
        /// <returns>The field's value.</returns>
        private static string Challenge(string scheme, Dictionary<string, string> challenges)
        {
            if (scheme == "Basic")
            {
                return "Basic realm=\"scenario\"";
            }

            string nonce = $"n{challenges.Count + 1}";
            string challenge = $"realm=\"scenario\", nonce=\"{nonce}\"{(scheme == "Digest SHA-256" ? ", algorithm=SHA-256" : "")}{(scheme == "Digest without qop" ? "" : ", qop=\"auth\"")}";
            challenges.Add(nonce, challenge);
            return $"Digest {challenge}";
        }

        /// <summary>Whether a request may see a guarded place.</summary>
        /// <param name="request">The request.</param>
        /// <param name="scheme">The place's scheme.</param>
        /// <param name="challenges">The challenges so far.</param>
        /// <returns>True for one with the user's credentials, checked by the RFCs' own formulas (<see cref="CredentialCheck"/>).</returns>
        private static bool IsLetIn(UpstreamRequest request, string scheme, Dictionary<string, string> challenges)
        {
            if (request.Header("Authorization") is not { } authorization || !authorization.StartsWith($"{scheme.Split(' ')[0]} ", StringComparison.Ordinal))
            {
                return false;
            }

            string challenge = "";
            return (scheme == "Basic" || challenges.TryGetValue(CredentialCheck.Parameters(authorization).GetValueOrDefault("nonce") ?? "", out challenge!))
                && CredentialCheck.Wrong(authorization, challenge, User, Password, request.Method, request.Target, request.Body) is null;
        }

        /// <summary>Where a redirect leads, as servers write it.</summary>
        /// <param name="random">Who chooses.</param>
        /// <param name="request">The request that is redirected.</param>
        /// <returns>The Location's line, or nothing: a redirect that does not say where. (None with a user in it, or with letters beyond ASCII: ours follows neither as .NET's does.)</returns>
        private string Location(Random random, UpstreamRequest request)
        {
            string authority = request.Header("Host")!, target = Pick<string>(random, Targets);
            if (twoHosts && random.Next(2) == 0)
            {
                authority = $"{(authority.StartsWith("localhost", StringComparison.Ordinal) ? "127.0.0.1" : "localhost")}:{authority.Split(':')[1]}";
            }

            return random.Next(20) switch
            {
                0 => "",
                1 => "Location:\r\n",
                2 => "Location: b\r\n",
                3 => "Location: ../g.html\r\n",
                4 => "Location: ./\r\n",
                5 => "Location: ?x=2\r\n",
                6 => "Location: #other\r\n",
                7 => $"Location: {target}#other\r\n",
                8 => $"Location: //{authority}{target}\r\n",
                9 => $"Location: HTTP://{authority}{target}\r\n",
                10 or 11 or 12 or 13 => $"Location: http://{authority}{target}\r\n",
                14 => $"location:   {target}  \r\n",
                _ => $"Location: {target}\r\n",
            };
        }

        /// <summary>An answer: its status and what it must say, and everything else by lot - other fields, cookies, a coding, its framing, an interim answer before it, the places where it is cut.</summary>
        /// <param name="random">Who chooses.</param>
        /// <param name="request">The request.</param>
        /// <param name="status">The status and its phrase.</param>
        /// <param name="fields">The lines it must have, each with its end.</param>
        /// <returns>It.</returns>
        private UpstreamReply Reply(Random random, UpstreamRequest request, string status, string fields)
        {
            bool isHead = request.Method == "HEAD", hasContent = !isHead && status[..3] is not ("204" or "304");
            var lines = new List<string>();
            for (int i = random.Next(5); i > 0; i--)
            {
                lines.Add(Pick<string>(random, Fields));
            }

            for (int i = random.Next(6) - 3; i > 0; i--)
            {
                lines.Add($"Set-Cookie: {Pick(random, "a", "b", "sid")}={Pick(random, "1", "2", "x%20y", "", "a.b-c_d")}{Pick<string>(random, CookieAttributes)}");
            }

            // (Without colons: the harness writes PORT for the server's own port, ":32961", which would be found in the middle of such a text's ":329616" now and then.)
            byte[] content = hasContent ? [.. CodedContent.Text(Pick(random, 0, 1, 15, 200, 3_000, 3_000, 70_000), random.Next()).Select(octet => octet == (byte)':' ? (byte)'=' : octet)] : [];
            string coding = "";
            if (hasContent && random.Next(5) < 2)
            {
                // (Not where nothing follows - to HEAD, with a 204 or a 304 -: .NET's handler takes the field away there with nothing decoded.)
                coding = Pick(random, "gzip", "deflate", "br");
                content = CodedContent.Code(coding, content);
                lines.Add($"Content-Encoding: {coding}");
            }

            // How long it is: said, or by chunks, or by the connection's end.
            int framing = random.Next(10);
            bool closes = framing == 9 || random.Next(10) == 0, isOld = framing != 8 && framing != 7 && random.Next(25) == 0;
            string behind = "";
            byte[] body = content;
            if (framing is 7 or 8 && status[..3] != "204")
            {
                lines.Add("Transfer-Encoding: chunked");
                if (hasContent)
                {
                    // (Behind br and deflate .NET's handler may not get so far as to see it: HttpClientTrailerTests.ComeWithTheMessagesEndAndNotTheCodings.)
                    behind = framing == 8 && coding is "" or "gzip" ? "X-Behind: last\r\n" : "";
                    body = [.. content.Length == 0 ? [] : CodedContent.Chunked(content, random.Next(1, 5_000)), .. Encoding.Latin1.GetBytes($"0\r\n{behind}\r\n")];
                }
            }
            else if (framing != 9 && status[..3] != "204")
            {
                lines.Add($"Content-Length: {(hasContent ? content.Length : random.Next(1000))}");
            }
            else if (!hasContent)
            {
                closes = framing == 9;                                      // (nothing says how long it is, and nothing has to)
            }

            closes |= isOld;                                                // (HTTP/1.0 keeps no connection unasked)
            endsUnsaid |= isOld;
            if (closes && !isOld)
            {
                lines.Add("Connection: close");
            }

            string[] order = [.. lines];
            random.Shuffle(order);
            string interim = random.Next(12) switch
            {
                0 => "HTTP/1.1 103 Early Hints\r\nLink: </a.css>; rel=preload\r\nSet-Cookie: early=1\r\n\r\n",
                1 => "HTTP/1.1 100 Continue\r\n\r\n",
                2 => "HTTP/1.1 102 Processing\r\n\r\nHTTP/1.1 102 Processing\r\nX-Interim: 2\r\n\r\n",
                _ => "",
            };
            string head = $"{interim}HTTP/{(isOld ? "1.0" : "1.1")} {status}\r\n{fields}{string.Concat(order.Select(line => line + "\r\n"))}\r\n";
            byte[] octets = [.. Encoding.Latin1.GetBytes(head), .. isHead ? [] : body];
            if (random.Next(8) > 0)
            {
                return new UpstreamReply(octets, closes);
            }

            // Cut in up to four, mostly in the head, where the parser has more to remember.
            int[] cuts = [.. Enumerable.Range(0, random.Next(1, 4)).Select(_ => random.Next(1, random.Next(3) == 0 ? octets.Length : Math.Min(octets.Length, head.Length + 20))).Distinct().Order()];
            byte[][] pieces = [.. cuts.Prepend(0).Zip(cuts.Append(octets.Length)).Where(piece => piece.First < piece.Second).Select(piece => octets[piece.First..piece.Second])];
            return new UpstreamReply(null, closes) { Pieces = pieces, GapMs = 2 };
        }
    }

    /// <summary>Credentials for both names of a server whose port nobody knows before it runs, where a cache's own entries name one. A <see cref="CredentialCache"/> all the same, for by this type both handlers tell credentials that
    /// name their places, and go along with a redirect, from a password for whoever asks.</summary>
    /// <param name="credential">The user.</param>
    private sealed class AnyPort(NetworkCredential credential) : CredentialCache, ICredentials
    {
        /// <inheritdoc/>
        NetworkCredential? ICredentials.GetCredential(Uri uri, string authType) => uri.Host is "127.0.0.1" or "localhost" && authType is "Basic" or "Digest" ? credential : null;
    }

    /// <summary>A content that does not know its length before it has written itself.</summary>
    /// <param name="octets">The octets.</param>
    private sealed class OfUnknownLength(byte[] octets) : HttpContent
    {
        /// <inheritdoc/>
        protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context) => stream.WriteAsync(octets, 0, octets.Length, Ends);

        /// <inheritdoc/>
        protected override bool TryComputeLength(out long length)
        {
            length = 0;
            return false;
        }
    }
}
