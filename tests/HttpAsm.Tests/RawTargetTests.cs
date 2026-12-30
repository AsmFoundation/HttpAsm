using System.Collections.Concurrent;
using System.Globalization;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// Targets that no URI may be and browsers send all the same (httpasm.h: HTTPASM_H1_RAW_TARGETS, the owner's pick of 2026-12-30): what one may hold and what not, by the rule that knows
/// them and by the one that does not, in every version of HTTP; what tells an application that a request has one; and that whoever passes a request on - a push, an upstream's client
/// over each version, the C client, the proxy - sends such a target as it came, where it is told to and nowhere else.
/// </summary>
/// <remarks>A target that two servers read differently is how a request gets past the first of them, so each of these holds the versions to one table, and the fuzzers (tests/fuzz: h1_request,
/// h2_request, h3_request, h1_write, h1_request_diff) hold them to each other. Every test that has a server runs on both backends.</remarks>
public sealed unsafe class RawTargetTests
{
    /// <summary>-EINVAL.</summary>
    private const int Einval = -22;

    /// <summary>What scripts leave in the URLs that they give to fetch, as browsers send it (the owner's page of 2026-12-29 has these).</summary>
    private static readonly string[] s_targets =
        ["/search?tags=a|b", "/list?filter={%22size%22:%22L%22}", "/calc?q=x^2", "/open?path=C:\\temp", "/sale?discount=100%", "/a|b/50%/c", "/quoted?q=\"a\"&r=<b>&s=`c`"];

    // ---- the parser and the two request views ----------------------------------------------------------------

    /// <summary>
    /// Every octet in every place of a target, in every version: a URI's characters are taken by either rule, those that only a raw target holds by the one that knows them, which then says so in the request's flags,
    /// and a control character, a space, '#' and whatever lies beyond ASCII by neither.
    /// </summary>
    /// <param name="version">11: httpasm_h1_parse_request; 20 and 30: the request views of a decoded head.</param>
    [Theory]
    [InlineData(11)]
    [InlineData(20)]
    [InlineData(30)]
    public void TakesEveryOctetByTheRuleThatKnowsIt(int version)
    {
        Platform.RequireLinuxX64();
        var counts = new Dictionary<int, int> { [-1] = 0, [0] = 0, [1] = 0 };
        for (int octet = 0; octet < 256; octet++)
        {
            char c = (char)octet;
            if (version == 11 && c is ' ' or '\t' or '\r' or '\n')
            {
                continue;                                                       // (they end an HTTP/1.1 target, or its line)
            }

            string far = new('p', 40);                                          // (past one step of 16 octets, and of 32)
            foreach (string target in new[] { $"/{c}", $"/a{c}b", $"/{c}41", $"/a?{c}", $"/a?b={c}&c", $"/{far}{c}{far}", $"/{far}?{far}{c}" })
            {
                counts[Kind(target)]++;
                Hold(version, target, Kind(target));
            }
        }

        Assert.True(counts[-1] > 7 * 128 && counts[0] > 7 * 80 && counts[1] > 7 * 9, string.Join(", ", counts));
    }

    /// <summary>
    /// A '%' that begins no escape stands for itself, and what follows it is read as what it is: another '%' may begin one, and an octet that no target may hold is refused behind it as anywhere.
    /// </summary>
    /// <param name="target">The target.</param>
    /// <param name="kind">0: a URI's; 1: a raw target's; -1: nobody's.</param>
    [Theory]
    [InlineData("/%", 1)]
    [InlineData("/a%", 1)]
    [InlineData("/a%4", 1)]
    [InlineData("/a%4g", 1)]
    [InlineData("/a%g4", 1)]
    [InlineData("/a%zz/b", 1)]
    [InlineData("/%%", 1)]
    [InlineData("/%%41", 1)]
    [InlineData("/%41%", 1)]
    [InlineData("/a%4|", 1)]
    [InlineData("/a%|4", 1)]
    [InlineData("/a?discount=100%", 1)]
    [InlineData("/a?x=100%&y=%41", 1)]
    [InlineData("/%25", 0)]
    [InlineData("/%aF?%Ff", 0)]
    [InlineData("/a%#1", -1)]
    [InlineData("/a%4\u00e9", -1)]
    [InlineData("/%\u007f1", -1)]
    public void APercentSignWithoutItsDigitsStandsForItself(string target, int kind)
    {
        Platform.RequireLinuxX64();
        Assert.Equal(kind, Kind(target));
        foreach (int version in new[] { 11, 20, 30 })
        {
            Hold(version, target, kind);
            // (Ended by what the vector steps of the views take at once, which must not look past the value.)
            for (int before = 0; before < 40; before++)
            {
                Hold(version, "/" + new string('y', before) + target, kind);
            }
        }
    }

    /// <summary>
    /// An authority holds nothing raw, wherever a request names one: an application reads it as its own host's name. So a target in absolute-form is an http or https URI, whose authority keeps its grammar, or it holds a
    /// URI's characters alone; and CONNECT's and OPTIONS' own forms stay what they are.
    /// </summary>
    /// <param name="method">The method.</param>
    /// <param name="target">The target.</param>
    /// <param name="strict">What a parser says of it that was not told of raw targets: 0, or the rule that refuses it.</param>
    /// <param name="raw">What one says that was.</param>
    [Theory]
    [InlineData("GET", "http://h/a|b", ParseErrorTarget, 0)]
    [InlineData("GET", "http://h?a|b", ParseErrorTarget, 0)]
    [InlineData("GET", "HTTPS://h:8/{a}", ParseErrorTarget, 0)]
    [InlineData("GET", "http://h/100%", ParseErrorTarget, 0)]
    [InlineData("GET", "http://a|b/", ParseErrorTarget, ParseErrorForm)]
    [InlineData("GET", "http://<script>/", ParseErrorTarget, ParseErrorForm)]
    [InlineData("GET", "http://a%b/", ParseErrorTarget, ParseErrorForm)]
    [InlineData("GET", "http://a%zb/", ParseErrorTarget, ParseErrorForm)]
    [InlineData("GET", "http://a%bz/", ParseErrorTarget, ParseErrorForm)]
    [InlineData("GET", "http://[v1.a|b]/", ParseErrorTarget, ParseErrorForm)]
    [InlineData("GET", "http://[v1.ab]/", 0, 0)]
    [InlineData("GET", "https://[::1|]/", ParseErrorTarget, ParseErrorForm)]
    [InlineData("GET", "http://h:8|0/", ParseErrorTarget, ParseErrorForm)]
    [InlineData("GET", "http://|@h/", ParseErrorTarget, ParseErrorForm)]
    [InlineData("GET", "http:|", ParseErrorTarget, ParseErrorForm)]
    [InlineData("GET", "x://<script>/", ParseErrorTarget, ParseErrorTarget)]
    [InlineData("GET", "x://h/a|b", ParseErrorTarget, ParseErrorTarget)]
    [InlineData("GET", "httpx://h/a|b", ParseErrorTarget, ParseErrorTarget)]
    [InlineData("GET", "htxp://h/a|b", ParseErrorTarget, ParseErrorTarget)]
    [InlineData("GET", "x:100%", ParseErrorTarget, ParseErrorTarget)]
    [InlineData("GET", "x://h/ab", 0, 0)]
    [InlineData("GET", "x:ab", 0, 0)]
    [InlineData("GET", "|", ParseErrorTarget, ParseErrorForm)]
    [InlineData("GET", "a|b", ParseErrorTarget, ParseErrorForm)]
    [InlineData("CONNECT", "h:443", 0, 0)]
    [InlineData("CONNECT", "a|b:443", ParseErrorTarget, ParseErrorForm)]
    [InlineData("CONNECT", "h%:443", ParseErrorTarget, ParseErrorForm)]
    [InlineData("CONNECT", "a%b", ParseErrorTarget, ParseErrorForm)]
    [InlineData("CONNECT", "a%bz:443", ParseErrorTarget, ParseErrorForm)]
    [InlineData("CONNECT", "[v1.a|b]:443", ParseErrorTarget, ParseErrorForm)]
    [InlineData("CONNECT", "[v1.ab]:443", 0, 0)]
    [InlineData("OPTIONS", "*", 0, 0)]
    [InlineData("OPTIONS", "*|", ParseErrorTarget, ParseErrorForm)]
    public void AnAuthorityHoldsNothingRaw(string method, string target, int strict, int raw)
    {
        Platform.RequireLinuxX64();
        string head = $"{method} {target} HTTP/1.1\r\nHost: h\r\n\r\n";
        foreach ((uint flags, int expected) in new[] { (0u, strict), (Abi.RawTargets, raw) })
        {
            ParsedRequest r = H1Parsing.Parse(head, new H1Limits { Flags = flags });
            Assert.Equal((flags, expected == 0 ? head.Length : -400, (ParseError)expected), (flags, r.Result, r.Error));
            if (expected == 0)
            {
                Assert.Equal((target, Kind(target) == 1), (r.Target, (r.Flags & Abi.RequestRawTarget) != 0));
                Assert.All(r.Authority ?? "", c => Assert.Equal(0, Kind("/" + c)));
            }
        }

        // The writer of a request keeps the same rule: what it lets through, a parser takes.
        foreach ((uint flags, int expected) in new[] { (0u, strict), (Abi.RequestRawTarget, raw) })
        {
            (long result, string text) = H1Messages.WriteRequest(method, target, "h", flags: flags);
            Assert.Equal((flags, expected == 0), (flags, result > 0));
            Assert.Equal(expected == 0 ? result : -expected, result);
            Assert.Equal(expected == 0 ? $"{method} {target} HTTP/1.1" : "", text.Split("\r\n")[0]);
        }
    }

    /// <summary>A target too long is refused for its length by either rule, once its characters may stand: 414, which the one that knows no raw targets says of a URI's alone.</summary>
    [Fact]
    public void ALongRawTargetIsRefusedForItsLength()
    {
        Platform.RequireLinuxX64();
        string head = $"GET /{new string('|', 200)} HTTP/1.1\r\nHost: h\r\n\r\n";
        ParsedRequest strict = H1Parsing.Parse(head, new H1Limits { MaxTarget = 100 }), raw = H1Parsing.Parse(head, new H1Limits { MaxTarget = 100, Flags = Abi.RawTargets });
        Assert.Equal((-400, ParseError.Target), (strict.Result, strict.Error));
        Assert.Equal((-414, ParseError.TargetTooLong), (raw.Result, raw.Error));
    }

    // ---- the writer ------------------------------------------------------------------------------------------

    /// <summary>
    /// A request goes out with a raw target where its flags say so, octet for octet as it is, as an http URI for a proxy too; without the word it is refused, and what no target may hold is refused in any case.
    /// </summary>
    [Fact]
    public void AWriterSendsOneWhereItIsToldTo()
    {
        Platform.RequireLinuxX64();
        for (int octet = 0; octet < 256; octet++)
        {
            foreach (string target in new[] { $"/{(char)octet}", $"/a{(char)octet}b?c", $"/a?{(char)octet}41" })
            {
                int kind = Kind(target);
                foreach (uint flags in new[] { 0u, Abi.RequestRawTarget })
                {
                    bool goes = kind == 0 || (kind == 1 && flags != 0);
                    (long result, string text) = H1Messages.WriteRequest("GET", target, "h", flags: flags);
                    Assert.Equal((target, flags, goes ? text.Length : -(long)ParseError.Target), (target, flags, result));
                    Assert.Equal(goes ? $"GET {target} HTTP/1.1" : "", text.Split("\r\n")[0]);
                }
            }
        }

        foreach (string target in s_targets)
        {
            Assert.Equal(-(long)ParseError.Target, H1Messages.WriteRequest("GET", target, "h:8", flags: Abi.RequestAbsolute).Result);
            Assert.StartsWith($"GET http://h:8{target} HTTP/1.1\r\nHost: h:8\r\n", H1Messages.WriteRequest("GET", target, "h:8", flags: Abi.RequestAbsolute | Abi.RequestRawTarget).Text);
        }
    }

    // ---- a server --------------------------------------------------------------------------------------------

    /// <summary>
    /// A server whose options know raw targets gives them to its handler as they came, the request saying that it has one, over each version; one whose options do not answers 400 (HTTP/3: resets the stream), and its
    /// handler hears of nothing. Either answers what a URI may be, and neither what no target may hold.
    /// </summary>
    /// <param name="version">11, 20 or 30.</param>
    /// <param name="told">Whether the options say HTTPASM_H1_RAW_TARGETS.</param>
    [Theory]
    [InlineData(11, true)]
    [InlineData(11, false)]
    [InlineData(20, true)]
    [InlineData(20, false)]
    [InlineData(30, true)]
    [InlineData(30, false)]
    public void AServerAnswersWhatItWasToldOf(int version, bool told)
    {
        Platform.RequireLinuxX64();
        var seen = new ConcurrentQueue<(string, bool)>();
        using QuicServerConfig? quic = version == 30 ? new QuicServerConfig(["h3"]) : null;
        using var server = new TestServer(x =>
        {
            seen.Enqueue((x.Target, (x.Flags & Abi.RequestRawTarget) != 0));
            x.Respond(200);
        }, workers: 1, limits: new H1Limits { Flags = told ? Abi.RawTargets : 0 }, edit: quic?.Options());
        foreach (string target in s_targets)
        {
            Assert.Equal((target, told ? 200 : 400), (target, Ask(version, server.Port, target)));
        }

        Assert.Equal(200, Ask(version, server.Port, "/plain?a=%41"));
        Assert.Equal(400, Ask(version, server.Port, "/a#b"));
        Assert.Equal(400, Ask(version, server.Port, "/caf\u00c3\u00a9"));
        Assert.Equal([.. told ? s_targets.Select(target => (target, true)) : [], ("/plain?a=%41", false)], seen);
    }

    /// <summary>A server is told of raw targets and of nothing else by its limits' flags: any other, a trailer section's among them, is a caller's mistake (-EINVAL).</summary>
    /// <param name="flags">limits.flags.</param>
    /// <param name="error">What create says.</param>
    [Theory]
    [InlineData(0u, 0)]
    [InlineData(Abi.RawTargets, 0)]
    [InlineData(Abi.JoinFolds, Einval)]
    [InlineData(Abi.JoinFolds | Abi.RawTargets, Einval)]
    [InlineData(4u, Einval)]
    [InlineData(0x80000000u, Einval)]
    public void AServerKnowsOneFlagOfItsLimits(uint flags, int error)
    {
        Platform.RequireLinuxX64();
        var options = new ServerOptions { Flags = ServerIo.NoListen, Limits = new H1Limits { Flags = flags } };
        int said = 0;
        nint server = Native.ServerCreate(&options, &said);
        Assert.Equal((error, error == 0), (said, server != 0));
        if (server != 0)
        {
            Native.ServerDestroy(server);
        }
    }

    /// <summary>A push promises a request that the client could have sent, by the server's own word on targets: a raw one where its options know them, and else nothing.</summary>
    /// <param name="version">20 or 30.</param>
    /// <param name="told">Whether the options say HTTPASM_H1_RAW_TARGETS.</param>
    [Theory]
    [InlineData(20, true)]
    [InlineData(20, false)]
    [InlineData(30, true)]
    [InlineData(30, false)]
    public void APushPromisesWhatAClientCouldHaveSent(int version, bool told)
    {
        Platform.RequireLinuxX64();
        using QuicServerConfig? quic = version == 30 ? new QuicServerConfig(["h3"], configure: c => c->Streams = 64) : null;
        Exchange? promised = null;
        using var server = new TestServer(x =>
        {
            promised = x.Push("GET", "/a|b?c=100%");
            promised?.Respond(200, "pushed");
            x.Respond(200);
        }, workers: 1, limits: new H1Limits { Flags = told ? Abi.RawTargets : 0 }, edit: quic?.Options());
        string[] paths;
        if (version == 20)
        {
            using var c = new H2Connection(server.Port);
            c.SendRequest(1);
            Assert.Equal(200, c.ReadResponse(1).Status);
            paths = [.. c.Promised.Values.Select(fields => fields.Single(f => f.Name == ":path").Value)];
            if (told)
            {
                Assert.Equal("pushed", Encoding.ASCII.GetString(c.ReadResponse(2).Body));
            }
        }
        else
        {
            using var client = new H3Client(server.Port, configure: c => c->Params.InitialMaxStreamsUni = 64);
            Assert.True(client.Connect());
            client.AllowPushes(9);
            client.AwaitControlTaken();
            ulong stream = client.Send(H3Client.Request("GET", "/"));
            Assert.Equal(200, client.Await(stream).Code);
            paths = [.. client.Promises(stream).Select(p => p.Request.Single(f => f.Name == ":path").Value)];
            if (told)
            {
                Assert.Equal("pushed", client.AwaitPush(0).Text);
            }
        }

        Assert.Equal(told ? ["/a|b?c=100%"] : [], paths);
        Assert.Equal(told, promised is not null);
        if (told)
        {
            Assert.Equal(("/a|b?c=100%", Abi.RequestRawTarget), (promised!.Target, promised.Flags & Abi.RequestRawTarget));
        }
    }

    // ---- whoever passes a request on --------------------------------------------------------------------------

    /// <summary>
    /// A request posted to an upstream, whole or as an upload, goes with a raw target over each version where its flags say so; without the word the post is refused for the rule, before anything is sent.
    /// </summary>
    /// <param name="version">The upstream's: 11, 20 or 30.</param>
    [Theory]
    [InlineData(11)]
    [InlineData(20)]
    [InlineData(30)]
    public void AnUpstreamSendsOneWhereItIsToldTo(int version)
    {
        Platform.RequireLinuxX64();
        var seen = new ConcurrentQueue<string>();
        using QuicServerConfig? quic = version == 30 ? new QuicServerConfig(["h3"]) : null;
        using var server = new TestServer(x =>
        {
            seen.Enqueue(x.Target + Encoding.Latin1.GetString(x.Body));
            x.Respond(200);
        }, workers: 1, limits: new H1Limits { Flags = Abi.RawTargets }, edit: quic?.Options());
        using H3UpstreamConfig? client = version == 30 ? new H3UpstreamConfig() : null;
        nint upstream = version switch { 11 => TestProxy.Upstream(server.Port), 20 => UpstreamH2Tests.Upstream(server.Port), _ => client!.Upstream(server.Port) };
        try
        {
            using var engine = new H2Engine();
            using var streams = new StreamEngine(1);
            foreach (string target in s_targets)
            {
                H2Call get = engine.Send(upstream, "GET", target, requestFlags: Abi.RequestRawTarget);
                get.Wait();
                Assert.Equal((target, 0, 200), (target, get.Error, get.Status));
                H2Call lent = engine.Send(upstream, "POST", target, "+lent"u8.ToArray(), borrowed: true, requestFlags: Abi.RequestRawTarget);
                lent.Wait();
                Assert.Equal((target, 0, 200), (target, lent.Error, lent.Status));
                StreamCall upload = streams.PostUpload(upstream, target, 7, pull: false, requestFlags: Abi.RequestRawTarget);
                Assert.Equal(0, upload.Send("+pieces"u8, last: true));
                upload.WaitHead();
                Assert.Equal((target, 0, 200), (target, upload.HeadError, upload.Status));
                Assert.Equal([target, target + "+lent", target + "+pieces"], seen);
                seen.Clear();

                string rule = (-(H3ClientTests.Rule + (int)ParseError.Target)).ToString(CultureInfo.InvariantCulture);
                Assert.EndsWith(rule, Assert.Throws<InvalidOperationException>(() => engine.Send(upstream, "GET", target)).Message, StringComparison.Ordinal);
                Assert.EndsWith(rule, Assert.Throws<InvalidOperationException>(() => streams.PostUpload(upstream, target, 1)).Message, StringComparison.Ordinal);
            }

            Assert.Empty(seen);
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>The C client sends one over HTTP/1.1 and HTTP/3 where the request's flags say so, and refuses it unsent, its connection as it was, where they do not.</summary>
    /// <param name="version">11 or 30.</param>
    [Theory]
    [InlineData(11)]
    [InlineData(30)]
    public void AClientSendsOneWhereItIsToldTo(int version)
    {
        Platform.RequireLinuxX64();
        var seen = new ConcurrentQueue<string>();
        using QuicServerConfig? quic = version == 30 ? new QuicServerConfig(["h3"]) : null;
        using var server = new TestServer(x =>
        {
            seen.Enqueue(x.Target);
            x.Respond(200);
        }, workers: 1, limits: new H1Limits { Flags = Abi.RawTargets }, edit: quic?.Options());
        using HttpsClientConfig? config = version == 30 ? H3ClientTests.ClientConfig() : null;
        using AsmClient client = version == 30 ? H3ClientTests.Connect(server.Port, config!) : new AsmClient(server.Port);
        foreach (string target in s_targets)
        {
            Assert.Equal(-(H3ClientTests.Rule + (int)ParseError.Target), client.Send("GET", target).Result);
            ClientResult sent = client.Send("GET", target, flags: Abi.RequestRawTarget);
            Assert.Equal((target, 0, 200), (target, sent.Result, sent.Status));
        }

        Assert.Equal(s_targets, seen);
    }

    /// <summary>
    /// The proxy passes on a target that its server was told to take, octet for octet: what it means is the upstream's to say. Over HTTP/1.1 and HTTP/2 on either side, and out of a URI that names the server as well.
    /// </summary>
    /// <param name="front">The client's version: 11 or 20.</param>
    /// <param name="back">The upstream's.</param>
    [Theory]
    [InlineData(11, 11)]
    [InlineData(20, 11)]
    [InlineData(11, 20)]
    [InlineData(20, 20)]
    public void AProxyPassesOneOnAsItCame(int front, int back)
    {
        Platform.RequireLinuxX64();
        var seen = new ConcurrentQueue<string>();
        using var origin = new TestServer(x =>
        {
            seen.Enqueue(x.Target);
            x.Respond(200);
        }, workers: 1, limits: new H1Limits { Flags = Abi.RawTargets });
        using var proxy = new TestProxy([(null, origin.Port)], options: o =>
        {
            o.Members->Flags = back == 20 ? UpstreamAbi.MemberH2c : 0;
            return o;
        });
        using var server = new TestServer(Native.ProxyHandlerFunction, proxy.Pointer, workers: 1, edit: (ref ServerOptions o) => o.Limits.Flags = Abi.RawTargets);
        foreach (string target in s_targets)
        {
            Assert.Equal((target, 200), (target, Ask(front, server.Port, target)));
        }

        Assert.Equal(s_targets, seen);
        if (front == 11)
        {
            seen.Clear();
            Assert.Equal(200, Ask(front, server.Port, "http://a.test/a|b?c=100%"));
            Assert.Equal(200, Ask(front, server.Port, "http://a.test?a|b"));
            Assert.Equal(["/a|b?c=100%", "/?a|b"], seen);
        }
    }

    // ---- what they share --------------------------------------------------------------------------------------

    /// <summary><see cref="ParseError.Target"/>, for the attributes.</summary>
    private const int ParseErrorTarget = (int)ParseError.Target;

    /// <summary><see cref="ParseError.TargetForm"/>, for the attributes.</summary>
    private const int ParseErrorForm = (int)ParseError.TargetForm;

    /// <summary>What a target is made of, by RFC 3986 and the flag's own text, read here octet by octet and apart from the library's table.</summary>
    /// <param name="target">The target, a Latin-1 letter for each octet.</param>
    /// <returns>0: a URI's characters, every '%' with its digits; 1: some that only a raw target holds, or a '%' without them; -1: an octet that no target may hold.</returns>
    private static int Kind(string target)
    {
        int kind = 0;
        for (int i = 0; i < target.Length; i++)
        {
            char c = target[i];
            if (c is <= ' ' or >= '\u007f' or '#')
            {
                return -1;
            }

            if ("\"<>\\^`{|}".Contains(c))
            {
                kind = 1;
            }
            else if (c == '%')
            {
                if (i + 2 < target.Length && char.IsAsciiHexDigit(target[i + 1]) && char.IsAsciiHexDigit(target[i + 2]))
                {
                    i += 2;
                }
                else
                {
                    kind = 1;
                }
            }
        }

        return kind;
    }

    /// <summary>Holds what a version's rules say of a target in origin-form, with the flag and without it, to what the target is made of.</summary>
    /// <param name="version">11, 20 or 30.</param>
    /// <param name="target">The target.</param>
    /// <param name="kind"><see cref="Kind"/>'s answer for it.</param>
    private static void Hold(int version, string target, int kind)
    {
        foreach (uint flags in new[] { 0u, Abi.RawTargets })
        {
            bool taken = kind == 0 || (kind == 1 && flags != 0);
            (ParseError error, uint said, string? read) = Read(version, target, flags);
            Assert.Equal((version, target, flags, taken), (version, target, flags, error == ParseError.None));
            if (taken)
            {
                Assert.Equal((target, kind == 1 ? Abi.RequestRawTarget : 0), (read, said & Abi.RequestRawTarget));
            }
            else if (kind == 1 || version == 11)
            {
                Assert.Equal((target, flags, ParseError.Target), (target, flags, error));
            }
            else
            {
                // (A control character, or a space at an end, no field's value may hold in HTTP/2 and HTTP/3: the value's own rule says so first.)
                Assert.True(error is ParseError.Target or ParseError.FieldValue, $"{version} {target}: {error}");
            }
        }
    }

    /// <summary>What a version's rules make of a GET of a target.</summary>
    /// <param name="version">11, 20 or 30.</param>
    /// <param name="target">The target.</param>
    /// <param name="flags">HTTPASM_H1_RAW_TARGETS, or 0.</param>
    /// <returns>The rule that refuses it (None: taken), the request's flags, and its target.</returns>
    private static (ParseError Error, uint Flags, string? Target) Read(int version, string target, uint flags)
    {
        if (version == 11)
        {
            byte[] head = Encoding.Latin1.GetBytes($"GET {target} HTTP/1.1\r\nHost: h\r\n\r\n");
            var fields = stackalloc HttpField[128];
            var limits = new H1Limits { Flags = flags };
            HttpRequest parsed = default;
            nuint scanFrom = 0;
            fixed (byte* octets = head)
            {
                // (Without the flag a caller gives no limits at all, which has to mean the default for this one too.)
                long length = Native.H1ParseRequest(octets, (nuint)head.Length, &scanFrom, flags == 0 ? null : &limits, &parsed, fields);
                Assert.Equal(parsed.Error == 0 ? head.Length : -400, length);
                return ((ParseError)parsed.Error, parsed.Flags, parsed.Target == null ? null : Encoding.Latin1.GetString(parsed.Target, (int)parsed.TargetLength));
            }
        }

        using var native = new NativeFields([(":method", "GET"), (":scheme", "https"), (":path", target), (":authority", "h")]);
        HttpRequest request = default;
        int result = version == 20 ? Native.H2Request(native.Pointer, native.Count, &request, flags) : Native.H3Request(native.Pointer, native.Count, &request, flags);
        Assert.Equal(-result, request.Error);
        return ((ParseError)request.Error, request.Flags, request.Target == null ? null : Encoding.Latin1.GetString(request.Target, (int)request.TargetLength));
    }

    /// <summary>One GET of a target over a connection of its own.</summary>
    /// <param name="version">11, 20 or 30.</param>
    /// <param name="port">The server's port.</param>
    /// <param name="target">The target.</param>
    /// <returns>The answer's status; 400 too where HTTP/3 resets the stream for a malformed request, which is its way to say so.</returns>
    private static int Ask(int version, int port, string target)
    {
        if (version == 11)
        {
            using var c = new RawConnection(port);
            c.Send($"GET {target} HTTP/1.1\r\nHost: localhost\r\n\r\n");
            return c.ReadResponse().Status;
        }

        if (version == 20)
        {
            using var c = new H2Connection(port);
            c.SendRequest(1, path: target);
            c.Expect(H2Connection.Headers, 1);
            int status = int.Parse(c.Decoded[1].First(f => f.Name == ":status").Value, CultureInfo.InvariantCulture);
            if (status == 400)
            {
                Assert.Equal(1u, c.ExpectReset(1));                             // (PROTOCOL_ERROR behind it: RFC 9113 8.1.1)
            }

            return status;
        }

        using var client = new H3Client(port);
        Assert.True(client.Connect());
        H3Answer answer = client.Exchange(H3Client.Request("GET", target));
        Assert.Equal(answer.Code == 0, answer.Reset == (ulong)H3Codes.MessageError);
        return answer.Code == 0 ? 400 : answer.Code;
    }
}
