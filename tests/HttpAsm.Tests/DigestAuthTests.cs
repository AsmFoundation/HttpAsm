using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) HTTP's Digest authentication (semantics/digest.asm, RFC 7616), held to the RFC's own examples octet for octet, and to
/// <see cref="DigestModel"/> - the RFC's formulas over .NET's hashes - for every algorithm, quality of protection, form of a user name and
/// shape of a challenge. Sessions, texts and inputs all end at inaccessible pages (<see cref="DigestSession"/>). DigestPeerTests holds
/// the same code to .NET's own handler.
/// </summary>
public sealed unsafe class DigestAuthTests
{
    /// <summary>RFC 7616 3.9.1's cnonce: the Base64 of 33 octets.</summary>
    private const string RfcCnonce = "f2/wE4q74E6zIJEtWaHKaf5wv/H5QzzpXusqGemxURZJ";

    /// <summary>3.9.1's challenge, but for its algorithm.</summary>
    private const string RfcChallenge = "Digest realm=\"http-auth@example.org\", qop=\"auth, auth-int\", algorithm=ALGORITHM, " +
        "nonce=\"7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v\", opaque=\"FQhe/qaU925kfnzjCev0ciny7QMkPqMAFRtzCUYo5tdS\"";

    /// <summary>
    /// RFC 7616 3.9.1's two answers, with MD5 and with SHA-256, octet for octet (its lines joined, as 2.1 says of them): the parameters'
    /// order, which are quoted and which are not (3.4), the nonce count's eight digits, the algorithm and the opaque as the server gave
    /// them.
    /// </summary>
    /// <param name="algorithm">The algorithm.</param>
    /// <param name="response">The example's response.</param>
    [Theory]
    [InlineData("MD5", "8ca523f5e9506fed4657c9700eebdbec")]
    [InlineData("SHA-256", "753927fa0e85d155564e2e272a28d1802ca10daf4496794697cf8db5856cb6c1")]
    [Requirement("RFC7616-3.2-p1", "RFC7616-3.3-p15#1", "RFC7616-3.3-p31#1", "RFC7616-3.4-p14", "RFC7616-3.4-p16", "RFC7616-3.4-p18",
        "RFC7616-3.4-p21", "RFC7616-3.4-p22", "RFC7616-3.4.6-p1#1", "RFC7616-3.4.6-p1#2", "RFC9110-11.5-5")]
    public void AnswersAsTheRfcsFirstExample(string algorithm, string response)
    {
        Platform.RequireLinuxX64();
        using DigestSession session = DigestSession.Make(RfcChallenge.Replace("ALGORITHM", algorithm, StringComparison.Ordinal), "Mufasa", "Circle of Life", RfcCnonce);
        Assert.Equal(3u, Native.DigestQop(session.Pointer));
        DigestSession.Answered answered = session.Write("GET", "/dir/index.html");
        Assert.Equal("Digest username=\"Mufasa\", realm=\"http-auth@example.org\", uri=\"/dir/index.html\", " +
            $"algorithm={algorithm}, nonce=\"7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v\", nc=00000001, cnonce=\"{RfcCnonce}\", qop=auth, " +
            $"response=\"{response}\", opaque=\"FQhe/qaU925kfnzjCev0ciny7QMkPqMAFRtzCUYo5tdS\"", answered.Text);
        Assert.Equal((1u, 1u), (answered.Count, answered.Qop));
    }

    /// <summary>
    /// 3.9.2's example: SHA-512-256, the user "J&#228;s&#248;n Doe" hashed where the server says userhash=true, and as username* in UTF-8 where
    /// it does not. Its response and its hashed name are erratum 4897's: the RFC printed SHA-512's first half, which is not the
    /// SHA-512/256 of FIPS 180-4 that 3.2 names (and that curl and lighttpd compute).
    /// </summary>
    [Fact]
    [Requirement("RFC7616-3.4-p20", "RFC7616-3.4.4-p2#1", "RFC7616-3.3-p33", "RFC7616-3.3-p35", "RFC7616-3.4-p6")]
    public void AnswersAsTheRfcsSecondExample()
    {
        Platform.RequireLinuxX64();
        const string challenge = "Digest realm=\"api@example.org\", qop=\"auth\", algorithm=SHA-512-256, " +
            "nonce=\"5TsQWLVdgBdmrQ0XsxbDODV+57QdFR34I9HAbC/RVvkK\", opaque=\"HRPCssKJSGjCrkzDg8OhwpzCiGPChXYjwrI2QmXDnsOS\", charset=UTF-8, userhash=true";
        const string rest = ", realm=\"api@example.org\", uri=\"/doe.json\", algorithm=SHA-512-256, " +
            "nonce=\"5TsQWLVdgBdmrQ0XsxbDODV+57QdFR34I9HAbC/RVvkK\", nc=00000001, cnonce=\"NTg6RKcb9boFIAS3KrFK9BGeh+iDa/sm6jUMp2wds69v\", qop=auth, " +
            "response=\"3798d4131c277846293534c3edc11bd8a5e4cdcbff78b05db9d95eeb1cec68a5\", opaque=\"HRPCssKJSGjCrkzDg8OhwpzCiGPChXYjwrI2QmXDnsOS\"";
        using (DigestSession hashed = DigestSession.Make(challenge, "J\u00e4s\u00f8n Doe", "Secret, or not?", "NTg6RKcb9boFIAS3KrFK9BGeh+iDa/sm6jUMp2wds69v"))
        {
            Assert.Equal("Digest username=\"793263caabb707a56211940d90411ea4a575adeccb7e360aeb624ed06ece9b0b\"" + rest + ", userhash=true",
                hashed.Write("GET", "/doe.json").Text);
        }

        // Without userhash the example goes on to say userhash=false, which is what its absence says (3.4: "Default value is "false"").
        using DigestSession clear = DigestSession.Make(challenge.Replace(", userhash=true", ", userhash=false", StringComparison.Ordinal),
            "J\u00e4s\u00f8n Doe", "Secret, or not?", "NTg6RKcb9boFIAS3KrFK9BGeh+iDa/sm6jUMp2wds69v");
        Assert.Equal("Digest username*=UTF-8''J%C3%A4s%C3%B8n%20Doe" + rest, clear.Write("GET", "/doe.json").Text);
    }

    /// <summary>RFC 2069 2.4's example, a server that offers no qop, with the response its verified erratum 749 computes: neither a
    /// cnonce nor a count goes out.</summary>
    [Fact]
    public void AnswersAServerOfRfc2069()
    {
        Platform.RequireLinuxX64();
        using DigestSession session = DigestSession.Make("Digest realm=\"testrealm@host.com\", nonce=\"dcd98b7102dd2f0e8b11d0f600bfb0c093\", " +
            "opaque=\"5ccc069c403ebaf9f0171e9517f40e41\"", "Mufasa", "CircleOfLife", RfcCnonce);
        Assert.Equal(0u, Native.DigestQop(session.Pointer));
        for (int i = 0; i < 3; i++)
        {
            DigestSession.Answered answered = session.Write("GET", "/dir/index.html");
            Assert.Equal("Digest username=\"Mufasa\", realm=\"testrealm@host.com\", uri=\"/dir/index.html\", nonce=\"dcd98b7102dd2f0e8b11d0f600bfb0c093\", " +
                "response=\"1949323746fe6a43ef61f9606e7febea\", opaque=\"5ccc069c403ebaf9f0171e9517f40e41\"", answered.Text);
            Assert.Equal((0u, 0u), (answered.Count, answered.Qop));
        }
    }

    // ---- against the model -------------------------------------------------------------------------------------

    /// <summary>A parameter's value in three forms.</summary>
    /// <param name="Wire">As the challenge has it, with its quotes if any.</param>
    /// <param name="Meaning">What it means: its quoting undone.</param>
    /// <param name="Echo">What goes between the DQUOTEs of our answer.</param>
    private sealed record Raw(string Wire, string Meaning, string Echo)
    {
        /// <summary>A quoted-string whose content goes back as it came.</summary>
        /// <param name="content">What stands between its quotes.</param>
        /// <returns>The three forms.</returns>
        public static Raw Quoted(string content) => new($"\"{content}\"", Regex.Replace(content, @"\\(.)", "$1", RegexOptions.Singleline), content);

        /// <summary>A value without quotes.</summary>
        /// <param name="value">The value.</param>
        /// <returns>The three forms.</returns>
        public static Raw Bare(string value) => new(value, value, value.Replace("\\", "\\\\", StringComparison.Ordinal));
    }

    /// <summary>A user name as an ext-value (RFC 8187 3.2.1): the characters a parameter's value may hold as they are, the rest encoded.</summary>
    /// <param name="octets">Its UTF-8.</param>
    /// <returns>The value-chars.</returns>
    private static string Encoded(byte[] octets) => string.Concat(octets.Select(c =>
        char.IsAsciiLetterOrDigit((char)c) || "!#$&+-.^_`|~".Contains((char)c, StringComparison.Ordinal) ? ((char)c).ToString() : $"%{c:X2}"));

    /// <summary>The answer the RFC asks for, whole.</summary>
    /// <param name="model">The session.</param>
    /// <param name="realm">The realm.</param>
    /// <param name="nonce">The nonce.</param>
    /// <param name="opaque">The opaque, or null.</param>
    /// <param name="userhash">Whether the server takes a hashed name.</param>
    /// <param name="method">The method.</param>
    /// <param name="target">The request-target.</param>
    /// <param name="qop">The qop, or null.</param>
    /// <param name="count">The nonce count.</param>
    /// <param name="content">The content, for auth-int.</param>
    /// <returns>The field's value, Latin-1.</returns>
    private static string Answer(DigestModel model, Raw realm, Raw nonce, Raw? opaque, bool userhash, string method, string target, string? qop, uint count, byte[]? content)
    {
        string name = userhash ? $"username=\"{model.UserHash()}\""
            : model.User.Any(c => c >= 0x80) ? $"username*=UTF-8''{Encoded(model.User)}"
            : $"username=\"{Encoding.ASCII.GetString(model.User).Replace("\\", "\\\\", StringComparison.Ordinal).Replace("\"", "\\\"", StringComparison.Ordinal)}\"";
        return $"Digest {name}, realm=\"{realm.Echo}\", uri=\"{target}\"{(model.Algorithm is null ? "" : $", algorithm={model.Algorithm}")}, nonce=\"{nonce.Echo}\"" +
            (qop is null ? "" : $", nc={count.ToString("x8", CultureInfo.InvariantCulture)}, cnonce=\"{model.Cnonce}\", qop={qop}") +
            $", response=\"{model.Response(method, target, qop, count, content)}\"{(opaque is null ? "" : $", opaque=\"{opaque.Echo}\"")}{(userhash ? ", userhash=true" : "")}";
    }

    /// <summary>
    /// Three thousand sessions of random challenges, names and passwords - every algorithm in several spellings, every offer of a qop,
    /// realms with quoted-pairs, commas and octets past US-ASCII, or without quotes or empty or missing, nonces of 0 to 150 octets so
    /// that every hash's block ends at every place of them, names plain, quoted, in UTF-8 or hashed, passwords of any octets - each
    /// answering three requests: every text is the model's whole, the counts rise by one, and auth-int is taken exactly where the content
    /// is given or nothing else is offered.
    /// </summary>
    [Fact]
    [Requirement("RFC7616-3.3-p31#2", "RFC7616-4-p3", "RFC7616-4-p4", "RFC7616-3.6-p3#1")]
    public void AnswersAsTheModelDoes()
    {
        Platform.RequireLinuxX64();
        var random = new Random(7616);
        string?[] algorithms = [null, "MD5", "md5", "MD5-sess", "mD5-SESS", "SHA-256", "sha-256", "SHA-256-sess", "SHA-512-256", "SHA-512-256-sess", "sha-512-256-SESS"];
        (string? Text, uint Offers)[] qops = [(null, 0), ("\"auth\"", 1), ("\"auth-int\"", 2), ("\"auth,auth-int\"", 3), ("\"auth-int , AUTH\"", 3), ("auth", 1), ("\"\"", 0), ("\" ,\t\"", 0),
            ("\"auth-conf, auth, x\"", 1), ("\"aut, authh, auth-in, auth-intt, authenti, auth\"", 1), ("\"a\\uth\\-int\"", 2), ("\"four, auth auth-int\"", 3), ("\"\\auth\\,\\auth-int\"", 3)];
        string[] users = ["Mufasa", "", "a", "Aladdin \"the\" \\Great", "J\u00e4s\u00f8n Doe", "\u65e5\u672c\u8a9e", "tab-less name, with (every) kind; of [thing] = %20*'", new string('u', 300),
            "\u00e9 !\"#$%&'()*+,-./09;<=>?@AZ[\\]^_`az{|}~"];
        T One<T>(T[] of) => of[random.Next(of.Length)];
        Raw Value(int most)
        {
            int length = random.Next(most + 1);
            var content = new StringBuilder();
            while (content.Length < length)
            {
                int c = random.Next(100);
                content.Append(c < 85 ? "ABCDabcd0189+/=@., "[random.Next(19)].ToString() : c < 90 ? "\\\"" : c < 94 ? "\\\\" : c < 96 ? "\\a" : c < 98 ? "\u00e9" : "\t");
            }

            return Raw.Quoted(content.ToString());
        }

        int withoutQop = 0, integrity = 0;
        for (int i = 0; i < 3_000; i++)
        {
            string? algorithm = One(algorithms);
            (string? Text, uint Offers) qop = One(qops);
            if (algorithm?.EndsWith("sess", StringComparison.OrdinalIgnoreCase) == true && qop.Offers == 0)
            {
                qop = ("\"auth\"", 1);                                  // (without one no -sess can be answered)
            }

            Raw? realm = random.Next(12) switch { 0 => null, 1 => Raw.Bare("NETGEAR"), 2 => Raw.Bare("DOMAIN\\x\\"), 3 => Raw.Quoted(""), _ => Value(60) };
            Raw nonce = random.Next(8) == 0 ? Raw.Bare(new string('n', random.Next(150)) + "/=") : Value(150);
            Raw? opaque = random.Next(3) switch { 0 => null, 1 => Raw.Quoted(""), _ => Value(80) };
            bool userhash = random.Next(4) == 0;
            byte[] user = Encoding.UTF8.GetBytes(One(users)), password = new byte[random.Next(100)], cnonce = new byte[random.Next(12, 60)];
            random.NextBytes(password);
            random.NextBytes(cnonce);
            string[] parts =
            [
                .. realm is null ? (string[])[] : [$"realm={realm.Wire}"], $"nonce={nonce.Wire}", .. opaque is null ? (string[])[] : [$"opaque={opaque.Wire}"],
                .. algorithm is null ? (string[])[] : [$"algorithm={(random.Next(3) == 0 ? $"\"{algorithm}\"" : algorithm)}"], .. qop.Text is null ? (string[])[] : [$"qop={qop.Text}"],
                .. userhash ? (string[])["userhash=TRUE"] : random.Next(2) == 0 ? ["userhash=false"] : [], .. random.Next(2) == 0 ? (string[])["charset=\"UTF-8\", stale=false, x=y"] : [],
            ];
            random.Shuffle(parts);
            string challenge = "Digest " + string.Join(", ", parts);
            using DigestSession session = DigestSession.Make(challenge, user, password, cnonce, out int error)!;
            Assert.True(error == 0, $"{error}: {challenge}");
            Assert.Equal(qop.Offers, Native.DigestQop(session.Pointer));
            var model = new DigestModel(algorithm, user, Encoding.Latin1.GetBytes(realm?.Meaning ?? ""), password, Encoding.Latin1.GetBytes(nonce.Meaning),
                Convert.ToBase64String(cnonce.AsSpan(0, Math.Min(cnonce.Length, 48))));
            for (uint request = 1; request <= 3; request++)
            {
                string method = One(["GET", "POST", "PATCH", "M-SEARCH"]), target = One(["/", "*", "/dir/index.html?a=b&c=%22", "http://www.example.org/x", "www.example.org:443", "/" + new string('t', random.Next(200))]);
                byte[]? content = qop.Offers == 2 || random.Next(2) == 0 ? new byte[random.Next(200)] : null;
                random.NextBytes(content ?? []);
                string? chosen = (qop.Offers & 2) != 0 && content is not null ? "auth-int" : qop.Offers == 0 ? null : "auth";
                DigestSession.Answered answered = session.Write(method, target, content);
                string expected = Answer(model, realm ?? Raw.Quoted(""), nonce, opaque, userhash, method, target, chosen, chosen is null ? 0 : request, content);
                Assert.True(expected == answered.Text, $"{challenge}\n  model: {expected}\n  ours:  {answered.Text}");
                Assert.Equal((chosen is null ? 0 : request, chosen switch { null => 0u, "auth" => 1u, _ => 2u }), (answered.Count, answered.Qop));
                withoutQop += chosen is null ? 1 : 0;
                integrity += chosen == "auth-int" ? 1 : 0;
            }
        }

        Assert.True(withoutQop > 500 && integrity > 1_000, $"{withoutQop}, {integrity}");       // each form met
    }

    /// <summary>
    /// A "\" before the DQUOTE that ends the whole field quotes nothing: realm="DOMAIN\" comes from a server that names a Windows domain and
    /// knows no quoting. It is hashed as the octet it is and goes back as a quoted-pair, for as it came it would quote the DQUOTE behind it. So
    /// in every parameter that goes back, alone or behind pairs that do quote; and in a nonce named for later, which is known for the one in
    /// use when it is.
    /// </summary>
    [Fact]
    public void TakesABackslashThatQuotesNothing()
    {
        Platform.RequireLinuxX64();
        foreach ((string content, string meaning, string echo) in new[]
        {
            ("DOMAIN\\", "DOMAIN\\", "DOMAIN\\\\"), ("a \\\"b\\\" \\c\\", "a \"b\" c\\", "a \\\"b\\\" \\c\\\\"), ("\\", "\\", "\\\\"), ("\\\\\\", "\\\\", "\\\\\\\\"),
        })
        {
            Raw odd = new($"\"{content}\"", meaning, echo), plain = Raw.Quoted("x");
            foreach (string last in new[] { "realm", "nonce", "opaque" })
            {
                Raw realm = last == "realm" ? odd : plain, nonce = last == "nonce" ? odd : plain, opaque = last == "opaque" ? odd : plain;
                string challenge = "Digest qop=auth, " + string.Join(", ", new[] { ("realm", realm), ("nonce", nonce), ("opaque", opaque) }.OrderBy(p => p.Item1 == last).Select(p => $"{p.Item1}={p.Item2.Wire}"));
                using DigestSession session = DigestSession.Make(challenge, "u", "p", RfcCnonce);
                DigestModel Model(Raw current) => new(null, "u"u8.ToArray(), Encoding.ASCII.GetBytes(realm.Meaning), "p"u8.ToArray(), Encoding.ASCII.GetBytes(current.Meaning), RfcCnonce);
                Assert.Equal(Answer(Model(nonce), realm, nonce, opaque, false, "GET", "/", "auth", 1, null), session.Write("GET", "/").Text);
                using DigestSession? later = session.Next($"nextnonce={odd.Wire}", out int made);
                Assert.Equal(last == "nonce" ? 0 : 1, made);
                if (later is not null)
                {
                    Assert.Equal(Answer(Model(odd), realm, odd, opaque, false, "GET", "/", "auth", 1, null), later.Write("GET", "/").Text);
                }
            }
        }
    }

    /// <summary>
    /// Every nonce of 0 to 260 octets with every algorithm: the running hash behind H(A1) and the nonce stands at each place of its block,
    /// and the last block that a request adds is one or two; and every target of 1 to 200 octets, whose digest is.
    /// </summary>
    [Fact]
    public void HashesAcrossEveryBlocksEnd()
    {
        Platform.RequireLinuxX64();
        foreach (string algorithm in new[] { "MD5", "SHA-256", "SHA-512-256", "SHA-512-256-sess" })
        {
            for (int length = 0; length <= 260; length++)
            {
                Raw nonce = Raw.Quoted(new string('n', length)), realm = Raw.Quoted("r");
                using DigestSession session = DigestSession.Make($"Digest realm=\"r\", nonce={nonce.Wire}, algorithm={algorithm}, qop=auth", "u", "p", RfcCnonce);
                var model = new DigestModel(algorithm, "u"u8.ToArray(), "r"u8.ToArray(), "p"u8.ToArray(), Encoding.ASCII.GetBytes(nonce.Meaning), RfcCnonce);
                string target = "/" + new string('t', length % 200);
                Assert.Equal(Answer(model, realm, nonce, null, false, "GET", target, "auth", 1, null), session.Write("GET", target).Text);
            }
        }
    }

    // ---- which challenges ---------------------------------------------------------------------------------------

    /// <summary>
    /// How strong a challenge is, and whether it calls the nonce stale. An algorithm is known in any case, quoted or not, "MD5" where none
    /// is named; one nobody knows makes the challenge one to ignore (3.3). So do a missing nonce, options of qop of which none is known,
    /// a session variant without any, and a parameter given twice (RFC 9110 11.2: "each parameter name MUST only occur once per
    /// challenge"). stale is "case-insensitive", and "anything other than true" is not. A quoted value means what is left without its
    /// quoting slashes: a doubled "\" is one octet of an option that nobody knows.
    /// </summary>
    /// <param name="parameters">The challenge's parameters.</param>
    /// <param name="strength">0, 1 or 2.</param>
    /// <param name="stale">Whether it says stale.</param>
    [Theory]
    [InlineData("nonce=\"1\"", 1, false)]
    [InlineData("nonce=1", 1, false)]
    [InlineData("nonce=\"\"", 1, false)]
    [InlineData("realm=\"a\"", 0, false)]
    [InlineData("realm=\"a\", stale=true", 0, false)]
    [InlineData("nonce=\"1\", algorithm=MD5", 1, false)]
    [InlineData("nonce=\"1\", algorithm=\"md5\"", 1, false)]
    [InlineData("nonce=\"1\", algorithm=\"m\\d5\"", 1, false)]
    [InlineData("nonce=\"1\", algorithm=SHA-256", 2, false)]
    [InlineData("nonce=\"1\", algorithm=sha-512-256", 2, false)]
    [InlineData("nonce=\"1\", algorithm=\"\"", 0, false)]
    [InlineData("nonce=\"1\", algorithm=\"MD5 \"", 0, false)]
    [InlineData("nonce=\"1\", algorithm=MD55", 0, false)]
    [InlineData("nonce=\"1\", algorithm=SHA", 0, false)]
    [InlineData("nonce=\"1\", algorithm=SHA-25", 0, false)]
    [InlineData("nonce=\"1\", algorithm=SHA-257", 0, false)]
    [InlineData("nonce=\"1\", algorithm=SHA-512", 0, false)]
    [InlineData("nonce=\"1\", algorithm=SHA3-256", 0, false)]
    [InlineData("nonce=\"1\", algorithm=SHA-512-256-sess, qop=auth", 2, false)]
    [InlineData("nonce=\"1\", algorithm=SHA-512-256-sessx, qop=auth", 0, false)]
    [InlineData("nonce=\"1\", algorithm=SHA-512-256-ses, qop=auth", 0, false)]
    [InlineData("nonce=\"1\", algorithm=MD5-sess, qop=\"auth\"", 1, false)]
    [InlineData("nonce=\"1\", algorithm=MD5-sess", 0, false)]
    [InlineData("nonce=\"1\", algorithm=SHA-256-sess, qop=\"\"", 0, false)]
    [InlineData("nonce=\"1\", qop=\"auth-conf\"", 0, false)]
    [InlineData("nonce=\"1\", qop=\"four\"", 0, false)]
    [InlineData("nonce=\"1\", qop=\"xauth\"", 0, false)]
    [InlineData("nonce=\"1\", qop=\"xauth-int\"", 0, false)]
    [InlineData("nonce=\"1\", qop=\"auth\\\\\"", 0, false)]
    [InlineData("nonce=\"1\", qop=\"a\\\\uth\"", 0, false)]
    [InlineData("nonce=\"1\", qop=\"auth\\\\,x\"", 0, false)]
    [InlineData("nonce=\"1\", qop=\"\\\\,au\\th\"", 1, false)]
    [InlineData("nonce=\"1\", qop=\"x\\,auth\\\"", 0, false)]
    [InlineData("nonce=\"1\", qop=\"\\auth,x\\\"", 1, false)]
    [InlineData("nonce=\"1\", qop=a\\uth", 0, false)]
    [InlineData("nonce=\"1\", qop=\"auth\\", 0, false)]
    [InlineData("nonce=\"1\", stale=true", 1, true)]
    [InlineData("nonce=\"1\", stale=\"TRUE\"", 1, true)]
    [InlineData("nonce=\"1\", stale=TrUe, algorithm=SHA-256", 2, true)]
    [InlineData("nonce=\"1\", stale=false", 1, false)]
    [InlineData("nonce=\"1\", stale=truee", 1, false)]
    [InlineData("nonce=\"1\", stale=tru", 1, false)]
    [InlineData("nonce=\"1\", stale=trua", 1, false)]
    [InlineData("nonce=\"1\", stale=", 1, false)]
    [InlineData("nonce=\"1\", stale=\"truetrue\"", 1, false)]
    [InlineData("nonce=\"1\", nonce=\"1\"", 0, false)]
    [InlineData("nonce=\"1\", realm=\"a\", Realm=\"a\"", 0, false)]
    [InlineData("nonce=\"1\", qop=auth, qop=auth", 0, false)]
    [InlineData("nonce=\"1\", algorithm=MD5, algorithm=SHA-256", 0, false)]
    [InlineData("nonce=\"1\", userhash=true, userhash=true", 0, false)]
    [InlineData("nonce=\"1\", charset=UTF-8, charset=UTF-8", 0, false)]
    [InlineData("nonce=\"1\", x=1, x=2, rspauth=1, rspauth=2, nc=3, nextnonce=\"4\", nextnonce=5", 1, false)]
    [Requirement("RFC9110-11.2-4", "RFC7616-3.3-p17#2", "RFC7616-3.3-p19")]
    public void KnowsWhatItCanAnswer(string parameters, int strength, bool stale)
    {
        Platform.RequireLinuxX64();
        // (One entry ends inside a quoted-string: no reader hands out such a challenge, so its text is given by hand below.)
        using var text = new GuardedRoom(parameters.Length);
        Encoding.Latin1.GetBytes(parameters, text.Span);
        Challenge c = new() { Scheme = text.At, SchemeLength = 6, Id = 2, Text = text.At, TextLength = (uint)parameters.Length };
        Assert.Equal((strength, stale ? 1 : 0), (Native.DigestStrength(&c), Native.DigestStale(&c)));
        byte[] twelve = new byte[12];
        using var memory = new GuardedRoom(8 * 512);
        fixed (byte* r = twelve)
        {
            Assert.Equal(strength == 0 ? -60 : 0, Native.DigestInit(memory.At, 8 * 512, &c, r, 0, r, 0, r, 12));
        }
    }

    /// <summary>Only a Digest challenge with parameters is one: another scheme's text, a token68, a scheme alone and a text of 16 MiB (of
    /// which nothing is read) have no strength.</summary>
    [Fact]
    public void KnowsNoOtherSchemesChallenge()
    {
        Platform.RequireLinuxX64();
        fixed (byte* text = "nonce=\"1\""u8)
        {
            Challenge good = new() { Id = 2, Text = text, TextLength = 9 };
            Assert.Equal(1, Native.DigestStrength(&good));
            foreach (Challenge bad in new[] { good with { Id = 1 }, good with { Id = 0 }, good with { Flags = 1 }, good with { Text = null, TextLength = 0 }, good with { Text = (byte*)8, TextLength = 1 << 24 } })
            {
                Challenge c = bad;
                Assert.Equal(0, Native.DigestStrength(&c));
            }
        }
    }

    // ---- what is refused ------------------------------------------------------------------------------------------

    /// <summary>
    /// A user name with a colon (RFC 7616 4: every character of UsernameCasePreserved "with the exception of the colon") or a control
    /// character is refused wherever it stands, and any other octet taken; a password may hold any octet. Fewer than twelve random octets
    /// are refused, and more than 48 are not used.
    /// </summary>
    [Fact]
    public void RefusesNamesItCannotSend()
    {
        Platform.RequireLinuxX64();
        const string challenge = "Digest nonce=\"1\", userhash=true";
        byte[] twelve = new byte[12];
        for (int c = 0; c < 256; c++)
        {
            foreach (int at in new[] { 0, 3, 8 })
            {
                byte[] name = "nineteen!"u8.ToArray();
                name[at] = (byte)c;
                using (DigestSession? session = DigestSession.Make(challenge, name, [], twelve, out int error))
                {
                    Assert.Equal(c < 0x20 || c == 0x7F || c == ':' ? -61 : 0, error);
                }

                using DigestSession? made = DigestSession.Make(challenge, [], name, twelve, out int none);
                Assert.Equal(0, none);
            }
        }

        for (int octets = 0; octets < 12; octets++)
        {
            Assert.Null(DigestSession.Make(challenge, [], [], new byte[octets], out int error));
            Assert.Equal(-66, error);
        }

        byte[] many = new byte[100];
        new Random(5).NextBytes(many);
        using DigestSession capped = DigestSession.Make("Digest nonce=\"1\", qop=auth", [], [], many, out _)!;
        Assert.Contains($"cnonce=\"{Convert.ToBase64String(many.AsSpan(0, 48))}\"", capped.Write("GET", "/").Text, StringComparison.Ordinal);
    }

    /// <summary>Lengths of 16 MiB and more have no size, and a user name of so many octets is refused unread.</summary>
    [Fact]
    public void HasNoSizeForSixteenMegabytes()
    {
        Platform.RequireLinuxX64();
        fixed (byte* text = "nonce=\"1\""u8)
        {
            Challenge c = new() { Id = 2, Text = text, TextLength = 9 };
            nuint most = (nuint)1 << 24;
            Assert.Equal(nuint.MaxValue, Native.DigestSize(&c, most));
            Assert.Equal(nuint.MaxValue, Native.DigestSize(&c, nuint.MaxValue));
            Assert.Equal(Native.DigestSize(&c, 0) + (3 * (most - 1)), Native.DigestSize(&c, most - 1));
            Assert.Equal(-61, Native.DigestInit((void*)8, nuint.MaxValue, &c, (byte*)8, most, (byte*)8, 0, (byte*)8, 12));
            c.TextLength = (uint)most;
            Assert.Equal(nuint.MaxValue, Native.DigestSize(&c, 0));
        }
    }

    /// <summary>
    /// What a session is made of besides its hashes: a charset says nothing of userhash, whatever its value; a user name whose first octet alone
    /// is past US-ASCII goes in the extended notation; and the room that httpasm_digest_size asks for holds a challenge whose every octet is
    /// written back as two (a bare value's "\"s), and a user name whose every octet is written as three.
    /// </summary>
    [Fact]
    public void HoldsWhatGrows()
    {
        Platform.RequireLinuxX64();
        using (DigestSession session = DigestSession.Make("Digest nonce=\"1\", charset=true", "u", "p", RfcCnonce))
        {
            Assert.Contains("username=\"u\"", session.Write("GET", "/").Text, StringComparison.Ordinal);
        }

        using (DigestSession session = DigestSession.Make("Digest nonce=\"1\"", [0xE9, (byte)'a'], [], new byte[12], out int error)!)
        {
            Assert.Equal(0, error);
            Assert.Contains("username*=UTF-8''%E9a,", session.Write("GET", "/").Text, StringComparison.Ordinal);
        }

        Raw realm = Raw.Bare(new string('\\', 3_001)), nonce = Raw.Bare(new string('\\', 2_000)), opaque = Raw.Bare(new string('\\', 1_000));
        byte[] user = new byte[2_000];
        user.AsSpan().Fill(0xFF);
        using DigestSession large = DigestSession.Make($"Digest realm={realm.Wire}, nonce={nonce.Wire}, opaque={opaque.Wire}, algorithm=SHA-512-256-sess, qop=auth", user, [], new byte[48], out _)!;
        var model = new DigestModel("SHA-512-256-sess", user, Encoding.ASCII.GetBytes(realm.Meaning), [], Encoding.ASCII.GetBytes(nonce.Meaning), Convert.ToBase64String(new byte[48]));
        Assert.Equal(Answer(model, realm, nonce, opaque, false, "GET", "/", "auth", 1, null), large.Write("GET", "/").Text);
    }

    /// <summary>
    /// The target goes between DQUOTEs and must agree with the request's (3.4.6): one that is empty, or holds an octet no request-target
    /// may, at any place, is refused - no DQUOTE, "\", space or line end of it ever reaches the field - and uses no count; so is a
    /// request without its content's digest where the server takes auth-int alone.
    /// </summary>
    [Fact]
    [Requirement("RFC7616-3.4.6-p1#3")]
    public void RefusesWhatNoTargetHolds()
    {
        Platform.RequireLinuxX64();
        using DigestSession session = DigestSession.Make(RfcChallenge.Replace("ALGORITHM", "MD5", StringComparison.Ordinal), "u", "p", RfcCnonce);
        uint sent = 0;
        const string allowed = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~!$&'()*+,;=:@/?%[]";     // RFC 3986
        for (int c = 0; c < 256; c++)
        {
            foreach (string target in new[] { $"{(char)c}/x", $"/{(char)c}x", $"/x{(char)c}" })
            {
                DigestSession.Answered answered = session.Write("GET", target);
                if (allowed.Contains((char)c, StringComparison.Ordinal))
                {
                    Assert.Equal(++sent, answered.Count);
                    Assert.Contains($"uri=\"{target}\"", answered.Text, StringComparison.Ordinal);
                }
                else
                {
                    Assert.Equal(-4, answered.Result);
                }
            }
        }

        Assert.Equal(-4, session.Write("GET", "").Result);
        DigestRequest none = default;                                               // no octets at an address nobody may read: none is read
        Assert.Equal(-4, Native.DigestWrite(session.Pointer, &none, null, nuint.MaxValue));
        Assert.Equal(sent + 1, session.Write("GET", "http://www.example.org/pub/WWW/").Count);          // an absolute-URI stays one
        using DigestSession integrity = DigestSession.Make("Digest nonce=\"1\", qop=\"auth-int\"", "u", "p", RfcCnonce);
        Assert.Equal(-64, integrity.Write("GET", "/").Result);
        Assert.Equal(1u, integrity.Write("GET", "/", []).Count);
    }

    // ---- the count ------------------------------------------------------------------------------------------------

    /// <summary>
    /// A 407 to a CONNECT: the challenge is a Proxy-Authenticate field's, and what is named and hashed is the request's own pair, the method
    /// CONNECT and its request-target, which is the origin's host and port and nothing else (RFC 7616 3.4.6: the uri "MUST agree with the
    /// request-target"; RFC 9112 3.2.3). Twenty tunnels under one nonce have twenty counts: squid 6.13 takes one count twice and refuses
    /// the next request as stale. Each algorithm's first response was computed apart from the library and from the model (Python's hashlib).
    /// </summary>
    /// <param name="algorithm">The algorithm.</param>
    /// <param name="target">The origin's host and port.</param>
    /// <param name="first">The first tunnel's response.</param>
    [Theory]
    [InlineData("MD5", "www.example.org:443", "7e444c29de0872307b65c9c495132f01")]
    [InlineData("SHA-256", "[2001:db8::1]:8443", "f29178b4bcafefb256164e5d6f94dd827fa0b762cae5dcc53e64bac62ac6d636")]
    [Requirement("RFC7616-3.4.6-p1#2", "RFC7616-3.4-p18")]
    public void AnswersAProxyForEachTunnel(string algorithm, string target, string first)
    {
        Platform.RequireLinuxX64();
        Raw realm = Raw.Quoted("a proxy"), nonce = Raw.Quoted("7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v");
        string value = $"Basic realm=\"a proxy\", Digest realm={realm.Wire}, nonce={nonce.Wire}, algorithm={algorithm}, qop=\"auth\", domain=\"/nowhere\", stale=false";
        fixed (byte* v = Encoding.ASCII.GetBytes(value))
        {
            HttpField field = new() { Id = 39, Value = v, ValueLength = (uint)value.Length };       // Proxy-Authenticate
            Challenge chosen;
            Assert.Equal(2u, Native.AuthChoose(&field, 1, 39, 15, &chosen));
            Assert.Equal((2u, 2u), (chosen.Id, chosen.Flags));                                      // Digest, a proxy's
        }

        using DigestSession session = DigestSession.Make(value, "Mufasa"u8.ToArray(), "Circle of Life"u8.ToArray(), Convert.FromBase64String(RfcCnonce), out int error, proxy: true)!;
        Assert.Equal(0, error);
        var model = new DigestModel(algorithm, "Mufasa"u8.ToArray(), Encoding.ASCII.GetBytes(realm.Meaning), "Circle of Life"u8.ToArray(), Encoding.ASCII.GetBytes(nonce.Meaning), RfcCnonce);
        var responses = new HashSet<string>();
        for (uint tunnel = 1; tunnel <= 20; tunnel++)
        {
            DigestSession.Answered answered = session.Write("CONNECT", target);
            Assert.Equal(tunnel, answered.Count);
            Assert.Equal(Answer(model, realm, nonce, null, false, "CONNECT", target, "auth", tunnel, null), answered.Text);
            Assert.True(responses.Add(Regex.Match(answered.Text, "response=\"([0-9a-f]+)\"").Groups[1].Value), "a response sent twice");
        }

        Assert.Contains(first, responses);
        Assert.Contains($"uri=\"{target}\"", session.Write("CONNECT", target).Text, StringComparison.Ordinal);
    }

    /// <summary>
    /// Eight threads write 4,000 answers each in one session at once: every request has a count of its own, from 1 to 32,000 with none
    /// left out or twice ("if the same nc value is seen twice, then the request is a replay", 3.4), and every response is the one for it.
    /// </summary>
    [Fact]
    public void CountsForManyThreadsAtOnce()
    {
        Platform.RequireLinuxX64();
        using DigestSession session = DigestSession.Make(RfcChallenge.Replace("ALGORITHM", "SHA-256", StringComparison.Ordinal), "Mufasa", "Circle of Life", RfcCnonce);
        var model = new DigestModel("SHA-256", "Mufasa"u8.ToArray(), "http-auth@example.org"u8.ToArray(), "Circle of Life"u8.ToArray(),
            "7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v"u8.ToArray(), RfcCnonce);
        const int threads = 8, each = 4_000;
        string[] answers = new string[(threads * each) + 1];
        nint pointer = (nint)session.Pointer;
        using var start = new Barrier(threads);
        Thread[] all = [.. Enumerable.Range(0, threads).Select(n => new Thread(() =>
        {
            byte[] target = Encoding.ASCII.GetBytes($"/{n}"), text = new byte[1024];
            start.SignalAndWait();
            for (int i = 0; i < each; i++)
            {
                fixed (byte* t = target, m = "GET"u8, o = text)
                {
                    DigestRequest request = new() { Method = m, MethodLength = 3, Target = t, TargetLength = (uint)target.Length };
                    long length = Native.DigestWrite((void*)pointer, &request, o, (nuint)text.Length);
                    Assert.True(length > 0);
                    Assert.Null(Interlocked.Exchange(ref answers[request.Count], Encoding.ASCII.GetString(text, 0, (int)length)));
                }
            }
        }))];
        foreach (Thread thread in all)
        {
            thread.Start();
        }

        foreach (Thread thread in all)
        {
            thread.Join();
        }

        for (uint count = 1; count < answers.Length; count++)
        {
            Match m = Regex.Match(answers[count], "uri=\"(/\\d)\".* nc=([0-9a-f]{8}),.* response=\"([0-9a-f]{64})\"");
            Assert.Equal(count, uint.Parse(m.Groups[2].Value, NumberStyles.HexNumber, CultureInfo.InvariantCulture));
            Assert.Equal(model.Response("GET", m.Groups[1].Value, "auth", count), m.Groups[3].Value);
        }
    }

    /// <summary>The count goes to ffffffff and no further: it "is the hexadecimal count" in eight digits (3.4), and one that began again
    /// would repeat. The requests before were counted into the session by hand, for nobody sends so many.</summary>
    [Fact]
    public void EndsItsCountAtEightDigits()
    {
        Platform.RequireLinuxX64();
        using DigestSession session = DigestSession.Make("Digest nonce=\"1\", qop=auth", "u", "p", RfcCnonce);
        Assert.Equal(1u, session.Write("GET", "/").Count);
        BitConverter.TryWriteBytes(session.Octets, 0xFFFFFFFDUL);                                 // httpasm_digest's first field
        Assert.Contains("nc=fffffffe,", session.Write("GET", "/").Text, StringComparison.Ordinal);
        Assert.Contains("nc=ffffffff,", session.Write("GET", "/").Text, StringComparison.Ordinal);
        for (int i = 0; i < 3; i++)
        {
            Assert.Equal(-63, session.Write("GET", "/").Result);
        }
    }

    // ---- what the server proves -------------------------------------------------------------------------------------

    /// <summary>
    /// A server's rspauth is taken exactly where it is this request's (3.5): the model's for the request's target, count, cnonce and qop,
    /// in digits of either case, with the count and the cnonce said again or not; and refused where a digit of it, the count, the cnonce or
    /// the qop is another's, where it is short or long, or given twice. A value without one proves nothing and pretends nothing.
    /// </summary>
    /// <param name="algorithm">The algorithm.</param>
    [Theory]
    [InlineData("MD5")]
    [InlineData("SHA-256")]
    [InlineData("SHA-512-256")]
    [InlineData("SHA-256-sess")]
    [Requirement("RFC7616-3.5-p8", "RFC7616-3.5-p15#1", "RFC7616-3.5-p2", "RFC7616-3.5-p3", "RFC7616-3.5-p19")]
    public void TakesAServersProof(string algorithm)
    {
        Platform.RequireLinuxX64();
        using DigestSession session = DigestSession.Make(RfcChallenge.Replace("ALGORITHM", algorithm, StringComparison.Ordinal), "Mufasa", "Circle of Life", RfcCnonce);
        var model = new DigestModel(algorithm, "Mufasa"u8.ToArray(), "http-auth@example.org"u8.ToArray(), "Circle of Life"u8.ToArray(),
            "7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v"u8.ToArray(), RfcCnonce);
        for (int i = 0; i < 11; i++)
        {
            session.Write("GET", "/");
        }

        DigestSession.Answered request = session.Write("GET", "/dir/index.html");
        Assert.Equal(12u, request.Count);
        string proof = model.Response("", "/dir/index.html", "auth", 12);
        string Echoes(string rspauth, string nc = "0000000c", string qop = "auth", string cnonce = RfcCnonce) => $"rspauth=\"{rspauth}\", cnonce=\"{cnonce}\", nc={nc}, qop={qop}";
        foreach (string good in new[]
        {
            Echoes(proof), Echoes(proof.ToUpperInvariant()), Echoes(proof, "0000000C"), Echoes(proof, qop: "\"auth\""), Echoes(proof, qop: "AUTH"), $"rspauth={proof}", $"rspauth=\"{proof}\"",
            $"nextnonce=\"x\", {Echoes(proof)}, y=z", $"rspauth=\"\\{proof[0]}{proof[1..]}\"", $"rspauth=\"{proof}\", nc=0000000c", $"rspauth=\"{proof}\", cnonce=\"{RfcCnonce}\"",
            $"rspauth=\"{proof}\", y=\"broken off",
        })
        {
            Assert.True(session.Verify(request, good) == 1, good);
        }

        foreach (string nothing in new[] { "", "nextnonce=\"x\"", "qop=auth, cnonce=\"x\", nc=00000009", "nc=1, nc=2", "qop=x, cnonce=1, cnonce=1, qop=x", "\"broken off", "y=\"broken off" })
        {
            Assert.Equal(0, session.Verify(request, nothing));
        }

        for (int i = 0; i < proof.Length; i++)
        {
            string other = proof[..i] + (proof[i] == '0' ? '1' : '0') + proof[(i + 1)..];
            Assert.Equal(-65, session.Verify(request, Echoes(other)));
        }

        foreach (string wrong in new[]
        {
            Echoes(proof[1..]), Echoes(proof + "0"), Echoes(""), Echoes(new string('0', 200)), Echoes(proof, "0000000b"), Echoes(proof, "c"), Echoes(proof, "00000000c"), Echoes(proof, "0000000c0"), Echoes(proof, "\"\""),
            Echoes(proof, cnonce: RfcCnonce[1..]), Echoes(proof, cnonce: RfcCnonce[..^1]), Echoes(proof, cnonce: RfcCnonce + "x"), Echoes(proof, cnonce: "g" + RfcCnonce[1..]), Echoes(proof, cnonce: RfcCnonce[..^1] + "K"), Echoes(proof, cnonce: ""), Echoes(proof, cnonce: new string('x', 100)),
            Echoes(proof, qop: "auth-conf"), Echoes(proof, qop: "\"auth,auth-int\""), Echoes(proof, qop: "\"\""), Echoes(proof) + $", rspauth=\"{proof}\"", Echoes(proof) + ", nc=0000000c", Echoes(proof) + ", qop=auth",
            Echoes(model.Response("GET", "/dir/index.html", "auth", 12)), Echoes(model.Response("", "/dir/index.htm", "auth", 12)), Echoes(model.Response("", "/dir/index.html", "auth", 11)),
        })
        {
            Assert.True(session.Verify(request, wrong) == -65, wrong);
        }
    }

    /// <summary>
    /// A proof over the content (qop=auth-int) needs the content's digest, and is this content's alone; it may answer a request whose own
    /// qop was auth. To a request in RFC 2069's form the proof has none either, and a qop named in it is another request's.
    /// </summary>
    [Fact]
    public void TakesAProofOverTheContent()
    {
        Platform.RequireLinuxX64();
        const string challenge = "Digest realm=\"r\", nonce=\"n\", algorithm=SHA-256";
        byte[] content = "<html>the answer</html>"u8.ToArray(), sent = "the request's"u8.ToArray();
        using (DigestSession session = DigestSession.Make(challenge + ", qop=\"auth,auth-int\"", "u", "p", RfcCnonce))
        {
            var model = new DigestModel("SHA-256", "u"u8.ToArray(), "r"u8.ToArray(), "p"u8.ToArray(), "n"u8.ToArray(), RfcCnonce);
            foreach (DigestSession.Answered request in new[] { session.Write("POST", "/", sent), session.Write("GET", "/") })
            {
                string info = $"rspauth=\"{model.Response("", "/", "auth-int", request.Count, content)}\", nc={request.Count:x8}, qop=auth-int, cnonce=\"{RfcCnonce}\"";
                Assert.Equal(1, session.Verify(request, info, content));
                Assert.Equal(-64, session.Verify(request, info));
                Assert.Equal(-65, session.Verify(request, info, sent));
                // the qop left out: the request's own
                string bare = info.Replace(", qop=auth-int", "", StringComparison.Ordinal);
                Assert.Equal(request.Qop == 2 ? 1 : -65, session.Verify(request, bare, content));
            }
        }

        using DigestSession old = DigestSession.Make(challenge, "u", "p", RfcCnonce);
        var oldModel = new DigestModel("SHA-256", "u"u8.ToArray(), "r"u8.ToArray(), "p"u8.ToArray(), "n"u8.ToArray(), RfcCnonce);
        DigestSession.Answered plain = old.Write("GET", "/");
        string proof = oldModel.Response("", "/", null, 0);
        Assert.Equal(1, old.Verify(plain, $"rspauth=\"{proof}\""));
        Assert.Equal(1, old.Verify(plain, $"rspauth=\"{proof}\", nc=1, cnonce=\"?\""));          // (they are no part of it)
        Assert.Equal(-65, old.Verify(plain, $"rspauth=\"{proof}\", qop=auth"));
        Assert.Equal(-65, old.Verify(plain, $"rspauth=\"{oldModel.Response("", "/", "auth", 0)}\", qop=auth"));       // (one that nobody was asked for)
        Assert.Equal(-65, old.Verify(plain, $"rspauth=\"{proof[..^1]}{(proof[^1] == '0' ? '1' : '0')}\""));
    }

    // ---- the next nonce -----------------------------------------------------------------------------------------------

    /// <summary>
    /// A nextnonce makes a session that answers with it, counted from 1 again (3.5: the client "SHOULD use it when constructing the
    /// Authorization header field for its next request"), everything else as it was - a -sess's A1 too, made of the challenge's nonce for as
    /// long as the session lasts (3.4.2, 3.6) -, and another follows from that one; the session it came from goes on as it was. A nonce
    /// that is said again, none, or two of them make nothing.
    /// </summary>
    /// <param name="algorithm">The algorithm.</param>
    /// <param name="qop">The qop, or null.</param>
    [Theory]
    [InlineData("MD5", "auth")]
    [InlineData("SHA-256", "auth")]
    [InlineData("SHA-512-256", "auth")]
    [InlineData("MD5-sess", "auth")]
    [InlineData("SHA-512-256-sess", "auth")]
    [InlineData("SHA-256", null)]
    [Requirement("RFC7616-3.5-p5#2")]
    public void TakesTheNextNonce(string algorithm, string? qop)
    {
        Platform.RequireLinuxX64();
        Raw realm = Raw.Quoted("a \\\"realm\\\""), first = Raw.Quoted("first/nonce=="), opaque = Raw.Quoted("\\op");
        byte[] user = "J\u00e4s\u00f8n"u8.ToArray(), password = "p\u00e4ss"u8.ToArray();
        string challenge = $"Digest realm={realm.Wire}, nonce={first.Wire}, opaque={opaque.Wire}, algorithm={algorithm}, domain=\"/a\"{(qop is null ? "" : $", qop={qop}")}";
        using DigestSession session = DigestSession.Make(challenge, user, password, Convert.FromBase64String(RfcCnonce), out _)!;
        void AnswersWith(DigestSession one, Raw nonce, uint count)
        {
            var model = new DigestModel(algorithm, user, Encoding.Latin1.GetBytes(realm.Meaning), password, Encoding.Latin1.GetBytes(nonce.Meaning), RfcCnonce,
                Encoding.Latin1.GetBytes(first.Meaning));
            Assert.Equal(Answer(model, realm, nonce, opaque, false, "GET", "/x", qop, qop is null ? 0 : count, null), one.Write("GET", "/x").Text);
        }

        AnswersWith(session, first, 1);
        AnswersWith(session, first, 2);
        DigestSession last = session;
        var made = new List<DigestSession>();
        foreach (Raw next in new[] { Raw.Quoted("second"), Raw.Quoted(""), Raw.Quoted("one \\\"quoted\\\\ " + new string('n', 300)), Raw.Bare("bare/\\="), Raw.Quoted("s") })
        {
            DigestSession? after = last.Next($"qop=auth, nextnonce={next.Wire}", out int answer);
            Assert.Equal(1, answer);
            made.Add(after!);
            last = after!;
            AnswersWith(last, next, 1);
            AnswersWith(last, next, 2);
            Assert.True(last.Covers("http://h", "/ab") && !last.Covers("http://h", "/b"));                 // the protection space came along
            // the one in use, as it came, and with every octet quoted; and none, or none that can be told
            string quoted = string.Concat(next.Meaning.Select(c => $"\\{c}"));
            foreach (string none in new[] { $"nextnonce={next.Wire}", $"nextnonce=\"{next.Echo}\"", $"nextnonce=\"{quoted}\"", "", "qop=auth", "nextnonce=\"x\", nextnonce=\"y\"", "nextnonce=\"x", "nonce=\"x\"" })
            {
                Assert.True(last.Next(none, out int nothing) is null && nothing == 0, none);
            }

            AnswersWith(last, next, 3);
        }

        AnswersWith(session, first, 3);
        for (int i = 0; i < made.Count; i++)
        {
            made[i].Dispose();
        }
    }

    /// <summary>An Authentication-Info value of 16 MiB or more says nothing, and none of it is read.</summary>
    [Fact]
    public void ReadsNoNextNonceOfSixteenMegabytes()
    {
        Platform.RequireLinuxX64();
        using DigestSession session = DigestSession.Make("Digest nonce=\"1\"", "u", "p", RfcCnonce);
        Assert.Equal(0, Native.DigestNext(session.Pointer, (byte*)8, (nuint)1 << 24, (void*)8, nuint.MaxValue));
        Assert.Equal(nuint.MaxValue, Native.DigestNextSize(session.Pointer, (nuint)1 << 24));
        Assert.Equal(Native.DigestNextSize(session.Pointer, 0) + (2 * (((nuint)1 << 24) - 1)), Native.DigestNextSize(session.Pointer, ((nuint)1 << 24) - 1));
    }

    // ---- the protection space -------------------------------------------------------------------------------------------

    /// <summary>
    /// The URIs a challenge's domain lists (3.3): "any URI that has a URI in this list as a prefix (after both have been made absolute)", a
    /// path standing for the origin's; without a list, or with an empty one, "all URIs on the web-origin". A URI of the same origin may write
    /// its scheme and host in capitals and its default port; one of another origin covers nothing here, nor does what is no URI.
    /// </summary>
    /// <param name="domain">The list; null: none is given.</param>
    /// <param name="origin">The origin.</param>
    /// <param name="target">The request's path and query.</param>
    /// <param name="covered">Whether the request may carry the credentials unasked.</param>
    [Theory]
    [InlineData(null, "http://h", "/x", true)]
    [InlineData("", "http://h", "/x", true)]
    [InlineData(" ", "http://h", "/x", false)]
    [InlineData("/", "http://h", "/x", true)]
    [InlineData("/a", "http://h", "/a", true)]
    [InlineData("/a", "http://h", "/ab?c", true)]
    [InlineData("/a", "http://h", "/A", false)]
    [InlineData("/a/", "http://h", "/a", false)]
    [InlineData("/a /b\t/c", "http://h", "/b/x", true)]
    [InlineData("  /a \t /b\t/c ", "http://h", "/c/x", true)]
    [InlineData("/a /b\t/c", "http://h", "/d", false)]
    [InlineData("http://h/a", "http://h", "/a/x", true)]
    [InlineData("HTTP://H/a", "http://h", "/a/x", true)]
    [InlineData("http://h/a", "http://h", "/b", false)]
    [InlineData("http://h", "http://h", "/b", true)]
    [InlineData("http://h/", "http://h", "/b", true)]
    [InlineData("http://h:80/a", "http://h", "/a", true)]
    [InlineData("http://h:80", "http://h", "/a", true)]
    [InlineData("http://h:/a", "http://h", "/a", true)]
    [InlineData("http://h:", "http://h", "/a", true)]
    [InlineData("http://h:0080/a", "http://h", "/a", true)]
    [InlineData("http://h:81/a", "http://h", "/a", false)]
    [InlineData("http://h:8/a", "http://h", "/a", false)]
    [InlineData("http://h:80x/a", "http://h", "/a", false)]
    [InlineData("http://h:x/a", "http://h", "/a", false)]
    [InlineData("http://h:4294967376/a", "http://h", "/a", false)]
    [InlineData("http://h:443/a", "https://h", "/a", false)]
    [InlineData("https://h:443/a", "https://h", "/a", true)]
    [InlineData("https://h:80/a", "https://h", "/a", false)]
    [InlineData("https://h/a", "http://h", "/a", false)]
    [InlineData("http://h:8080/a", "http://h:8080", "/a", true)]
    [InlineData("http://h:80801/a", "http://h:8080", "/a", false)]
    [InlineData("http://h/a", "http://h:8080", "/a", false)]
    [InlineData("http://hh/a", "http://h", "/a", false)]
    [InlineData("http://h.example/a", "http://h", "/a", false)]
    [InlineData("http://g/a http://h/b", "http://h", "/b", true)]
    [InlineData("http://g/a http://h/b", "http://h", "/a", false)]
    [InlineData("http://h?a", "http://h", "/a", false)]
    [InlineData("//h/a", "http://h", "/a", false)]
    [InlineData("//h/a", "http://h", "//h/a", false)]
    [InlineData("a", "http://h", "/a", false)]
    [InlineData("ftp://h/a", "http://h", "/a", false)]
    [InlineData("http://@/a", "http://`", "/a", false)]
    [InlineData("http://[::1]/a", "http://[::1]", "/a", true)]
    [InlineData("http://[/a", "http://{", "/a", false)]
    [InlineData("HTTP://AZaz09.-/a", "http://azaz09.-", "/a", true)]
    [InlineData("http://hh/a", "http://h", "h/a", false)]
    [InlineData("http://h", "http://h\", nonce=\"1\"", "/a", false)]
    [InlineData("\\/a", "http://h", "/a", true)]
    [InlineData("/x", "", "/x", true)]
    [InlineData("a:80/x", "a", "/x", true)]
    [Requirement("RFC7616-3.3-p5#1", "RFC7616-3.3-p5#2", "RFC7616-3.3-p6", "RFC7616-3.6-p3#2")]
    public void KnowsTheProtectionSpace(string? domain, string origin, string target, bool covered)
    {
        Platform.RequireLinuxX64();
        string challenge = $"Digest nonce=\"1\"{(domain is null ? "" : $", domain=\"{domain}\"")}";
        using DigestSession session = DigestSession.Make(challenge, [], [], new byte[12], out _)!;
        Assert.Equal(covered, session.Covers(origin, target));
        // A proxy's domain "MUST be ignored": its space is the proxy.
        using DigestSession proxy = DigestSession.Make(challenge, [], [], new byte[12], out _, proxy: true)!;
        Assert.True(proxy.Covers(origin, target));
    }

    /// <summary>The credentials are RFC 9110 11.4's by its grammar, whatever the challenge held: a scheme, a space, and parameters whose names
    /// come once each; and username never beside username* (3.4).</summary>
    [Fact]
    [Requirement("RFC9110-11.4-2", "RFC7616-3.4-p6")]
    public void WritesOneOfEachParameter()
    {
        Platform.RequireLinuxX64();
        foreach (string user in new[] { "plain", "J\u00e4s\u00f8n", "a \"b\" \\" })
        {
            foreach (string more in new[] { "", ", userhash=true", ", realm=\"\\\"\", opaque=\"\\\\\"" })
            {
                using DigestSession session = DigestSession.Make("Digest nonce=\"1\", qop=auth" + more, user, "p", RfcCnonce);
                ChallengeTests.Item item = Assert.Single(ChallengeTests.Reference(session.Write("GET", "/").Text));
                string[] names = [.. item.Params!.Select(p => p.Name)];
                Assert.Equal(names.Length, names.Distinct(StringComparer.OrdinalIgnoreCase).Count());
                Assert.Single(names, n => n is "username" or "username*");
            }
        }
    }
}
