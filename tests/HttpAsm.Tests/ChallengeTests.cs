using System.Net.Http.Headers;
using System.Runtime.CompilerServices;
using System.Text;
using System.Text.RegularExpressions;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) The reader of HTTP authentication's challenges and parameters (semantics/challenge.asm: httpasm_challenge_next,
/// httpasm_auth_param_next, httpasm_auth_param_value, httpasm_auth_choose), held four ways: explicit values, what servers really send
/// among them; <see cref="Reference"/>, the grammar of RFC 9110 11 and the reader's documented leniencies written out as regular
/// expressions, independently of the assembly; .NET's own reader of the same fields, of which it must take all that .NET takes; and
/// every octet in every place of a value. Every value ends at an inaccessible page, so a read past its last octet ends the run.
/// </summary>
public sealed unsafe class ChallengeTests
{
    /// <summary>One parameter as read.</summary>
    /// <param name="Name">Its name, Latin-1, as spelled.</param>
    /// <param name="Value">Its value, quoted-pairs undone.</param>
    /// <param name="Id">HTTPASM_AUTH_PARAM_*, 0 for a name without one.</param>
    /// <param name="Quoted">Whether it was a quoted-string.</param>
    internal sealed record Param(string Name, string Value, uint Id, bool Quoted);

    /// <summary>One answer of the reader, or of the reference: a challenge, or (Scheme null) the place where nothing can be read.</summary>
    /// <param name="Scheme">The scheme's name as spelled; null for the malformed end.</param>
    /// <param name="Id">HTTPASM_AUTH_*.</param>
    /// <param name="Text">What follows the name, or null.</param>
    /// <param name="Token68">Whether that is a token68.</param>
    /// <param name="Params">Its parameters, when it is none.</param>
    internal sealed record Item(string? Scheme, uint Id = 0, string? Text = null, bool Token68 = false, IReadOnlyList<Param>? Params = null)
    {
        /// <summary>The item in one line, for comparisons and messages: <c>Basic</c>, <c>NTLM &lt;TlRM&gt;</c>,
        /// <c>Digest {realm="a"; qop=auth}</c>, <c>bad</c>.</summary>
        /// <returns>The line.</returns>
        public override string ToString() => Scheme is null ? "bad"
            : Text is null ? Scheme
            : Token68 ? $"{Scheme} <{Text}>"
            : $"{Scheme} {{{string.Join("; ", Params!.Select(p => p.Quoted ? $"{p.Name}=\"{p.Value}\"" : $"{p.Name}={p.Value}"))}}}";
    }

    // ---- the reader, from managed code ------------------------------------------------------------------------

    /// <summary>Reads a value whole, one challenge at a time, and checks the walk: the offset only moves forward, inside the value;
    /// a member that cannot be read keeps it, so that the call after answers the same; the end stays the end; every pointer lies in
    /// the value.</summary>
    /// <param name="guard">The guard pages; the value is copied to the end of the first.</param>
    /// <param name="value">The value's octets, a page at most.</param>
    /// <returns>What it held, in order; a place that cannot be read is the last.</returns>
    /// <exception cref="Xunit.Sdk.XunitException">The walk breaks the contract.</exception>
    private static List<Item> Read(GuardedBuffer guard, byte[] value)
    {
        byte* at = guard.AtPageEnd(value);
        var items = new List<Item>();
        nuint offset = 0;
        while (true)
        {
            Challenge c;
            new Span<byte>(&c, sizeof(Challenge)).Fill(0xA5);
            nuint before = offset;
            int kind = Native.ChallengeNext(at, (nuint)value.Length, &offset, &c);
            Assert.True(offset <= (nuint)value.Length, $"offset {offset} of {value.Length}");
            if (kind <= 0)
            {
                Assert.True(kind == 0 ? offset == (nuint)value.Length : offset >= before);
                nuint stays = offset;
                Assert.Equal(kind, Native.ChallengeNext(at, (nuint)value.Length, &offset, &c));
                Assert.Equal(stays, offset);
                if (kind < 0)
                {
                    items.Add(new Item(null));
                }

                return items;
            }

            Assert.Equal(1, kind);
            Assert.True(offset > before, "a challenge of no octets");
            Assert.True(c.Scheme >= at && c.Scheme + c.SchemeLength <= at + offset, "a scheme outside its member");
            string scheme = Encoding.Latin1.GetString(c.Scheme, (int)c.SchemeLength);
            Assert.Equal(0u, c.Flags & ~1u);
            if (c.Text == null)
            {
                Assert.Equal(0u, c.TextLength | c.Flags);
                items.Add(new Item(scheme, c.Id));
                continue;
            }

            Assert.True(c.Text > c.Scheme && c.Text + c.TextLength <= at + value.Length, "a text outside the value");
            string text = Encoding.Latin1.GetString(c.Text, (int)c.TextLength);
            if (c.Flags == 1)
            {
                items.Add(new Item(scheme, c.Id, text, true));
                continue;
            }

            items.Add(new Item(scheme, c.Id, text, false, ReadParams(c.Text, c.TextLength, out bool whole)));
            Assert.True(whole, "a challenge's own text that its parameters' reader cannot read");
        }
    }

    /// <summary>Reads a text's parameters, and checks the walk as <see cref="Read"/> does.</summary>
    /// <param name="text">The text.</param>
    /// <param name="length">Its octets.</param>
    /// <param name="whole">Whether its end was reached.</param>
    /// <returns>The parameters, up to its end or the place that cannot be read.</returns>
    /// <exception cref="Xunit.Sdk.XunitException">The walk breaks the contract.</exception>
    private static List<Param> ReadParams(byte* text, uint length, out bool whole)
    {
        var parameters = new List<Param>();
        nuint offset = 0;
        while (true)
        {
            AuthParam p;
            new Span<byte>(&p, sizeof(AuthParam)).Fill(0xA5);
            nuint before = offset;
            int kind = Native.AuthParamNext(text, length, &offset, &p);
            Assert.True(offset <= length && offset >= before);
            if (kind <= 0)
            {
                whole = kind == 0;
                Assert.True(!whole || offset == length);
                nuint stays = offset;
                Assert.Equal(kind, Native.AuthParamNext(text, length, &offset, &p));
                Assert.Equal(stays, offset);
                return parameters;
            }

            Assert.Equal(1, kind);
            Assert.True(p.Name >= text + before && p.Name + p.NameLength <= p.Value && p.Value + p.ValueLength <= text + offset);
            byte[] room = new byte[p.ValueLength];
            nuint octets;
            fixed (byte* r = room)
            {
                octets = Native.AuthParamValue(&p, r, (nuint)room.Length);
                Assert.Equal(octets, Native.AuthParamValue(&p, null, 0));           // counted without room as with it
            }

            Assert.True(octets <= p.ValueLength);
            Assert.True((p.Flags & 2) == 0 ? octets == p.ValueLength : (p.Flags & 1) != 0 && octets < p.ValueLength);
            parameters.Add(new Param(Encoding.Latin1.GetString(p.Name, (int)p.NameLength),
                Encoding.Latin1.GetString(room, 0, (int)octets), p.Id, (p.Flags & 1) != 0));
        }
    }

    // ---- the reference: RFC 9110 11's grammar and the reader's leniencies, written out --------------------------

    /// <summary>token (RFC 9110 5.6.2), taken whole or not at all.</summary>
    private const string Token = "(?>[!#$%&'*+\\-.^_`|~0-9A-Za-z]+)";

    /// <summary>quoted-string (RFC 9110 5.6.4); and one whose "\" before the DQUOTE that ends the whole value quotes nothing.</summary>
    private const string QuotedString = "\"(?>(?:[\\t !#-\\[\\]-~\\x80-\\xff]|\\\\(?!\"\\z)[\\t -~\\x80-\\xff])*)(?:\\\\(?=\"\\z))?\"";

    /// <summary>What stands between members: OWS, commas, and so the empty members too (RFC 9110 5.6.1.2).</summary>
    private static readonly Regex Between = new(@"\G[ \t,]*", RegexOptions.CultureInvariant);

    /// <summary>auth-scheme, and that a challenge begins with nothing else: behind it whitespace, a comma or the end.</summary>
    private static readonly Regex Scheme = new($"\\G(?<scheme>{Token})(?:[ \\t]*(?=,|\\z)|[ \\t]+(?=(?<text>.)))", RegexOptions.CultureInvariant | RegexOptions.Singleline);

    /// <summary>token68, whole in its member, and with no parameter in the next one.</summary>
    private static readonly Regex Token68 = new($"\\G(?<token68>[-._~+/0-9A-Za-z]+=*)[ \\t]*(?:\\z|(?=,)(?![ \\t,]*{Token}[ \\t]*=))",
        RegexOptions.CultureInvariant);

    /// <summary>A parameter: a quoted-string, or everything up to whitespace, a comma or a DQUOTE (nothing, too).</summary>
    private static readonly Regex Parameter = new($"\\G(?<name>{Token})[ \\t]*=(?>[ \\t]*)(?:(?<quoted>{QuotedString})|(?!\")(?<bare>[\\x21\\x23-\\x2b\\x2d-\\x7e\\x80-\\xff]*))",
        RegexOptions.CultureInvariant);

    /// <summary>What says nothing and is passed over: a word without "=", a quoted-string where none is due, any other octet a field
    /// value may hold.</summary>
    private static readonly Regex Nothing = new($"\\G(?:{Token}(?![ \\t]*=)|{QuotedString}|[^\"\\x00-\\x20\\x7f,!#$%&'*+\\-.^_`|~0-9A-Za-z])",
        RegexOptions.CultureInvariant);

    /// <summary>A quoted-pair, for its octet.</summary>
    private static readonly Regex Pair = new(@"\\(.)", RegexOptions.Singleline | RegexOptions.CultureInvariant);

    /// <summary>The names that have an id, in the order of their ids.</summary>
    private static readonly string[] Names =
        ["", "realm", "domain", "nonce", "opaque", "stale", "algorithm", "qop", "charset", "userhash", "nextnonce", "rspauth", "cnonce", "nc"];

    /// <summary>The schemes that have an id.</summary>
    private static readonly Dictionary<string, uint> Schemes = new(StringComparer.OrdinalIgnoreCase)
    {
        ["Basic"] = 1, ["Digest"] = 2, ["NTLM"] = 4, ["Negotiate"] = 8,
    };

    /// <summary>What httpasm_challenge_next and httpasm_auth_param_next must answer for a value, call by call.</summary>
    /// <param name="value">The value, Latin-1.</param>
    /// <returns>The items; a place that cannot be read is the last.</returns>
    internal static List<Item> Reference(string value)
    {
        var items = new List<Item>();
        int at = 0;
        while (true)
        {
            at += Between.Match(value, at).Length;
            if (at == value.Length)
            {
                return items;
            }

            Match m = Scheme.Match(value, at);
            if (!m.Success)
            {
                items.Add(new Item(null));
                return items;
            }

            string scheme = m.Groups["scheme"].Value;
            uint id = Schemes.GetValueOrDefault(scheme);
            at += m.Length;
            if (!m.Groups["text"].Success)
            {
                items.Add(new Item(scheme, id));
                continue;
            }

            Match t = Token68.Match(value, at);
            if (t.Success)
            {
                items.Add(new Item(scheme, id, t.Groups["token68"].Value, true));
                at += t.Length;
                continue;
            }

            int text = at, end = at;                            // the text's first octet, and past its last so far
            var parameters = new List<Param>();
            bool comma = false;
            while (at < value.Length)
            {
                if (value[at] is ' ' or '\t' or ',')
                {
                    comma |= value[at++] == ',';
                }
                else if (Parameter.Match(value, at) is { Success: true } p)
                {
                    bool quoted = p.Groups["quoted"].Success;
                    string argument = quoted ? Pair.Replace(p.Groups["quoted"].Value[1..^1], "$1") : p.Groups["bare"].Value;
                    string name = p.Groups["name"].Value;
                    parameters.Add(new Param(name, argument, (uint)Math.Max(0, Array.IndexOf(Names, name.ToLowerInvariant())), quoted));
                    at += p.Length;
                    // (whitespace between an "=" and a value that is not there belongs to nobody)
                    end = quoted || argument.Length > 0 ? at : value.LastIndexOf('=', at - 1) + 1;
                    comma = false;
                }
                else if (Nothing.Match(value, at) is { Success: true } n)
                {
                    if (comma && Regex.IsMatch(n.Value, $"\\A{Token}\\z"))
                    {
                        break;                                  // the next challenge's scheme
                    }

                    at += n.Length;
                    end = at;
                    comma = false;
                }
                else
                {
                    items.Add(new Item(null));
                    return items;
                }
            }

            items.Add(new Item(scheme, id, value[text..end], false, parameters));
        }
    }

    /// <summary>Compares the reader with the reference on one value.</summary>
    /// <param name="guard">The guard pages.</param>
    /// <param name="value">The value, Latin-1.</param>
    /// <returns>What both read.</returns>
    /// <exception cref="Xunit.Sdk.XunitException">They differ.</exception>
    private static List<Item> ReadAsTheReference(GuardedBuffer guard, string value)
    {
        List<Item> read = Read(guard, Encoding.Latin1.GetBytes(value)), expected = Reference(value);
        Assert.True(expected.Select(Whole).SequenceEqual(read.Select(Whole)),
            $"{value}\n  reference: {string.Join(" | ", expected)}\n  read:      {string.Join(" | ", read)}");
        return read;
    }

    /// <summary>All of an item, for a comparison: its line, its ids and its text.</summary>
    /// <param name="item">The item.</param>
    /// <returns>The line.</returns>
    private static string Whole(Item item) => $"{item}#{item.Id}#{item.Text}#{string.Join(",", item.Params?.Select(p => p.Id) ?? [])}";

    // ---- explicit values --------------------------------------------------------------------------------------

    /// <summary>The structures have the sizes the header gives them, in .NET's copies too (struct ids 115 to 117).</summary>
    [Fact]
    public void SizesItsStructuresAsTheHeaderSays()
    {
        Platform.RequireLinuxX64();
        Assert.Equal((uint)Unsafe.SizeOf<Challenge>(), Native.StructSize(115));
        Assert.Equal((uint)Unsafe.SizeOf<AuthParam>(), Native.StructSize(116));
        Assert.Equal((uint)Unsafe.SizeOf<DigestRequest>(), Native.StructSize(117));
        Assert.Equal((32u, 32u, 40u), (Native.StructSize(115), Native.StructSize(116), Native.StructSize(117)));
    }

    /// <summary>Values, and what each holds, as <see cref="Item.ToString"/> writes it.</summary>
    public static TheoryData<string, string[]> Values => new()
    {
        // the RFCs' own examples (RFC 9110 11.6.1, RFC 7617 2 and 2.1, RFC 7616 3.9.1, RFC 4559 5)
        { "Basic realm=\"simple\", Newauth realm=\"apps\", type=1, title=\"Login to \\\"apps\\\"\"",
            ["Basic {realm=\"simple\"}", "Newauth {realm=\"apps\"; type=1; title=\"Login to \"apps\"\"}"] },
        { "Basic realm=\"WallyWorld\"", ["Basic {realm=\"WallyWorld\"}"] },
        { "Basic realm=\"foo\", charset=\"UTF-8\"", ["Basic {realm=\"foo\"; charset=\"UTF-8\"}"] },
        { "Digest realm=\"http-auth@example.org\", qop=\"auth, auth-int\", algorithm=SHA-256, nonce=\"7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v\", opaque=\"FQhe/qaU925kfnzjCev0ciny7QMkPqMAFRtzCUYo5tdS\"",
            ["Digest {realm=\"http-auth@example.org\"; qop=\"auth, auth-int\"; algorithm=SHA-256; nonce=\"7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v\"; opaque=\"FQhe/qaU925kfnzjCev0ciny7QMkPqMAFRtzCUYo5tdS\"}"] },
        { "Negotiate", ["Negotiate"] },
        { "Negotiate a87421000492aa874209af8bc028", ["Negotiate <a87421000492aa874209af8bc028>"] },
        // several in one value, as IIS and Exchange send them; lists with empty members (RFC 9110 5.6.1.2)
        { "Negotiate, NTLM, Basic realm=\"mail.example\"", ["Negotiate", "NTLM", "Basic {realm=\"mail.example\"}"] },
        { ",, NTLM ,\t, Basic realm=\"x\",, charset=UTF-8 , ,", ["NTLM", "Basic {realm=\"x\"; charset=UTF-8}"] },
        { "", [] },
        { " ,\t, ", [] },
        { "NTLM TlRMTVNTUAACAAAA/+==, Negotiate YII=", ["NTLM <TlRMTVNTUAACAAAA/+==>", "Negotiate <YII=>"] },
        { "X a.b_c~d-e+f/0", ["X <a.b_c~d-e+f/0>"] },
        // names and schemes in any case, tabs, BWS around "="
        { "BASIC Realm=\"x\", dIGEST NONCE=\"y\"", ["BASIC {Realm=\"x\"}", "dIGEST {NONCE=\"y\"}"] },
        { "Basic\trealm\t= \"x\"\t,\tcharset =utf-8", ["Basic {realm=\"x\"; charset=utf-8}"] },
        // a comma, an "=" and a scheme's name inside a quoted-string are its octets
        { "Digest realm=\"a, Basic realm=b\", nonce=\"=,\\\\\"", ["Digest {realm=\"a, Basic realm=b\"; nonce=\"=,\\\"}"] },
        { "Basic realm=\"\"", ["Basic {realm=\"\"}"] },
        { "Basic realm=\"\u00e9\\\u00e9\\\t\"", ["Basic {realm=\"\u00e9\u00e9\t\"}"] },
        // what a comma's follower is: a name with "=" one more parameter, without one the next scheme
        { "A b=c, d = e, f g=h", ["A {b=c; d=e}", "f {g=h}"] },
        { "A b=c, d", ["A {b=c}", "d"] },
        { "A b=c, d e", ["A {b=c}", "d <e>"] },
        { "A b, C d=e", ["A <b>", "C {d=e}"] },
        // a token68 with its pads, and a parameter without a value: one where a comma or the end follows, the other before more of them
        { "A b=", ["A <b=>"] },
        { "A b==", ["A <b==>"] },
        { "A b= , C", ["A <b=>", "C"] },
        { "A b=, C d=e", ["A <b=>", "C {d=e}"] },
        { "A b=, c=d", ["A {b=; c=d}"] },
        { "A b, c=d", ["A {c=d}"] },
        { "Digest realm=, nonce=\"x\"", ["Digest {realm=; nonce=\"x\"}"] },
        { "Digest realm=\"x\", opaque=, nonce=y", ["Digest {realm=\"x\"; opaque=; nonce=y}"] },
        { "Digest realm=\"x\", opaque= \t", ["Digest {realm=\"x\"; opaque=}"] },
        // values without their quotes, though they are no tokens: routers' and cameras'
        { "Basic realm=NETGEAR DG834G", ["Basic {realm=NETGEAR}"] },
        { "Basic realm=NETGEAR DG834G, charset=UTF-8, NTLM", ["Basic {realm=NETGEAR; charset=UTF-8}", "NTLM"] },
        { "Digest nonce=ab/c==, opaque=(x)[y], qop=auth", ["Digest {nonce=ab/c==; opaque=(x)[y]; qop=auth}"] },
        { "Digest nonce==x", ["Digest {nonce==x}"] },
        { "Basic realm=a\"b,c\"d", ["Basic {realm=a}"] },
        // a "\" before the DQUOTE that ends the value quotes nothing; before any other DQUOTE it does
        { "Basic realm=\"DOMAIN\\\"", ["Basic {realm=\"DOMAIN\\\"}"] },
        { "Basic realm=\"a\\\\\\\"", ["Basic {realm=\"a\\\\\"}"] },
        { "Basic realm=\"DOMAIN\\\", charset=UTF-8", ["bad"] },
        { "Basic realm=\"DOMAIN\\\" ", ["bad"] },
        // no comma where one was due; octets that begin nothing
        { "Digest realm=\"x\" nonce=\"y\" qop=\"auth\"", ["Digest {realm=\"x\"; nonce=\"y\"; qop=\"auth\"}"] },
        { "Digest realm=\"x\"nonce=\"y\"", ["Digest {realm=\"x\"; nonce=\"y\"}"] },
        { "Basic realm=\"x\"; charset=UTF-8, NTLM", ["Basic {realm=\"x\"; charset=UTF-8}", "NTLM"] },
        { "Basic \"x, y\", realm=\"z\"", ["Basic {realm=\"z\"}"] },
        { "Basic ;,;", ["Basic {}"] },
        { "Basic =", ["Basic {}"] },
        { "Basic a b", ["Basic {}"] },
        { "Basic (a), b", ["Basic {}", "b"] },
        { "Basic a=b, ;c d=e", ["Basic {a=b; d=e}"] },
        // nothing that can be read: what came before stands
        { "realm=\"x\"", ["bad"] },
        { "Basic, realm=\"x\"", ["Basic", "bad"] },
        { "Basic;realm=\"x\"", ["bad"] },
        { "\"Basic\"", ["bad"] },
        { "=", ["bad"] },
        { "Basic realm=\"x", ["bad"] },
        { "Basic realm=\"x\\", ["bad"] },
        { "Basic \"x", ["bad"] },
        { "Basic realm=\"x\u0001\"", ["bad"] },
        { "Basic realm=\"x\\\u007f\"", ["bad"] },
        { "Basic realm=x\u0001", ["bad"] },
        { "Basic \u0001", ["bad"] },
        { "NTLM, Basic realm=\"x\", Digest nonce=\"y", ["NTLM", "Basic {realm=\"x\"}", "bad"] },
        { "NTLM, Basic realm=\"x\", nonce=\"y", ["NTLM", "bad"] },
    };

    /// <summary>
    /// Values read into what they hold: the RFCs' own examples, what servers send, and each rule's edges - several challenges in one
    /// value and none in another (RFC 9110 11.6.1's list), a token68 told from a parameter, names without regard to case (11.2),
    /// a quoted-string's quoted-pairs undone, and the forms outside the grammar that the header says are taken.
    /// </summary>
    /// <param name="value">The value, Latin-1.</param>
    /// <param name="expected">What it holds.</param>
    [Theory]
    [MemberData(nameof(Values))]
    [Requirement("RFC9110-11.1-2", "RFC9110-11.2-2", "RFC9110-11.2-5", "RFC9110-11.3-3", "RFC9110-11.6.1-2", "RFC9110-11.7.1-2")]
    public void ReadsAValue(string value, string[] expected)
    {
        Platform.RequireLinuxX64();
        using var guard = new GuardedBuffer();
        Assert.Equal(expected, ReadAsTheReference(guard, value).Select(i => i.ToString()));
    }

    /// <summary>Every known name has its id in any case of its letters, and nothing else does: neighbours of each name - an octet
    /// more, one less, one changed, at each place - have none; so with the schemes.</summary>
    [Fact]
    public void KnowsNamesInAnyCase()
    {
        Platform.RequireLinuxX64();
        using var guard = new GuardedBuffer();
        foreach (string name in Names[1..])
        {
            foreach (string spelled in new[] { name, name.ToUpperInvariant(), char.ToUpperInvariant(name[0]) + name[1..], name[..^1] + char.ToUpperInvariant(name[^1]) })
            {
                Assert.Equal((uint)Array.IndexOf(Names, name), Assert.Single(Assert.Single(ReadAsTheReference(guard, $"X {spelled}=\"1\"")).Params!).Id);
            }

            for (int i = 0; i < name.Length; i++)
            {
                foreach (string other in new[] { name.Remove(i, 1), name.Insert(i, "x"), name.Insert(i, name[i].ToString()), name[..i] + (char)(name[i] ^ 1) + name[(i + 1)..], name[..i] + "!" + name[(i + 1)..] })
                {
                    ReadAsTheReference(guard, $"X {other}=\"1\"");
                }
            }

            ReadAsTheReference(guard, $"X {name}{name}=\"1\", {name}x=\"1\", x{name}=\"1\"");
        }

        foreach ((string scheme, uint id) in Schemes)
        {
            foreach (string spelled in new[] { scheme, scheme.ToUpperInvariant(), scheme.ToLowerInvariant() })
            {
                Assert.Equal(id, Assert.Single(ReadAsTheReference(guard, spelled)).Id);
            }

            for (int i = 0; i < scheme.Length; i++)
            {
                foreach (string other in new[] { scheme.Remove(i, 1), scheme.Insert(i, "x"), scheme[..i] + (char)(scheme[i] ^ 1) + scheme[(i + 1)..], scheme[..i] + "_" + scheme[(i + 1)..] })
                {
                    Assert.Equal(0u, Assert.Single(ReadAsTheReference(guard, other)).Id);
                }
            }
        }
    }

    /// <summary>Every octet in every place of a value answers as the reference has it: in and around a scheme, a token68 and its
    /// pads, a parameter's name, "=" and value, inside a quoted-string and behind its "\", and between members.</summary>
    [Fact]
    public void JudgesEveryOctetInEveryPlace()
    {
        Platform.RequireLinuxX64();
        using var guard = new GuardedBuffer();
        string[] shapes =
        [
            "{0}Basic", "Ba{0}sic", "Basic{0}", "Basic{0}x", "Basic{0}realm=\"x\"", "Basic {0}", "Basic {0}realm=\"x\"", "NTLM a{0}b", "NTLM a{0}", "NTLM a={0}",
            "NTLM a{0}=", "NTLM a{0}, B", "NTLM a{0},b=c", "NTLM a={0},b=c", "NTLM a,{0}b=c", "NTLM a,b{0}=c", "NTLM a,b{0}c", "NTLM a,{0}", "Basic re{0}alm=\"x\"", "Basic realm{0}=\"x\"", "Basic realm={0}\"x\"",
            "Basic realm=\"{0}\"", "Basic realm=\"a{0}b\"", "Basic realm=\"\\{0}\"", "Basic realm=\"\\{0}b\"", "Basic realm=\"x\"{0}", "Basic realm=\"x\"{0}a=b",
            "Basic realm=\"x\",{0}a=b", "Basic realm=\"x\",a{0}b", "Basic realm=\"x\",a{0}=b", "Basic realm=\"x\",a={0}", "Basic realm=\"x\",a=b{0}c", "Basic realm=\"x\",a=b{0}, c=d",
            "Basic a=b,{0}", "Basic a=b,{0}c", "Basic a=b c{0}", "Basic a=b c{0}d=e", "Basic a=b;{0}c", "Basic a b{0}c=d",
        ];
        foreach (string shape in shapes)
        {
            for (int c = 0; c < 256; c++)
            {
                ReadAsTheReference(guard, shape.Replace("{0}", ((char)c).ToString(), StringComparison.Ordinal));
            }
        }
    }

    // ---- .NET's reader -------------------------------------------------------------------------------------------

    /// <summary>What .NET makes of a field's value: the challenges its handler would look through.</summary>
    /// <param name="value">The value.</param>
    /// <param name="proxy">Proxy-Authenticate's, not WWW-Authenticate's.</param>
    /// <returns>Each one's scheme and text (null: the scheme alone).</returns>
    private static List<(string Scheme, string? Text)> DotNet(string value, bool proxy = false)
    {
        using var response = new HttpResponseMessage();
        Assert.True(response.Headers.TryAddWithoutValidation(proxy ? "Proxy-Authenticate" : "WWW-Authenticate", value));
        HttpHeaderValueCollection<AuthenticationHeaderValue> values = proxy ? response.Headers.ProxyAuthenticate : response.Headers.WwwAuthenticate;
        return [.. values.Select(v => (v.Scheme, string.IsNullOrEmpty(v.Parameter) ? null : v.Parameter))];
    }

    /// <summary>
    /// Forty thousand values made of what servers send and then mutated - an octet changed, dropped, doubled, a piece put in - are
    /// read as the reference has them; and whatever challenges .NET's reader finds in one, this reader finds first, in the same order,
    /// with the same text to the octet: a challenge that .NET's handler would answer is never missed.
    /// </summary>
    [Fact]
    public void TakesWhateverDotNetTakes()
    {
        Platform.RequireLinuxX64();
        using var guard = new GuardedBuffer();
        var random = new Random(9110);
        string[] schemes = ["Basic", "Digest", "NTLM", "Negotiate", "Bearer", "basic", "X-Y_z"];
        string[] texts = ["", "", "TlRMTVNTUAAC==", "YII", "realm=x", "realm=\"x\"", "realm=\"a, b=c\"", "a", "realm=NETGEAR DG834G", "realm=\"x\" nonce=\"y\""];
        string[] parameters = ["realm=\"x\"", "nonce=\"dcd98b71/+==\"", "qop=\"auth,auth-int\"", "algorithm=MD5", "stale=true", "opaque=\"\"", "charset=\"UTF-8\"", "title=\"a \\\"b\\\"\"", "a=b", "c = d", "nonce=x/y=", "e=", "f"];
        string[] spaces = ["", "", " ", "\t", "  "];
        string One(string[] of) => of[random.Next(of.Length)];
        int challenges = 0, malformed = 0, theirs = 0, more = 0;
        for (int i = 0; i < 40_000; i++)
        {
            var text = new StringBuilder();
            for (int members = random.Next(1, 4); members > 0; members--)
            {
                text.Append(One(schemes)).Append(' ').Append(One(texts));
                for (int n = random.Next(0, 4); n > 0; n--)
                {
                    text.Append(One(spaces)).Append(',').Append(One(spaces)).Append(One(parameters));
                }

                text.Append(One(spaces)).Append(members > 1 ? "," : "").Append(One(spaces));
            }

            for (int n = random.Next(0, 3); n > 0 && text.Length > 0; n--)
            {
                int at = random.Next(text.Length);
                switch (random.Next(4))
                {
                    case 0:
                        text[at] = (char)random.Next(256);
                        break;
                    case 1:
                        text.Remove(at, 1);
                        break;
                    case 2:
                        text.Insert(at, text[at]);
                        break;
                    default:
                        text.Insert(random.Next(text.Length + 1), "\\\"%,;= \t"[random.Next(8)]);
                        break;
                }
            }

            string value = text.ToString();
            List<Item> read = ReadAsTheReference(guard, value);
            challenges += read.Count(r => r.Scheme is not null);
            malformed += read.Count(r => r.Scheme is null);

            // .NET lets a control character pass inside a value, which no HTTP parser of ours hands on; the rest is held to it.
            if (value.All(c => c is '\t' or (>= ' ' and not '\u007f')))
            {
                List<(string Scheme, string? Text)> dotNet = DotNet(value, (i & 1) != 0);
                List<(string?, string?)> ours = [.. read.Where(r => r.Scheme is not null).Select(r => (r.Scheme, r.Text))];
                Assert.True(dotNet.Count <= ours.Count && dotNet.Select(d => ((string?)d.Scheme, d.Text)).SequenceEqual(ours.Take(dotNet.Count)),
                    $"{value}\n  .NET: {string.Join(" | ", dotNet)}\n  read: {string.Join(" | ", ours)}");
                theirs += dotNet.Count;
                more += ours.Count - dotNet.Count;
            }
        }

        Assert.True(challenges > 40_000 && malformed > 3_000 && theirs > 25_000 && more > 3_000, $"{challenges}, {malformed}, {theirs}, {more}");      // every kind met
    }

    // ---- Authentication-Info ------------------------------------------------------------------------------------

    /// <summary>An Authentication-Info value (RFC 9110 11.6.3, 11.7.3: "#auth-param") read by the parameters' reader alone, up to
    /// where nothing can be read.</summary>
    /// <param name="value">The value.</param>
    /// <param name="whole">Whether it can be read to its end.</param>
    /// <param name="expected">Its parameters: name=value.</param>
    [Theory]
    [InlineData("nextnonce=\"47364c23432d2e131a5fb210812c\"", true, "nextnonce=47364c23432d2e131a5fb210812c")]
    [InlineData("rspauth=\"6629\", cnonce=\"0a4f113b\", nc=00000001, qop=auth", true, "rspauth=6629", "cnonce=0a4f113b", "nc=00000001", "qop=auth")]
    [InlineData(" , qop = \"a\\u\\\"th\" ,,", true, "qop=au\"th")]
    [InlineData("", true)]
    [InlineData("word, other \"loose\" ;", true)]
    [InlineData("nc=1, nextnonce=\"4", false, "nc=1")]
    [InlineData("nc=1 \u0001 qop=auth", false, "nc=1")]
    [InlineData("\"", false)]
    [Requirement("RFC9110-11.6.3-3", "RFC9110-11.7.3-2")]
    public void ReadsAnAuthenticationInfoValue(string value, bool whole, params string[] expected)
    {
        Platform.RequireLinuxX64();
        using var guard = new GuardedBuffer();
        byte[] octets = Encoding.Latin1.GetBytes(value);
        List<Param> read = ReadParams(guard.AtPageEnd(octets), (uint)octets.Length, out bool end);
        Assert.Equal(whole, end);
        Assert.Equal(expected, read.Select(p => $"{p.Name}={p.Value}"));
    }

    /// <summary>
    /// Where nothing can be read any more both walks stay at the octet where that begins, past the separators before it: so a caller can say
    /// where a field went wrong, and what it says is not the comma after the last good member.
    /// </summary>
    /// <param name="challenges">Whether the value is read as challenges; else as parameters.</param>
    /// <param name="value">The value.</param>
    /// <param name="at">Where the walk stays.</param>
    [Theory]
    [InlineData(true, "Basic, \t,  =x", 11)]
    [InlineData(true, "Basic realm=\"a\",  Digest nonce=\"1", 18)]
    [InlineData(true, "  realm=\"x\"", 2)]
    [InlineData(false, "a=b,  c=\"d", 6)]
    [InlineData(false, "a=b  \u0001", 5)]
    [InlineData(false, "  \"loose", 2)]
    public void StaysWhereItCannotReadOn(bool challenges, string value, int at)
    {
        Platform.RequireLinuxX64();
        using var guard = new GuardedBuffer();
        byte* text = guard.AtPageEnd(Encoding.Latin1.GetBytes(value));
        nuint offset = 0, length = (nuint)value.Length;
        Challenge c;
        AuthParam p;
        int kind;
        do
        {
            kind = challenges ? Native.ChallengeNext(text, length, &offset, &c) : Native.AuthParamNext(text, length, &offset, &p);
        }
        while (kind == 1);
        Assert.Equal((-1, (nuint)at), (kind, offset));
    }

    /// <summary>A length of 2 GiB or more is refused before anything is read (no address of these is mapped), and one octet less is
    /// not refused for its length: the walk starts at the offset it is given.</summary>
    [Fact]
    public void RefusesTwoGigabytesUnread()
    {
        Platform.RequireLinuxX64();
        nuint offset = 5;
        Challenge c;
        AuthParam p;
        Assert.Equal(-1, Native.ChallengeNext((byte*)8, (nuint)1 << 31, &offset, &c));
        Assert.Equal(-1, Native.AuthParamNext((byte*)8, (nuint)1 << 31, &offset, &p));
        Assert.Equal(-1, Native.ChallengeNext((byte*)8, nuint.MaxValue >> 1, &offset, &c));
        Assert.Equal((nuint)5, offset);
        offset = ((nuint)1 << 31) - 1;                          // the value's end: nothing left to read
        Assert.Equal(0, Native.ChallengeNext((byte*)8, offset, &offset, &c));
        Assert.Equal(0, Native.AuthParamNext((byte*)8, offset, &offset, &p));
    }

    /// <summary>A value longer than its room is counted whole and written up to the room's end, no further; a "\" is a quoting one only
    /// where the reader said so, and never as a value's last octet.</summary>
    [Fact]
    public void WritesAValueUpToItsRoom()
    {
        Platform.RequireLinuxX64();
        using var guard = new GuardedBuffer();
        fixed (byte* value = "a\\\"b\\\\c"u8)
        {
            for (uint flags = 1; flags <= 3; flags += 2)
            {
                string meant = flags == 3 ? "a\"b\\c" : "a\\\"b\\\\c";
                for (int room = 0; room <= meant.Length + 1; room++)
                {
                    AuthParam p = new() { Value = value, ValueLength = 7, Flags = flags };
                    byte* output = guard.AtPageEnd(new byte[room]);         // (a page of zeros' end: a write past it faults)
                    Assert.Equal((nuint)meant.Length, Native.AuthParamValue(&p, output, (nuint)room));
                    Assert.Equal(meant[..Math.Min(room, meant.Length)], Encoding.Latin1.GetString(output, Math.Min(room, meant.Length)));
                }
            }

            AuthParam broken = new() { Value = value, ValueLength = 2, Flags = 3 };
            byte[] two = new byte[2];
            fixed (byte* w = two)
            {
                Assert.Equal((nuint)2, Native.AuthParamValue(&broken, w, 2));
            }

            Assert.Equal("a\\"u8.ToArray(), two);
        }
    }

    // ---- the strongest --------------------------------------------------------------------------------------------

    /// <summary>What httpasm_auth_choose makes of an answer's fields.</summary>
    /// <param name="fields">Each field's id and value.</param>
    /// <param name="field">The id asked for.</param>
    /// <param name="schemes">The schemes.</param>
    /// <returns>The scheme's bit, and what the challenge says (its name, a space and its text), "?" where it is untouched; its
    /// flags.</returns>
    private static (uint Scheme, string Says, uint Flags) Choose((ushort Id, string Value)[] fields, uint field, uint schemes)
    {
        byte[] octets = Encoding.Latin1.GetBytes(string.Concat(fields.Select(f => f.Value)) + "\0");
        fixed (byte* at = octets)
        {
            var records = new HttpField[fields.Length + 1];
            uint done = 0;
            for (int i = 0; i < fields.Length; i++)
            {
                records[i] = new HttpField { Id = fields[i].Id, Value = at + done, ValueLength = (uint)fields[i].Value.Length };
                done += (uint)fields[i].Value.Length;
            }

            Challenge c;
            new Span<byte>(&c, sizeof(Challenge)).Fill(0xA5);
            fixed (HttpField* r = records)
            {
                uint scheme = Native.AuthChoose(r, (uint)fields.Length, field, schemes, &c);
                if (scheme == 0)
                {
                    Assert.True(new ReadOnlySpan<byte>(&c, sizeof(Challenge)).IndexOfAnyExcept((byte)0xA5) < 0, "written, though there is none");
                    return (0, "?", 0);
                }

                Assert.Equal(scheme, c.Id);
                string name = Encoding.Latin1.GetString(c.Scheme, (int)c.SchemeLength);
                return (scheme, c.Text == null ? name : $"{name} {Encoding.Latin1.GetString(c.Text, (int)c.TextLength)}", c.Flags);
            }
        }
    }

    /// <summary>WWW-Authenticate's id (httpasm_fields.h).</summary>
    private const ushort Www = 52;

    /// <summary>Proxy-Authenticate's id.</summary>
    private const ushort Proxy = 39;

    /// <summary>
    /// The strongest challenge is taken wherever it stands, among the challenges of one field and of several: Negotiate before NTLM
    /// before Digest before Basic, a SHA-2 before MD5 though the server lists MD5 first, and the first of equals (RFC 7616 3.7:
    /// "it SHOULD use the first challenge it supports, unless a local policy dictates otherwise"; 5.6: "A user agent MUST choose to use
    /// the strongest auth-scheme it understands", 5.8). A Digest challenge of an unknown algorithm is ignored, "and a different one
    /// used, if there is more than one" (3.3).
    /// </summary>
    /// <param name="schemes">The schemes with credentials.</param>
    /// <param name="scheme">The one chosen, or 0.</param>
    /// <param name="says">Its challenge.</param>
    /// <param name="values">The answer's WWW-Authenticate values.</param>
    [Theory]
    [InlineData(15, 1, "Basic realm=\"a\"", "Basic realm=\"a\"")]
    [InlineData(15, 1, "Basic realm=\"a\"", "Basic realm=\"a\"", "Basic realm=\"b\"")]
    [InlineData(15, 2, "Digest nonce=\"1\"", "Basic realm=\"a\", Digest nonce=\"1\"")]
    [InlineData(15, 2, "Digest nonce=\"1\"", "Basic realm=\"a\"", "Digest nonce=\"1\"")]
    [InlineData(15, 2, "Digest nonce=\"1\"", "Digest nonce=\"1\"", "Basic realm=\"a\"")]
    [InlineData(15, 4, "NTLM", "Basic realm=\"a\", Digest nonce=\"1\", NTLM")]
    [InlineData(15, 8, "Negotiate", "NTLM", "Negotiate", "Basic realm=\"a\"")]
    [InlineData(15, 8, "Negotiate YII=", "Negotiate YII=, NTLM")]
    [InlineData(7, 4, "NTLM", "NTLM", "Negotiate", "Basic realm=\"a\"")]
    [InlineData(3, 1, "Basic realm=\"a\"", "NTLM", "Negotiate", "Basic realm=\"a\"")]
    [InlineData(1, 1, "Basic realm=\"a\"", "Digest nonce=\"1\", Basic realm=\"a\"")]
    [InlineData(2, 0, "?", "Basic realm=\"a\"", "NTLM")]
    [InlineData(0, 0, "?", "Basic realm=\"a\"", "NTLM")]
    [InlineData(15, 0, "?")]
    [InlineData(15, 0, "?", "", "Bearer realm=\"a\"", "Bogus")]
    // Digest's algorithms: a SHA-2 first, whatever the order; the first of two alike; an unknown one, or one without a nonce, ignored
    [InlineData(15, 2, "Digest nonce=\"2\", algorithm=SHA-256", "Digest nonce=\"1\", algorithm=MD5", "Digest nonce=\"2\", algorithm=SHA-256")]
    [InlineData(15, 2, "Digest nonce=\"1\", algorithm=SHA-256", "Digest nonce=\"1\", algorithm=SHA-256", "Digest nonce=\"2\", algorithm=SHA-512-256")]
    [InlineData(15, 2, "Digest nonce=\"1\", algorithm=SHA-512-256", "Digest nonce=\"1\", algorithm=SHA-512-256", "Digest nonce=\"2\", algorithm=SHA-256")]
    [InlineData(15, 2, "Digest nonce=\"1\"", "Digest nonce=\"1\"", "Digest nonce=\"2\", algorithm=MD5")]
    [InlineData(15, 2, "Digest nonce=\"2\"", "Digest nonce=\"1\", algorithm=SHA3-256", "Digest nonce=\"2\"")]
    [InlineData(15, 1, "Basic realm=\"a\"", "Digest nonce=\"1\", algorithm=SHA3-256", "Digest realm=\"b\"", "Basic realm=\"a\"")]
    // what cannot be read ends its own field alone
    [InlineData(15, 2, "Digest nonce=\"2\"", "Basic realm=\"a\", Digest nonce=\"1", "Digest nonce=\"2\"")]
    [InlineData(15, 1, "Basic realm=\"a\"", "Basic realm=\"a\", Digest nonce=\"1")]
    [Requirement("RFC7616-3.3-p19", "RFC7616-3.7-p8", "RFC7616-5.6-p1#3", "RFC7616-5.8-p2")]
    public void ChoosesTheStrongest(uint schemes, uint scheme, string says, params string[] values)
    {
        Platform.RequireLinuxX64();
        (uint chosen, string said, uint flags) = Choose([.. values.Select(v => (Www, v))], Www, schemes);
        Assert.Equal((scheme, says), (chosen, said));
        Assert.Equal(says.EndsWith('=') ? 1u : 0u, flags);       // (one token68 among them)
    }

    /// <summary>A proxy's challenges and the origin's are apart: only the fields asked for are looked at, and a proxy's challenge says
    /// that it is one; whatever fields stand around them.</summary>
    [Fact]
    public void KeepsAProxysChallengesApart()
    {
        Platform.RequireLinuxX64();
        (ushort, string)[] fields = [(0, "Negotiate"), (Www, "Digest nonce=\"1\""), (Proxy, "Basic realm=\"p\""), (Www, "Basic realm=\"o\""), (Proxy, "Digest nonce=\"2\", domain=\"/x\"")];
        Assert.Equal((2u, "Digest nonce=\"1\"", 0u), Choose(fields, Www, 15));
        Assert.Equal((2u, "Digest nonce=\"2\", domain=\"/x\"", 2u), Choose(fields, Proxy, 15));
        Assert.Equal((1u, "Basic realm=\"p\"", 2u), Choose(fields, Proxy, 1));
        Assert.Equal((8u, "Negotiate YII=", 3u), Choose([(Proxy, "Negotiate YII=")], Proxy, 15));
        Assert.Equal((0u, "?", 0u), Choose(fields[..1], Www, 15));
    }
}
