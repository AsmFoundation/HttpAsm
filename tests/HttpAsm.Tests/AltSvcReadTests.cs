using System.Numerics;
using System.Runtime.CompilerServices;
using System.Text;
using System.Text.RegularExpressions;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C4c) The Alt-Svc reader (semantics/alt_svc.asm's httpasm_alt_svc_next), which tells a client where else an
/// origin is served (RFC 7838 3). Its answers are held three ways: explicit values (each also checked against the reference, so
/// the reference is held to them too), every octet in every part of a value, and forty thousand mutated values - each against
/// <see cref="Reference"/>, the RFC's ABNF written out as regular expressions, independently of the assembly. Every value sits
/// at the end of a page a guard page follows, so a read past its last octet kills the run instead of passing.
/// </summary>
public sealed unsafe class AltSvcReadTests
{
    /// <summary>One answer of the reader, or of the reference: an alternative, "clear" (2), or a malformed member (-1).</summary>
    /// <param name="Kind">1, 2 or -1 (the end, 0, is the list's end, not an item).</param>
    /// <param name="Protocol">Its protocol's name, Latin-1; null but for 1.</param>
    /// <param name="Host">Its host, Latin-1; empty for the origin's own; null but for 1.</param>
    /// <param name="Port">Its port.</param>
    /// <param name="MaxAge">Its lifetime, seconds.</param>
    /// <param name="Persist">Whether it outlives a change of network.</param>
    internal sealed record Item(int Kind, string? Protocol = null, string? Host = null, int Port = 0, uint MaxAge = 0, bool Persist = false);

    // ---- the reader, from managed code ------------------------------------------------------------------------

    /// <summary>Reads a value whole, one member at a time, and checks the walk: the offset only moves forward, inside the value;
    /// a malformed member keeps it, so that the call after answers the same; the end stays the end.</summary>
    /// <param name="guard">The guard pages; the value is copied to the end of the first.</param>
    /// <param name="value">The value's octets, a page at most.</param>
    /// <returns>What it held, in order; a malformed member is the last.</returns>
    /// <exception cref="Xunit.Sdk.XunitException">The walk breaks the contract.</exception>
    private static List<Item> Read(GuardedBuffer guard, byte[] value)
    {
        byte* at = guard.AtPageEnd(value);
        var items = new List<Item>();
        nuint offset = 0;
        while (true)
        {
            AltSvc entry;
            new Span<byte>(&entry, sizeof(AltSvc)).Fill(0xA5);
            nuint before = offset;
            int kind = Native.AltSvcNext(at, (nuint)value.Length, &offset, &entry);
            Assert.True(offset <= (nuint)value.Length, $"offset {offset} of {value.Length}");
            if (kind == 0)
            {
                Assert.Equal((nuint)value.Length, offset);
                Assert.Equal(0, Native.AltSvcNext(at, (nuint)value.Length, &offset, &entry));
                return items;
            }

            if (kind == -1)
            {
                Assert.True(offset >= before);
                nuint stays = offset;
                Assert.Equal(-1, Native.AltSvcNext(at, (nuint)value.Length, &offset, &entry));
                Assert.Equal(stays, offset);
                items.Add(new Item(-1));
                return items;
            }

            Assert.True(offset > before, "a member of no octets");
            items.Add(kind == 2 ? new Item(2) : new Item(kind, Encoding.Latin1.GetString(entry.Protocol, entry.ProtocolLength),
                Encoding.Latin1.GetString(entry.Host, entry.HostLength), entry.Port, entry.MaxAge, entry.Persist == 1));
        }
    }

    // ---- the reference: RFC 7838 3's ABNF, written out --------------------------------------------------------

    /// <summary>token (RFC 9110 5.6.2), taken whole or not at all.</summary>
    private const string Token = "(?>[!#$%&'*+\\-.^_`|~0-9A-Za-z]+)";

    /// <summary>quoted-string (RFC 9110 5.6.4), its content a group of the name given.</summary>
    /// <param name="name">The group.</param>
    /// <returns>The expression.</returns>
    private static string Quoted(string name) => $"\"(?<{name}>(?>(?:[\\t !#-\\[\\]-~\\x80-\\xff]|\\\\[\\t -~\\x80-\\xff])*))\"";

    /// <summary>What stands between members: OWS, commas, and so the empty members too (RFC 9110 5.6.1.2).</summary>
    private static readonly Regex Between = new(@"\G[ \t,]*", RegexOptions.CultureInvariant);

    /// <summary>"clear", case-sensitive, alone in its member.</summary>
    private static readonly Regex Clear = new(@"\Gclear[ \t]*(?=,|\z)", RegexOptions.CultureInvariant);

    /// <summary>alternative = protocol-id "=" alt-authority.</summary>
    private static readonly Regex Alternative = new($"\\G(?<protocol>{Token})={Quoted("authority")}", RegexOptions.CultureInvariant);

    /// <summary>OWS ";" OWS [ parameter ].</summary>
    private static readonly Regex Parameter = new($"\\G[ \\t]*;[ \\t]*(?:(?<name>{Token})=(?:(?<token>{Token})|{Quoted("quoted")}))?",
        RegexOptions.CultureInvariant);

    /// <summary>A member's end.</summary>
    private static readonly Regex End = new(@"\G[ \t]*(?=,|\z)", RegexOptions.CultureInvariant);

    /// <summary>A quoted-pair, for its octet.</summary>
    private static readonly Regex Pair = new(@"\\(.)", RegexOptions.Singleline | RegexOptions.CultureInvariant);

    /// <summary>A protocol-id whose every "%" starts an escape.</summary>
    private static readonly Regex Escaped = new("\\A(?:[^%]|%[0-9A-Fa-f]{2})*\\z", RegexOptions.CultureInvariant);

    /// <summary>What httpasm_alt_svc_next must answer for a value, call by call, from the grammar and its documented
    /// rules.</summary>
    /// <param name="value">The value, Latin-1.</param>
    /// <returns>The items; a malformed member is the last.</returns>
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

            Match m = Clear.Match(value, at);
            if (m.Success)
            {
                items.Add(new Item(2));
                at += m.Length;
                continue;
            }

            m = Alternative.Match(value, at);
            if (!m.Success)
            {
                items.Add(new Item(-1));
                return items;
            }

            at += m.Length;
            string protocol = m.Groups["protocol"].Value, authority = Pair.Replace(m.Groups["authority"].Value, "$1");
            uint maxAge = 86400;
            bool persist = false, usable = true;
            while (Parameter.Match(value, at) is { Success: true } p)
            {
                at += p.Length;
                string argument = p.Groups["token"].Success ? p.Groups["token"].Value : Pair.Replace(p.Groups["quoted"].Value, "$1");
                switch (p.Groups["name"].Value.ToLowerInvariant())
                {
                    case "ma" when argument.Length > 0 && argument.All(char.IsAsciiDigit) && (p.Groups["token"].Success || argument.Length <= 272):
                        maxAge = (uint)BigInteger.Min(BigInteger.Parse(argument), 0x80000000);
                        break;
                    case "ma":
                        usable = false;
                        break;
                    case "persist":
                        persist |= argument == "1";
                        break;
                }
            }

            if (!End.Match(value, at).Success)
            {
                items.Add(new Item(-1));
                return items;
            }

            usable &= Escaped.IsMatch(protocol);
            protocol = Regex.Replace(protocol, "%([0-9A-Fa-f]{2})", e => ((char)Convert.ToByte(e.Groups[1].Value, 16)).ToString());
            Match a = UrlTests.Authority.Match(authority);
            BigInteger port = a.Groups["port"].Value is { Length: > 0 } digits ? BigInteger.Parse(digits) : 0;
            string host = a.Groups["host"].Value;
            if (usable && protocol.Length <= 255 && authority.Length <= 272 && a.Success && host.Length <= 255 && port >= 1 && port <= 65535)
            {
                items.Add(new Item(1, protocol, host, (int)port, maxAge, persist));
            }
        }
    }

    // ---- explicit values --------------------------------------------------------------------------------------

    /// <summary>The structure is the size the header gives it, in .NET's copy too (httpasm_struct_size 105).</summary>
    [Fact]
    public void SizesItsStructureAsTheHeaderSays()
    {
        Platform.RequireLinuxX64();
        Assert.Equal(528u, Native.StructSize(105));
        Assert.Equal((uint)Unsafe.SizeOf<AltSvc>(), Native.StructSize(105));
        Assert.Equal(0u, Native.StructSize(107));
    }

    /// <summary>Values, and what each holds: "protocol host port ma persist" for an alternative (host "-": the origin's own),
    /// "clear", "bad".</summary>
    public static TheoryData<string, string[]> Values => new()
    {
        // the RFC's own examples (3, 3.1)
        { "h2=\":8000\"", ["h2 - 8000 86400 0"] },
        { "h2=\"new.example.org:80\"", ["h2 new.example.org 80 86400 0"] },
        { "h2=\"alt.example.com:8000\", h2=\":443\"", ["h2 alt.example.com 8000 86400 0", "h2 - 443 86400 0"] },
        { "h2=\":443\"; ma=3600", ["h2 - 443 3600 0"] },
        { "h2=\":443\"; ma=2592000; persist=1", ["h2 - 443 2592000 1"] },
        { "clear", ["clear"] },
        { "w%3Dx%3Ay#z=\":1\"", ["w=x:y#z - 1 86400 0"] },
        { "x%25y=\":1\"", ["x%y - 1 86400 0"] },
        // what servers send
        { "h3=\":443\"; ma=86400", ["h3 - 443 86400 0"] },
        { "h3=\":443\"; ma=2592000,h3-29=\":443\"; ma=2592000", ["h3 - 443 2592000 0", "h3-29 - 443 2592000 0"] },
        { "h3=\":443\";ma=86400,quic=\":443\";ma=86400;v=\"46,43\"", ["h3 - 443 86400 0", "quic - 443 86400 0"] },
        { "http%2F1.1=\"h.example:80\"", ["http/1.1 h.example 80 86400 0"] },
        // lists: OWS, empty members (RFC 9110 5.6.1.2), nothing at all
        { "", [] },
        { " ,\t, ", [] },
        { ",, h3=\":1\" ,\t,h2=\":2\",", ["h3 - 1 86400 0", "h2 - 2 86400 0"] },
        // parameters: unknown ones ignored (3-p25), names without regard to case, quoted values, the last ma, empty ones
        { "h3=\":1\"; foo=bar; ma=5; q=\"a,b;c=\\\"d\\\"\"; persist=1", ["h3 - 1 5 1"] },
        { "h3=\":1\"; MA=5; Persist=1", ["h3 - 1 5 1"] },
        { "h3=\":1\"; ma=\"60\"; persist=\"1\"", ["h3 - 1 60 1"] },
        { "h3=\":1\"; ma=\"6\\0\"", ["h3 - 1 60 0"] },
        { "h3=\":1\"; ma=5; ma=7", ["h3 - 1 7 0"] },
        { "h3=\":1\";; ; ma=5;", ["h3 - 1 5 0"] },
        { "h3=\":1\"\t;\t ma=5", ["h3 - 1 5 0"] },
        { "h3=\":1\"; mb=5; m=6; maa=7; persisted=1; persisu=1; qersist=1", ["h3 - 1 86400 0"] },
        // persist with another value than 1 is as if it were not there (3.1-p17)
        { "h3=\":1\"; persist=0", ["h3 - 1 86400 0"] },
        { "h3=\":1\"; persist=11", ["h3 - 1 86400 0"] },
        { "h3=\":1\"; persist=\"\"", ["h3 - 1 86400 0"] },
        { "h3=\":1\"; persist=1; persist=0", ["h3 - 1 86400 1"] },
        // ma's edges: 0, 2^31 and past it (RFC 9111 1.2.2)
        { "h3=\":1\"; ma=0", ["h3 - 1 0 0"] },
        { "h3=\":1\"; ma=2147483647", ["h3 - 1 2147483647 0"] },
        { "h3=\":1\"; ma=2147483648", ["h3 - 1 2147483648 0"] },
        { "h3=\":1\"; ma=2147483649", ["h3 - 1 2147483648 0"] },
        { "h3=\":1\"; ma=99999999999999999999999999", ["h3 - 1 2147483648 0"] },
        { "h3=\":1\"; ma=0000000000000000000000000000060", ["h3 - 1 60 0"] },
        // a lifetime that cannot be read: the alternative is passed over, the next one read
        { "h3=\":1\"; ma=x, h3=\":2\"", ["h3 - 2 86400 0"] },
        { "h3=\":1\"; ma=-1, h3=\":2\"", ["h3 - 2 86400 0"] },
        { "h3=\":1\"; ma=\"\", h3=\":2\"", ["h3 - 2 86400 0"] },
        { "h3=\":1\"; ma=5x, h3=\":2\"", ["h3 - 2 86400 0"] },
        // ports: 1 and 65535 the edges, leading zeros digits like others; none, 0 and past them name nothing
        { "h3=\":1\", h3=\":65535\", h3=\":000443\"", ["h3 - 1 86400 0", "h3 - 65535 86400 0", "h3 - 443 86400 0"] },
        { "h3=\":0\", h3=\":65536\", h3=\":99999999999\", h3=\":\", h3=\"\", h3=\"a\", h3=\"a:\", h3=\":4x\", h3=\":2\"", ["h3 - 2 86400 0"] },
        { "h3=\":4294967739\", h3=\":1000443\", h3=\":2\"", ["h3 - 2 86400 0"] },         // (2^32 + 443: its low half is a port)
        // hosts: a reg-name, an address of either family, quoted-pairs undone (3-p27); what is no uri-host names nothing
        { "h3=\"127.0.0.1:1\", h3=\"[::1]:2\", h3=\"[2001:DB8::1.2.3.4]:3\"",
            ["h3 127.0.0.1 1 86400 0", "h3 [::1] 2 86400 0", "h3 [2001:DB8::1.2.3.4] 3 86400 0"] },
        { "h3=\"\\a.\\e\\xample\\:4\\43\"", ["h3 a.example 443 86400 0"] },
        { "h3=\"a b:1\", h3=\"a:1:2\", h3=\"u@a:1\", h3=\"::1:1\", h3=\"[::1:1\", h3=\"a/b:1\", h3=\"a%4:1\", h3=\"\\\"a:1\", h3=\":2\"",
            ["h3 - 2 86400 0"] },
        // an IPvFuture is a uri-host too (RFC 3986 3.2.2); what only begins like one names nothing
        { "h3=\"[v1.a:b]:1\", h3=\"[v0Af.~!$&'()*+,;=]:2\"", ["h3 [v1.a:b] 1 86400 0", "h3 [v0Af.~!$&'()*+,;=] 2 86400 0"] },
        { "h3=\"[]:1\", h3=\"[v.a]:1\", h3=\"[vg.a]:1\", h3=\"[v1]:1\", h3=\"[v1.]:1\", h3=\"[v1.a:1\", h3=\"[v1.a]x:1\", h3=\":2\"",
            ["h3 - 2 86400 0"] },
        { "h3=\"[v1.a b]:1\", h3=\"[v1.a/]:1\", h3=\"[v1.a?]:1\", h3=\"[v1.a@]:1\", h3=\"[v1.a[]:1\", h3=\"[v1.a%41]:1\", h3=\":2\"",
            ["h3 - 2 86400 0"] },
        // protocol names: an escape in either case; a "%" that starts none names nothing
        { "%68%33=\":1\", h%33=\":2\", %C3%a9=\":3\"", ["h3 - 1 86400 0", "h3 - 2 86400 0", "\u00c3\u00a9 - 3 86400 0"] },
        { "h%=\":1\", h%3=\":1\", h%g3=\":1\", h%3g=\":1\", h3=\":2\"", ["h3 - 2 86400 0"] },
        // clear beside others, before and after them (3)
        { "h3=\":1\", clear", ["h3 - 1 86400 0", "clear"] },
        { "clear , h3=\":1\"", ["clear", "h3 - 1 86400 0"] },
        // malformed: the walk stops there, what came before stands
        { "Clear", ["bad"] },
        { "clearx", ["bad"] },
        { "clea", ["bad"] },
        { "cleaR", ["bad"] },
        { "clear; ma=1", ["bad"] },
        { "clear x", ["bad"] },
        { "h3", ["bad"] },
        { "h3=", ["bad"] },
        { "h3=:443", ["bad"] },
        { "h3=\"", ["bad"] },
        { "h3=\":443", ["bad"] },
        { "h3=\":443\\", ["bad"] },
        { "h3=\":443\\\"", ["bad"] },
        { "h3 =\":443\"", ["bad"] },
        { "h3= \":443\"", ["bad"] },
        { "=\":443\"", ["bad"] },
        { "\":443\"", ["bad"] },
        { "h3=\":443\"x", ["bad"] },
        { "h3=\":443\" h2=\":443\"", ["bad"] },
        { "h3=\":443\"; ma", ["bad"] },
        { "h3=\":443\"; ma=", ["bad"] },
        { "h3=\":443\"; =5", ["bad"] },
        { "h3=\":443\"; ma =5", ["bad"] },
        { "h3=\":443\"; ma= 5", ["bad"] },
        { "h3=\":443\"; ma=\"5", ["bad"] },
        { "h3=\":443\"; ma=5 6", ["bad"] },
        { "h3=\":443\", h2=\":1", ["h3 - 443 86400 0", "bad"] },
        { "h3=\":4\u00014\", h2=\":1\"", ["bad"] },
        { "h3=\":443\"; a=\"\u007f\"", ["bad"] },
        { "h3=\":443\"; a=\"\u00e9\t\\\t\\\u00e9\"", ["h3 - 443 86400 0"] },
    };

    /// <summary>
    /// Values read into what they hold - RFC 7838's own examples, what servers send, and each rule's edges: unknown parameters
    /// ignored and the alternative used as if they were not there (3-p25), every quoted-string read as RFC 9110 5.6.4 has it
    /// (3-p27), "persist" with another value than 1 ignored (3.1-p17), a delta-seconds past 2^31 held to it.
    /// </summary>
    /// <param name="value">The value, Latin-1.</param>
    /// <param name="expected">What it holds.</param>
    [Theory]
    [MemberData(nameof(Values))]
    [Requirement("RFC7838-3-p25#1", "RFC7838-3-p25#2", "RFC7838-3-p27", "RFC7838-3.1-p17", "RFC7838-2-p18")]
    public void ReadsAValue(string value, string[] expected)
    {
        Platform.RequireLinuxX64();
        using var guard = new GuardedBuffer();
        List<Item> read = Read(guard, Encoding.Latin1.GetBytes(value));
        Assert.Equal(expected, read.Select(Say));
        Assert.Equal(read, Reference(value));
    }

    /// <summary>An item as <see cref="Values"/> writes it.</summary>
    /// <param name="item">The item.</param>
    /// <returns>Its text.</returns>
    private static string Say(Item item) => item.Kind switch
    {
        2 => "clear",
        -1 => "bad",
        _ => $"{item.Protocol} {(item.Host == "" ? "-" : item.Host)} {item.Port} {item.MaxAge} {(item.Persist ? 1 : 0)}",
    };

    /// <summary>Lengths at the edges of what the structure holds: a protocol's name of 255 octets and a host of 255 are read, one
    /// more of either passed over; an authority of 272 with a port of many zeros read, 273 passed over; so is a quoted ma longer
    /// than any the reader keeps.</summary>
    [Fact]
    public void HoldsNamesToTheirLengths()
    {
        Platform.RequireLinuxX64();
        using var guard = new GuardedBuffer();
        string next = ", h2=\":2\"";
        foreach ((string member, bool read) in new[]
        {
            (new string('p', 255) + "=\":1\"", true),
            (new string('p', 256) + "=\":1\"", false),
            (string.Concat(Enumerable.Repeat("%70", 255)) + "=\":1\"", true),
            (string.Concat(Enumerable.Repeat("%70", 256)) + "=\":1\"", false),
            ($"h3=\"{new string('a', 255)}:1\"", true),
            ($"h3=\"{new string('a', 256)}:1\"", false),
            ($"h3=\":{new string('0', 270)}1\"", true),
            ($"h3=\":{new string('0', 271)}1\"", false),
            ($"h3=\"{new string('a', 255)}:{new string('0', 15)}1\"", true),
            ($"h3=\"{new string('a', 255)}:{new string('0', 16)}1\"", false),
            ($"h3=\":1\"; ma=\"{new string('0', 271)}9\"", true),
            ($"h3=\":1\"; ma=\"{new string('0', 272)}9\"", false),
            ($"h3=\":1\"; ma={new string('0', 3000)}9", true),
            ($"h3=\":1\"; other=\"{new string('x', 3000)}\"", true),
            ($"h3=\":1\"; persist=\"{new string('1', 300)}\"", true),
        })
        {
            List<Item> items = Read(guard, Encoding.Latin1.GetBytes(member + next));
            Assert.Equal(read ? 2 : 1, items.Count);
            Assert.Equal("h2", items[^1].Protocol);
            Assert.Equal(items, Reference(member + next));
        }
    }

    /// <summary>
    /// A quoted-string longer than the reader keeps is not read past what it kept, whatever lies there. The member's address does, so its
    /// last octet takes all of its 256 values here: with a digit there, a port of zeros or a lifetime would seem to go on into it.
    /// </summary>
    [Fact]
    public void ReadsNothingPastWhatItKeeps()
    {
        Platform.RequireLinuxX64();
        using var guard = new GuardedBuffer();
        foreach (string member in new[] { $"h3=\":{new string('0', 272)}\"", $"h3=\":1\"; ma=\"{new string('0', 273)}\"" })
        {
            for (int behind = 0; behind < 256; behind++)
            {
                Assert.Empty(Read(guard, Encoding.Latin1.GetBytes(member + new string(',', behind))));
            }
        }
    }

    /// <summary>Every octet in every place of a value answers as the reference has it: in a protocol's name, an authority, a
    /// parameter's name, a token and a quoted value, after a backslash, and between members.</summary>
    [Fact]
    public void JudgesEveryOctetInEveryPlace()
    {
        Platform.RequireLinuxX64();
        using var guard = new GuardedBuffer();
        string[] shapes =
        [
            "h{0}3=\":1\"", "{0}h3=\":1\"", "h3{0}=\":1\"", "h3={0}\":1\"", "h3=\"{0}:1\"", "h3=\"a{0}b:1\"", "h3=\":1{0}\"", "h3=\"\\{0}:1\"",
            "h3=\":1\"{0}", "h3=\":1\"{0}ma=5", "h3=\":1\";{0}ma=5", "h3=\":1\";m{0}a=5", "h3=\":1\";ma{0}5", "h3=\":1\";ma=5{0}",
            "h3=\":1\";ma=\"5{0}\"", "h3=\":1\";ma=\"\\{0}5\"", "h3=\":1\";x=\"{0}\"", "h3=\":1\";persist={0}", "clear{0}", "{0}clear",
            "clear{0}h3=\":1\"", "h3=\":1\"{0}h2=\":2\"", "%{0}8=\":1\"", "%6{0}=\":1\"",
        ];
        foreach (string shape in shapes)
        {
            for (int c = 0; c < 256; c++)
            {
                string value = shape.Replace("{0}", ((char)c).ToString(), StringComparison.Ordinal);
                Assert.True(Reference(value).SequenceEqual(Read(guard, Encoding.Latin1.GetBytes(value))), $"0x{c:X2} in {shape}");
            }
        }
    }

    /// <summary>Forty thousand values made of the grammar's own pieces and then mutated - an octet changed, dropped, doubled, a
    /// piece moved - answer as the reference has them.</summary>
    [Fact]
    public void AgreesWithTheGrammarOnMutatedValues()
    {
        Platform.RequireLinuxX64();
        using var guard = new GuardedBuffer();
        var random = new Random(7838);
        string[] protocols = ["h3", "h2", "h3-29", "w%3Dx%3Ay#z", "http%2F1.1", "%68%33", "h%3", "clear"];
        string[] hosts = ["", "", "", "alt.example.com", "127.0.0.1", "[::1]", "[2001:db8::7]", "[v1.a:b]", "a%2Db", "a b", "x:y"];
        string[] ports = ["443", "80", "1", "65535", "65536", "0", "", "00443"];
        string[] parameters = ["ma=86400", "ma=0", "ma=\"60\"", "persist=1", "persist=0", "v=\"46,43\"", "foo", "ma=x", "Persist=\"1\"", ""];
        string[] spaces = ["", " ", "\t", "  "];
        string One(string[] of) => of[random.Next(of.Length)];
        int alternatives = 0, malformed = 0, clears = 0;
        for (int i = 0; i < 40_000; i++)
        {
            var text = new StringBuilder();
            for (int members = random.Next(1, 4); members > 0; members--)
            {
                string protocol = One(protocols);
                text.Append(protocol == "clear" ? protocol : $"{protocol}=\"{One(hosts)}:{One(ports)}\"");
                for (int n = protocol == "clear" ? 0 : random.Next(0, 4); n > 0; n--)
                {
                    text.Append(One(spaces)).Append(';').Append(One(spaces)).Append(One(parameters));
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
            List<Item> read = Read(guard, Encoding.Latin1.GetBytes(value));
            Assert.True(Reference(value).SequenceEqual(read), value);
            alternatives += read.Count(r => r.Kind == 1);
            malformed += read.Count(r => r.Kind == -1);
            clears += read.Count(r => r.Kind == 2);
        }

        Assert.True(alternatives > 10_000 && malformed > 10_000 && clears > 3_000, $"{alternatives}, {malformed}, {clears}");    // every kind met
    }
}
