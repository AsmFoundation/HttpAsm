using System.Diagnostics;
using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// M3 step 4a: names compared as RFC 5280 7.1 has certificates' names compared (asn1/x500.asm).
/// httpasm_x500_prepare is held to tests/oracles/ldapprep.py - RFC 4518 written again in Python
/// over Python's own Unicode 3.2 data and stringprep tables, sharing nothing with the library's
/// tables but the documents - on every code point of the tables' range and on random values of
/// every type; httpasm_name_equal to a model of 7.1's relation built on that oracle's answers;
/// httpasm_name_canonical to that relation (equal forms exactly for matching names). The oracle
/// needs python3 (Linux, CI): its absence fails the tests that use it.
/// </summary>
public sealed unsafe class NameTests
{
    /// <summary>The string types RFC 4518 prepares here: their universal tag numbers.</summary>
    private const uint Utf8 = 12, Printable = 19, T61 = 20, Ia5 = 22, Universal = 28, Bmp = 30;

    /// <summary>The six types, for random choices.</summary>
    private static readonly uint[] Types = [Utf8, Printable, T61, Ia5, Universal, Bmp];

    /// <summary>X.680 41.4's PrintableString characters.</summary>
    private const string PrintableCharacters = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789 '()+,-./:=?";

    /// <summary>domainComponent's OID (RFC 4519 2.4).</summary>
    private const string DomainComponent = "0.9.2342.19200300.100.1.25";

    /// <summary>
    /// Every code point below the tables' limit (U+30000) - and every 97th above it, the
    /// tagging characters all - alone as a UniversalString (surrogates included: C.5 refuses
    /// them), prepared as the oracle prepares it: Map, NFKC, Prohibit and the spaces for each
    /// one, byte for byte, Undefined where the oracle's is.
    /// </summary>
    [Fact]
    [Requirement("RFC5280-7.1-p2#1", "RFC5280-7.1-p2#2", "RFC5280-7.1-p3", "RFC5280-7.1-p6", "RFC4518-2-p1", "RFC3454-3-p1#1",
        "RFC3454-3-p2", "RFC3454-4-p6", "RFC3454-4-p7", "RFC3454-5-p1#1", "RFC3454-5-p3", "RFC3454-5-p4", "RFC3454-1-p28",
        "RFC3454-7-p2#1", "RFC3454-7-p13", "RFC3454-2-p6", "RFC3454-7-p4#2", "RFC3454-7-p6", "RFC3454-7-p16#1", "RFC3454-9-p4")]
    public void PreparesEveryCodePointAsTheOracle()
    {
        Platform.RequireLinuxX64();
        var requests = new List<(uint, byte[])>();
        for (int c = 0; c < 0x110000; c++)
        {
            if (c < 0x30000 || c % 97 == 0 || c is 0xE0001 or (>= 0xE0020 and <= 0xE007F) || c is 0x10FFFF or 0x10FFFE)
            {
                requests.Add((Universal, [(byte)(c >> 24), (byte)(c >> 16), (byte)(c >> 8), (byte)c]));
            }
        }

        AgreesWithTheOracle(requests);
    }

    /// <summary>
    /// 40,000 random values in each of the six types (each code point drawn from ranges that
    /// exercise one rule: ASCII and its controls, Latin, combining marks of every class, Greek and
    /// its iota subscripts, Hangul jamo and syllables, Indic and Tamil vowels that compose as
    /// starters, CJK compatibility ideographs, fullwidth forms and ligatures, every kind of space,
    /// the code points mapped to nothing, the variation selectors, U+FDFA's eighteen, musical
    /// symbols, mathematical letters, private use, non-characters, the tone marks C.8 names, tags),
    /// and 4,000 strings of random octets as UTF8String, BMPString and UniversalString (mostly no
    /// value of the type): every answer the oracle's.
    /// </summary>
    [Fact]
    [Requirement("RFC5280-7.1-p1#1", "RFC5280-7.1-p1#2", "RFC5280-4.1.2.6-p7#3", "RFC4518-2-p1", "RFC3454-2-p7")]
    public void PreparesRandomValuesAsTheOracle()
    {
        Platform.RequireLinuxX64();
        var random = new Random(4518);
        var requests = new List<(uint, byte[])>();
        while (requests.Count < 40_000)
        {
            int[] cps = RandomCodePoints(random, random.Next(0, 24));
            uint type = Types[random.Next(Types.Length)];
            if (Encode(type, cps) is byte[] value)
            {
                requests.Add((type, value));
            }
        }

        for (int i = 0; i < 4_000; i++)
        {
            byte[] octets = new byte[random.Next(0, 17)];
            random.NextBytes(octets);
            requests.Add((i % 3 == 0 ? Utf8 : i % 3 == 1 ? Bmp : Universal, octets));
        }

        AgreesWithTheOracle(requests);
    }

    /// <summary>
    /// RFC 4518 2.6.1's own examples and edges: "foo&lt;SPACE&gt;bar&lt;SPACE&gt;&lt;SPACE&gt;" becomes
    /// "&lt;SPACE&gt;foo&lt;SPACE&gt;&lt;SPACE&gt;bar&lt;SPACE&gt;"; the empty value and one of spaces alone
    /// become two SPACEs; a SPACE before a combining mark is a character (U+00B4's NFKC is SPACE
    /// U+0301); separators of every kind are spaces; case folds by B.2 (U+00DF to ss, U+0130 to i
    /// U+0307); NFKC composes (e U+0301 to U+00E9) and decomposes compatibility forms (U+FB01 to fi, U+FDFA to
    /// four words); the TeletexString's octets read as ISO 8859-1.
    /// </summary>
    [Fact]
    [Requirement("RFC5280-7.1-p2#1", "RFC4518-2-p1")]
    public void WritesRfc4518sExamples()
    {
        Platform.RequireLinuxX64();
        (uint Type, string Value, string Prepared)[] cases =
        [
            (Utf8, "foo bar  ", " foo  bar "),
            (Utf8, "", "  "),
            (Printable, "   ", "  "),
            (Utf8, "\u00B4", "  \u0301 "),
            (Utf8, "a\u00A0\u3000b\u2028c", " a  b  c "),
            (Utf8, "Stra\u00DFe", " strasse "),
            (Utf8, "\u0130", " i\u0307 "),
            (Utf8, "e\u0301", " \u00E9 "),
            (Utf8, "\uFB01x", " fix "),
            (Utf8, "\uFDFA", " \u0635\u0644\u0649  \u0627\u0644\u0644\u0647  \u0639\u0644\u064A\u0647  \u0648\u0633\u0644\u0645 "),
            (Ia5, "Example\tCOM", " example  com "),
            (Utf8, "\u00ADa\u200Bb\uFEFF", " ab "),
            (Utf8, "\u1100\u1161\u11A8", " \uAC01 "),
            (Utf8, "\u0301u", " \u0301u "),                        // a mark first: no space before it
            (Utf8, " \u0301u ", "  \u0301u "),                     // so not idempotent: that SPACE is a character now
            (Utf8, "\u0301u", " \u0301u "),
        ];
        foreach ((uint type, string value, string prepared) in cases)
        {
            (long n, byte[] output) = Prepare(type, Encoding.UTF8.GetBytes(value));
            Assert.True(n >= 0, $"{value}: {n}");
            Assert.Equal(prepared, Encoding.UTF8.GetString(output));
        }

        (long t61, byte[] latin) = Prepare(T61, [0x43, 0xC9, 0x20, 0xE9]);    // "C\u00C9 \u00E9" as ISO 8859-1
        Assert.True(t61 > 0);
        Assert.Equal(" c\u00E9  \u00E9 ", Encoding.UTF8.GetString(latin));
    }

    /// <summary>
    /// What is no value of its type, or of no type RFC 4518 prepares, is Undefined (-1): a
    /// PrintableString character outside X.680's set, IA5String past ASCII, malformed UTF-8 (a
    /// lone continuation, C0, an overlong three-octet form, a surrogate, F5, a sequence cut short),
    /// a BMPString or UniversalString cut mid-unit, a UniversalString past U+10FFFF; OCTET
    /// STRING, NumericString, VisibleString and a constructed tag as the type. A prohibited code
    /// point (unassigned, private use, U+FFFD, a non-character, a surrogate in a BMPString) is
    /// Undefined too - and one that normalization removes is not (U+0340 becomes U+0300).
    /// </summary>
    [Fact]
    [Requirement("RFC5280-7.1-p6", "RFC3454-5-p1#1")]
    public void RefusesTypesAndOctetsNotOfThem()
    {
        Platform.RequireLinuxX64();
        (uint, byte[])[] undefined =
        [
            (Printable, "a@b"u8.ToArray()), (Printable, "x*"u8.ToArray()), (Ia5, [0x61, 0x80]),
            (Utf8, [0x80]), (Utf8, [0xC0, 0x80]), (Utf8, [0xE0, 0x80, 0x80]), (Utf8, [0xED, 0xA0, 0x80]),
            (Utf8, [0xF5, 0x80, 0x80, 0x80]), (Utf8, [0xE2, 0x82]), (Utf8, [0xF4, 0x90, 0x80, 0x80]),
            (Bmp, [0x00]), (Universal, [0x00, 0x00, 0x00]), (Universal, [0x00, 0x11, 0x00, 0x00]),
            (4, "a"u8.ToArray()), (18, "1"u8.ToArray()), (26, "a"u8.ToArray()), (0x20000000 | Utf8, "a"u8.ToArray()),
            (Utf8, "a\u0221"u8.ToArray()), (Utf8, Encoding.UTF8.GetBytes("\uE000")), (Utf8, Encoding.UTF8.GetBytes("\uFFFD")),
            (Utf8, Encoding.UTF8.GetBytes("\uFDD0")), (Bmp, [0xD8, 0x00]), (Universal, [0x00, 0x0F, 0x00, 0x00]),
            (Universal, [0x00, 0x03, 0x00, 0x00]),
        ];
        foreach ((uint type, byte[] value) in undefined)
        {
            Assert.Equal(-1, Prepare(type, value).Result);
        }

        (long n, byte[] tone) = Prepare(Utf8, Encoding.UTF8.GetBytes("a\u0340"));
        Assert.True(n > 0);
        Assert.Equal(" \u00E0 ", Encoding.UTF8.GetString(tone));
    }

    /// <summary>
    /// The bounds: every capacity short of a preparation's length is -2 with nothing written past
    /// it (a 64-octet guard on each side keeps its pattern), its length fits exactly - on the
    /// all-ASCII path and the general one, U+FDFA's expansion, a SPACE written before a combining
    /// mark and a code point of four UTF-8 octets included; a base character with 255 combining
    /// marks prepares (the working segment's 256 entries), with 256 it is -2. A capacity past the
    /// address space is the address space (the output still written exactly); a length past it is
    /// no value (-1, nothing read).
    /// </summary>
    [Fact]
    [Requirement("RFC3454-2-p7")]
    public void HoldsItsCapacityAndBounds()
    {
        Platform.RequireLinuxX64();
        foreach ((uint type, byte[] value) in new (uint, byte[])[]
                 {
                     (Printable, "Example Root  CA"u8.ToArray()), (Utf8, Encoding.UTF8.GetBytes("Gr\u00FC\u00DFe \uFDFA \u1100\u1161")),
                     (Bmp, [0x00, 0x41, 0xAC, 0x00]), (Utf8, []), (Utf8, Encoding.UTF8.GetBytes("x\u00B4y \U00020000")),
                 })
        {
            (long full, byte[] expected) = Prepare(type, value);
            Assert.True(full > 0);
            for (int capacity = 0; capacity <= full; capacity++)
            {
                byte[] area = new byte[capacity + 128];
                area.AsSpan().Fill(0xA5);
                long n;
                fixed (byte* a = area)
                fixed (byte* v = value)
                {
                    n = Native.X500Prepare(a + 64, (nuint)capacity, type, v, (nuint)value.Length);
                }

                Assert.Equal(capacity < full ? -2 : full, n);
                Assert.True(area.AsSpan(0, 64).IndexOfAnyExcept((byte)0xA5) < 0 && area.AsSpan(64 + capacity).IndexOfAnyExcept((byte)0xA5) < 0,
                    $"capacity {capacity}: wrote outside the buffer");
                if (n >= 0)
                {
                    Assert.Equal(expected, area.AsSpan(64, (int)n).ToArray());
                }
            }
        }

        string marks255 = "a" + new string('\u0301', 255);
        (long ok, byte[] composed) = Prepare(Utf8, Encoding.UTF8.GetBytes(marks255));
        Assert.True(ok > 0);
        Assert.Equal(" \u00E1" + new string('\u0301', 254) + " ", Encoding.UTF8.GetString(composed));
        Assert.Equal(-2, Prepare(Utf8, Encoding.UTF8.GetBytes(marks255 + "\u0301")).Result);

        byte[] output = new byte[64];
        byte[] text = "A b"u8.ToArray();
        fixed (byte* o = output)
        fixed (byte* t = text)
        {
            Assert.Equal(6, Native.X500Prepare(o, nuint.MaxValue, Utf8, t, 3));           // " a  b ": the address space's room
            Assert.Equal(" a  b ", Encoding.ASCII.GetString(output, 0, 6));
            Assert.Equal(-1, Native.X500Prepare(o, 64, Utf8, t, nuint.MaxValue));        // past the address space: no value
        }
    }

    /// <summary>
    /// RFC 5280 7.1's relation on hand-made names: case and spacing ignored in every string type,
    /// one string type against another, NFKC's equivalents (U+FB01 and fi, U+00E9 and e U+0301, fullwidth
    /// letters), an attribute type the library does not know with a DirectoryString value (4.1.2.6:
    /// 7.1 MAY be used for unfamiliar types), every attribute type 4.1.2.4 has implementations
    /// receive; domainComponent ignoring ASCII case but not spaces (7.3, 7.2's exact match) and, in
    /// another encoding than IA5String, only its octets; a multi-valued RDN's attributes as a set,
    /// in either order; values of other types (an INTEGER), and values with a prohibited code
    /// point, only their own octets. Different counts, orders, types or values do not match.
    /// </summary>
    [Fact]
    [Requirement("RFC5280-7.1-p2#2", "RFC5280-7.1-p7", "RFC5280-4.1.2.4-p11", "RFC5280-4.1.2.4-p12", "RFC5280-4.1.2.4-p14",
        "RFC5280-4.1.2.4-p17", "RFC5280-4.1.2.4-p18", "RFC5280-4.1.2.6-p3#1", "RFC5280-4.1.2.6-p3#2", "RFC5280-4.1.2.6-p3#3")]
    public void MatchesNamesAsRfc5280Has()
    {
        Platform.RequireLinuxX64();
        byte[] Cn(uint tag, string value) => NameOf([[A("2.5.4.3", tag, value)]]);
        (byte[] A, byte[] B, int Expected)[] cases =
        [
            (Cn(Printable, "Example Root CA"), Cn(Utf8, "example   ROOT ca "), 1),
            (Cn(Utf8, "\uFB01ne"), Cn(Bmp, "fine"), 1),
            (Cn(Utf8, "Caf\u00E9"), Cn(Universal, "CAFE\u0301"), 1),
            (Cn(Utf8, "\uFF21\uFF22"), Cn(T61, "ab"), 1),
            (Cn(Utf8, "a b"), Cn(Utf8, "ab"), 0),
            (Cn(Utf8, "a"), Cn(Utf8, "b"), 0),
            (NameOf([[A("1.2.3.4.5", Utf8, "Unknown Type")]]), NameOf([[A("1.2.3.4.5", Printable, "unknown  type")]]), 1),
            (NameOf([[A("1.2.3.4.5", Utf8, "x")]]), NameOf([[A("1.2.3.4.6", Utf8, "x")]]), 0),
            (NameOf([[A(DomainComponent, Ia5, "Example")], [A(DomainComponent, Ia5, "COM")]]),
                NameOf([[A(DomainComponent, Ia5, "example")], [A(DomainComponent, Ia5, "com")]]), 1),
            (NameOf([[A(DomainComponent, Ia5, "a b")]]), NameOf([[A(DomainComponent, Ia5, "a  b")]]), 0),
            (NameOf([[A(DomainComponent, Ia5, "Ex")]]), NameOf([[A(DomainComponent, Utf8, "ex")]]), 0),
            (NameOf([[A(DomainComponent, Utf8, "Ex")]]), NameOf([[A(DomainComponent, Utf8, "ex")]]), 0),
            (NameOf([[A("2.5.4.3", Utf8, "Alice"), A("2.5.4.10", Printable, "ORG")]]),
                NameOf([[A("2.5.4.10", Utf8, "org"), A("2.5.4.3", Bmp, "ALICE")]]), 1),
            (NameOf([[A("2.5.4.3", Utf8, "x"), A("2.5.4.3", Utf8, "y")]]), NameOf([[A("2.5.4.3", Utf8, "Y"), A("2.5.4.3", Utf8, "X")]]), 1),
            (NameOf([[A("2.5.4.3", Utf8, "x"), A("2.5.4.3", Utf8, "x")]]), NameOf([[A("2.5.4.3", Utf8, "x"), A("2.5.4.3", Utf8, "y")]]), 0),
            (NameOf([[Raw("2.5.4.5", [0x02, 0x01, 0x05])]]), NameOf([[Raw("2.5.4.5", [0x02, 0x01, 0x05])]]), 1),
            (NameOf([[Raw("2.5.4.5", [0x02, 0x01, 0x05])]]), NameOf([[Raw("2.5.4.5", [0x02, 0x01, 0x06])]]), 0),
            (Cn(Utf8, "a\uE000"), Cn(Utf8, "a\uE000"), 1),
            (Cn(Utf8, "A\uE000"), Cn(Utf8, "a\uE000"), 0),
            (NameOf([[A("2.5.4.6", Printable, "US")], [A("2.5.4.3", Utf8, "x")]]), NameOf([[A("2.5.4.3", Utf8, "x")], [A("2.5.4.6", Printable, "US")]]), 0),
            (NameOf([[A("2.5.4.6", Printable, "US")]]), NameOf([[A("2.5.4.6", Printable, "US")], [A("2.5.4.3", Utf8, "x")]]), 0),
            (NameOf([]), NameOf([]), 1),
            (NameOf([]), Cn(Utf8, "x"), 0),
            (Cn(Utf8, "\u0301U"), Cn(Bmp, "\u0301u"), 1),            // a value starting with a mark (the fuzzer's finding)
            (Cn(Utf8, "\u0301u"), Cn(Utf8, " \u0301u "), 0),
        ];
        foreach ((byte[] a, byte[] b, int expected) in cases)
        {
            Assert.Equal(expected, NameEqual(a, b));
            Assert.Equal(expected, NameEqual(b, a));
            Assert.Equal(expected == 1, Canonical(a).SequenceEqual(Canonical(b)));
        }

        // Every standard attribute type 4.1.2.4 has implementations receive (country, organization,
        // organizational unit, dnQualifier, state, common name, serial number; locality, title,
        // surname, given name, initials, pseudonym, generation qualifier; domainComponent), each
        // written again in another case and string type: still the same name.
        string[] types = ["2.5.4.6", "2.5.4.10", "2.5.4.11", "2.5.4.46", "2.5.4.8", "2.5.4.3", "2.5.4.5", "2.5.4.7", "2.5.4.12",
            "2.5.4.4", "2.5.4.42", "2.5.4.43", "2.5.4.65", "2.5.4.44"];
        byte[] issued = NameOf([.. types.Select(t => (Attribute[])[A(t, Printable, "Value " + t)]), [A(DomainComponent, Ia5, "Example")]]);
        byte[] again = NameOf([.. types.Select(t => (Attribute[])[A(t, Utf8, "VALUE  " + t.ToUpperInvariant())]), [A(DomainComponent, Ia5, "EXAMPLE")]]);
        Assert.Equal(1, NameEqual(issued, again));
    }

    /// <summary>
    /// 3,000 random names against a near copy each - every value re-encoded in another string
    /// type, its case or spaces changed, composed or decomposed, a multi-valued RDN's attributes
    /// re-sorted, an RDN dropped, a character changed - compared by the library and by a model of
    /// RFC 5280 7.1's relation built on the oracle's preparation of every value; both directions,
    /// and the canonical forms equal exactly when the model says the names match.
    /// </summary>
    [Fact]
    [Requirement("RFC5280-7.1-p2#1", "RFC5280-7.1-p3", "RFC5280-4.1.2.4-p18")]
    public void MatchesRandomNamesAsTheModel()
    {
        Platform.RequireLinuxX64();
        var random = new Random(5280);
        var pairs = new List<(Attribute[][] A, Attribute[][] B)>();
        for (int i = 0; i < 3_000; i++)
        {
            Attribute[][] a = RandomName(random);
            pairs.Add((a, Mutate(random, a)));
        }

        // Every string value through the oracle, once.
        var values = pairs.SelectMany(p => p.A.Concat(p.B)).SelectMany(r => r).Where(x => x.Tag < 31 && Types.Contains(x.Tag))
            .Select(x => (x.Tag, x.Content)).DistinctBy(x => (x.Tag, Convert.ToHexString(x.Content))).ToList();
        IReadOnlyList<byte[]?> prepared = LdapPrepOracle.Prepare(values);
        var oracle = new Dictionary<(uint, string), byte[]?>();
        for (int i = 0; i < values.Count; i++)
        {
            oracle[(values[i].Tag, Convert.ToHexString(values[i].Content))] = prepared[i];
        }

        int matches = 0;
        foreach ((Attribute[][] a, Attribute[][] b) in pairs)
        {
            bool expected = ModelEqual(a, b, oracle);
            byte[] da = NameOf(a), db = NameOf(b);
            Assert.Equal(expected ? 1 : 0, NameEqual(da, db));
            Assert.Equal(expected ? 1 : 0, NameEqual(db, da));
            Assert.Equal(expected, Canonical(da).SequenceEqual(Canonical(db)));
            matches += expected ? 1 : 0;
        }

        Assert.InRange(matches, 300, 2_700);                        // both answers well represented
    }

    /// <summary>
    /// The canonical form: a DER Name itself (httpasm_name_equal reads it), the same name as the
    /// original by httpasm_name_equal, its own canonical form (idempotent), and written into every
    /// capacity short of it -2 with nothing written past it; on random names, and first on one
    /// holding every kind of value (a domainComponent's lowered octets written in the writer's own
    /// buffer among them, so its every capacity is met).
    /// </summary>
    [Fact]
    public void CanonicalFormsAreNamesOfTheSameName()
    {
        Platform.RequireLinuxX64();
        var random = new Random(7101);
        Attribute[][] every = [[A(DomainComponent, Ia5, "Example")], [A("2.5.4.3", Utf8, "Caf\u00E9  X"), Raw("2.5.4.5", [0x02, 0x01, 0x07])],
            [A(DomainComponent, Utf8, "Odd")]];
        for (int i = -1; i < 1_000; i++)
        {
            byte[] name = NameOf(i < 0 ? every : RandomName(random));
            byte[] canonical = Canonical(name);
            Assert.Equal(1, NameEqual(name, canonical));
            Assert.Equal(canonical, Canonical(canonical));
            if (i % 50 == 0 || i < 0)
            {
                for (int capacity = 0; capacity < canonical.Length; capacity++)
                {
                    byte[] area = new byte[capacity + 128];
                    area.AsSpan().Fill(0xA5);
                    fixed (byte* a = area)
                    fixed (byte* n = name)
                    {
                        Assert.Equal(-2, Native.NameCanonical(a + 64, (nuint)capacity, n, (nuint)name.Length));
                    }

                    Assert.True(area.AsSpan(0, 64).IndexOfAnyExcept((byte)0xA5) < 0 && area.AsSpan(64 + capacity).IndexOfAnyExcept((byte)0xA5) < 0);
                }
            }
        }
    }

    /// <summary>
    /// Certificates .NET makes: a leaf's issuer (httpasm_certificate_read's) matches its CA's
    /// subject - and still matches when the CA's subject is written again with its strings in
    /// another type and case (as a CA that re-encoded its name would issue): names chain as RFC
    /// 5280 4.1.2.4 has certificate users chain them. A third name does not match.
    /// </summary>
    [Fact]
    [Requirement("RFC5280-4.1.2.4-p18")]
    public void ChainsCertificatesDotNetMakes()
    {
        Platform.RequireLinuxX64();
        using ECDsa caKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using ECDsa leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] caName = NameOf([[A("2.5.4.6", Printable, "IL")], [A("2.5.4.10", Utf8, "HttpAsm Test")], [A("2.5.4.3", Utf8, "Names Root CA")]]);
        var caRequest = new CertificateRequest(new X500DistinguishedName(caName), caKey, HashAlgorithmName.SHA256);
        caRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        using X509Certificate2 ca = caRequest.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
        var leafRequest = new CertificateRequest("CN=leaf.example", leafKey, HashAlgorithmName.SHA256);
        using X509Certificate2 leaf = leafRequest.Create(ca, DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(10), [1, 2, 3]);
        (byte[] leafIssuer, _) = IssuerAndSubject(leaf.RawData);
        (_, byte[] caSubject) = IssuerAndSubject(ca.RawData);
        Assert.Equal(1, NameEqual(leafIssuer, caSubject));
        byte[] reencoded = NameOf([[A("2.5.4.6", Utf8, "il")], [A("2.5.4.10", Bmp, "HTTPASM  TEST")], [A("2.5.4.3", Printable, "names root ca")]]);
        Assert.Equal(1, NameEqual(leafIssuer, reencoded));
        Assert.Equal(0, NameEqual(leafIssuer, NameOf([[A("2.5.4.3", Utf8, "leaf.example")]])));
    }

    /// <summary>
    /// What is not a Name is refused (-1) by both functions, either argument: not a SEQUENCE,
    /// octets after it, an empty SET, a SET OF out of DER's order, an attribute that is no
    /// SEQUENCE, a type that is no OBJECT IDENTIFIER, an attribute without a value or with two,
    /// BER's indefinite length, a length in more octets than DER's.
    /// </summary>
    [Fact]
    public void RefusesWhatIsNotAName()
    {
        Platform.RequireLinuxX64();
        byte[] good = NameOf([[A("2.5.4.3", Utf8, "x")]]);
        byte[][] bad =
        [
            [0x31, 0x00], [.. good, 0x00], [0x30, 0x02, 0x31, 0x00],
            [0x30, 0x12, 0x31, 0x10, 0x30, 0x06, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0C, 0x01, 0x79, 0x30, 0x06, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0C, 0x01, 0x78],
            [0x30, 0x04, 0x31, 0x02, 0x04, 0x00], [0x30, 0x09, 0x31, 0x07, 0x30, 0x05, 0x02, 0x01, 0x01, 0x0C, 0x00],
            [0x30, 0x09, 0x31, 0x07, 0x30, 0x05, 0x06, 0x03, 0x55, 0x04, 0x03],
            [0x30, 0x0B, 0x31, 0x09, 0x30, 0x07, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0C, 0x00, 0x0C, 0x00],
            [0x30, 0x80, 0x31, 0x07, 0x30, 0x05, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0C, 0x00, 0x00, 0x00],
            [0x30, 0x81, 0x09, 0x31, 0x07, 0x30, 0x05, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0C, 0x00], [],
        ];
        foreach (byte[] b in bad)
        {
            Assert.Equal(-1, NameEqual(b, good));
            Assert.Equal(-1, NameEqual(good, b));
            fixed (byte* p = b)
            {
                byte[] output = new byte[4096];
                fixed (byte* o = output)
                {
                    Assert.Equal(-1, Native.NameCanonical(o, 4096, p, (nuint)b.Length));
                }
            }
        }
    }

    /// <summary>
    /// The documented bounds of the name functions: 64 RDNs and 64 attributes to an RDN take a
    /// canonical form, 65 do not (-2), while httpasm_name_equal still compares them (an RDN of more
    /// than 64 attributes by its octets); a value whose preparation exceeds HTTPASM_NAME_VALUE_MAX
    /// octets compares by its octets in both functions (equal octets match, case does not).
    /// </summary>
    [Fact]
    public void HoldsTheNamesBounds()
    {
        Platform.RequireLinuxX64();
        Attribute[][] Rdns(int n, string text) => [.. Enumerable.Range(0, n).Select(i => (Attribute[])[A("2.5.4.3", Utf8, text + i)])];
        byte[] rdns64 = NameOf(Rdns(64, "x")), rdns65 = NameOf(Rdns(65, "x"));
        Assert.True(Canonical(rdns64).Length > 0);
        Assert.Equal(-2, CanonicalResult(rdns65));
        Assert.Equal(1, NameEqual(rdns65, NameOf(Rdns(65, "X"))));
        Attribute[] Wide(int n, string text) => [.. Enumerable.Range(0, n).Select(i => A("2.5.4.3", Utf8, text + i))];
        Assert.True(Canonical(NameOf([Wide(64, "y")])).Length > 0);
        Assert.Equal(-2, CanonicalResult(NameOf([Wide(65, "y")])));
        Assert.Equal(1, NameEqual(NameOf([Wide(65, "y")]), NameOf([Wide(65, "y")])));
        Assert.Equal(0, NameEqual(NameOf([Wide(65, "y")]), NameOf([Wide(65, "Y")])));
        Assert.Equal(0, NameEqual(NameOf([Wide(65, "y")]), NameOf([Wide(65, "yy")])));       // octets of another length
        Assert.Equal(1, NameEqual(NameOf([Wide(65, "y"), [A("2.5.4.3", Utf8, "a")]]),        // the same wide RDN, then
            NameOf([Wide(65, "y"), [A("2.5.4.3", Utf8, "A")]])));                            // names apart by case
        Assert.Equal(1, NameEqual(NameOf([Wide(64, "y")]), NameOf([Wide(64, "Y")])));
        string longer = new('a', 5000);
        Assert.Equal(1, NameEqual(NameOf([[A("2.5.4.3", Utf8, longer)]]), NameOf([[A("2.5.4.3", Utf8, longer)]])));
        Assert.Equal(0, NameEqual(NameOf([[A("2.5.4.3", Utf8, longer)]]), NameOf([[A("2.5.4.3", Utf8, longer.ToUpperInvariant())]])));
        Assert.NotEqual(Canonical(NameOf([[A("2.5.4.3", Utf8, longer)]])), Canonical(NameOf([[A("2.5.4.3", Utf8, longer.ToUpperInvariant())]])));
    }

    // ---- the library -----------------------------------------------------------------------

    /// <summary>Room for whatever a call writes, whatever the one before left in it: a mebibyte for each of a quarter of a million calls was 25 GB. (A class's tests run one after the other.)</summary>
    private static readonly byte[] Room = new byte[1 << 20];

    /// <summary>httpasm_x500_prepare into a buffer of capacity octets.</summary>
    /// <param name="type">The value's string type.</param>
    /// <param name="value">Its contents octets.</param>
    /// <param name="capacity">The output's size.</param>
    /// <returns>The result and the output's octets (empty unless the result is a length).</returns>
    private static (long Result, byte[] Output) Prepare(uint type, byte[] value, int capacity = 1 << 16)
    {
        byte[] output = capacity <= Room.Length ? Room : new byte[capacity];
        long n;
        fixed (byte* o = output)
        fixed (byte* v = value)
        {
            n = Native.X500Prepare(o, (nuint)capacity, type, v, (nuint)value.Length);
        }

        return (n, n >= 0 ? output.AsSpan(0, (int)n).ToArray() : []);
    }

    /// <summary>httpasm_name_equal of two encodings.</summary>
    /// <param name="a">One name's DER.</param>
    /// <param name="b">The other's.</param>
    /// <returns>Its answer.</returns>
    private static int NameEqual(byte[] a, byte[] b)
    {
        fixed (byte* pa = a)
        fixed (byte* pb = b)
        {
            return Native.NameEqual(pa, (nuint)a.Length, pb, (nuint)b.Length);
        }
    }

    /// <summary>httpasm_name_canonical's result alone (in a 1 MiB buffer).</summary>
    /// <param name="name">The name's DER.</param>
    /// <returns>The octets written, or -1 or -2.</returns>
    private static long CanonicalResult(byte[] name)
    {
        fixed (byte* o = Room)
        fixed (byte* n = name)
        {
            return Native.NameCanonical(o, (nuint)Room.Length, n, (nuint)name.Length);
        }
    }

    /// <summary>A name's canonical form, which must be written.</summary>
    /// <param name="name">The name's DER.</param>
    /// <returns>The canonical form.</returns>
    private static byte[] Canonical(byte[] name)
    {
        long n;
        fixed (byte* o = Room)
        fixed (byte* p = name)
        {
            n = Native.NameCanonical(o, (nuint)Room.Length, p, (nuint)name.Length);
        }

        Assert.True(n > 0, $"httpasm_name_canonical: {n}");
        return Room.AsSpan(0, (int)n).ToArray();
    }

    /// <summary>A certificate's issuer and subject encodings, by httpasm_certificate_read.</summary>
    /// <param name="der">The certificate.</param>
    /// <returns>The two Names' DER.</returns>
    private static (byte[] Issuer, byte[] Subject) IssuerAndSubject(byte[] der)
    {
        Certificate c;
        fixed (byte* d = der)
        {
            Assert.Equal(0, Native.CertificateRead(&c, d, (nuint)der.Length));
            return (new ReadOnlySpan<byte>(c.Issuer, (int)c.IssuerLength).ToArray(), new ReadOnlySpan<byte>(c.Subject, (int)c.SubjectLength).ToArray());
        }
    }

    /// <summary>Holds each request's answer from the library and the oracle to be the same.</summary>
    /// <param name="requests">The (type, contents) values.</param>
    private static void AgreesWithTheOracle(List<(uint Type, byte[] Value)> requests)
    {
        IReadOnlyList<byte[]?> expected = LdapPrepOracle.Prepare(requests);
        int disagreements = 0;
        var report = new StringBuilder();
        for (int i = 0; i < requests.Count; i++)
        {
            (long n, byte[] output) = Prepare(requests[i].Type, requests[i].Value);
            bool same = expected[i] is null ? n == -1 : n >= 0 && output.AsSpan().SequenceEqual(expected[i]);
            if (!same && ++disagreements <= 12)
            {
                report.Append($"\n  type {requests[i].Type} {Convert.ToHexString(requests[i].Value)}: ours {(n >= 0 ? Convert.ToHexString(output) : n.ToString())}, the oracle's {(expected[i] is null ? "undefined" : Convert.ToHexString(expected[i]!))}");
            }
        }

        Assert.True(disagreements == 0, $"{disagreements} of {requests.Count} values prepared otherwise:{report}");
    }

    // ---- names and values --------------------------------------------------------------------

    /// <summary>One AttributeTypeAndValue: its type's OID, and its value's tag (a universal number
    /// below 31, primitive) and contents - or, for a value of another type, its whole encoding.</summary>
    /// <param name="Oid">The attribute type.</param>
    /// <param name="Tag">The value's universal tag number (0 for <paramref name="Encoded"/>).</param>
    /// <param name="Content">The value's contents octets.</param>
    /// <param name="Encoded">The value's whole encoding, for values of other types (or null).</param>
    private sealed record Attribute(string Oid, uint Tag, byte[] Content, byte[]? Encoded = null)
    {
        /// <summary>The value's whole DER encoding.</summary>
        public byte[] Value => Encoded ?? Tlv(Tag, Content);
    }

    /// <summary>A string attribute: its text encoded in the given type (which must represent it).</summary>
    /// <param name="oid">The type.</param>
    /// <param name="tag">The string type.</param>
    /// <param name="text">The text.</param>
    /// <returns>The attribute.</returns>
    /// <exception cref="ArgumentException">The type cannot hold the text (a test's mistake).</exception>
    private static Attribute A(string oid, uint tag, string text) =>
        new(oid, tag, Encode(tag, [.. text.EnumerateRunes().Select(r => r.Value)]) ?? throw new ArgumentException($"{text} is not a value of type {tag}"));

    /// <summary>An attribute whose value is a whole encoding of another type (an INTEGER, ...).</summary>
    /// <param name="oid">The type.</param>
    /// <param name="encoded">The value's DER.</param>
    /// <returns>The attribute.</returns>
    private static Attribute Raw(string oid, byte[] encoded) => new(oid, 0, [], encoded);

    /// <summary>A Name's DER: RDNs in order, each a SET OF its attributes in DER's order (AsnWriter sorts).</summary>
    /// <param name="rdns">The RDNs.</param>
    /// <returns>The encoding.</returns>
    private static byte[] NameOf(Attribute[][] rdns)
    {
        var w = new AsnWriter(AsnEncodingRules.DER);
        w.PushSequence();
        foreach (Attribute[] rdn in rdns)
        {
            w.PushSetOf();
            foreach (Attribute a in rdn)
            {
                w.PushSequence();
                w.WriteObjectIdentifier(a.Oid);
                w.WriteEncodedValue(a.Value);
                w.PopSequence();
            }

            w.PopSetOf();
        }

        w.PopSequence();
        return w.Encode();
    }

    /// <summary>A primitive universal element: tag, DER's length, contents.</summary>
    /// <param name="tag">The universal tag number (below 31).</param>
    /// <param name="content">The contents.</param>
    /// <returns>The encoding.</returns>
    private static byte[] Tlv(uint tag, byte[] content)
    {
        int n = content.Length;
        byte[] length = n < 128 ? [(byte)n] : n < 256 ? [0x81, (byte)n] : n < 65536 ? [0x82, (byte)(n >> 8), (byte)n] : [0x83, (byte)(n >> 16), (byte)(n >> 8), (byte)n];
        return [(byte)tag, .. length, .. content];
    }

    /// <summary>Code points as a value of a string type, or null when the type cannot hold them
    /// (PrintableString's set, ASCII, ISO 8859-1, the BMP; a surrogate in UTF-8).</summary>
    /// <param name="type">The string type.</param>
    /// <param name="cps">The code points.</param>
    /// <returns>The contents octets, or null.</returns>
    /// <exception cref="ArgumentOutOfRangeException">The type is none of the six.</exception>
    private static byte[]? Encode(uint type, IReadOnlyList<int> cps)
    {
        switch (type)
        {
            case Utf8:
                return cps.Any(c => c is >= 0xD800 and <= 0xDFFF) ? null : Encoding.UTF8.GetBytes(string.Concat(cps.Select(char.ConvertFromUtf32)));
            case Printable:
                return cps.All(c => c < 128 && PrintableCharacters.Contains((char)c)) ? [.. cps.Select(c => (byte)c)] : null;
            case Ia5:
                return cps.All(c => c < 128) ? [.. cps.Select(c => (byte)c)] : null;
            case T61:
                return cps.All(c => c < 256) ? [.. cps.Select(c => (byte)c)] : null;
            case Bmp:
                return cps.All(c => c < 0x10000) ? [.. cps.SelectMany(c => new[] { (byte)(c >> 8), (byte)c })] : null;
            case Universal:
                return [.. cps.SelectMany(c => new[] { (byte)(c >> 24), (byte)(c >> 16), (byte)(c >> 8), (byte)c })];
            default:
                throw new ArgumentOutOfRangeException(nameof(type));
        }
    }

    /// <summary>The ranges random code points come from, each with a weight: each exercises one of the
    /// preparation's rules (see <see cref="PreparesRandomValuesAsTheOracle"/>).</summary>
    private static readonly (int First, int Last, int Weight)[] Ranges =
    [
        (0x20, 0x7E, 30), (0x00, 0x1F, 3), (0x7F, 0x9F, 2), (0xA0, 0xFF, 6), (0x100, 0x24F, 6), (0x300, 0x36F, 10),
        (0x370, 0x3FF, 4), (0x400, 0x4FF, 3), (0x1E00, 0x1FFF, 6), (0x1100, 0x11FF, 5), (0xAC00, 0xD7A3, 4),
        (0x3000, 0x30FF, 3), (0xFB00, 0xFB4F, 3), (0xFF00, 0xFFEF, 3), (0x2000, 0x206F, 5), (0x0BC6, 0x0BD7, 2),
        (0x0900, 0x097F, 3), (0xFE00, 0xFE0F, 1), (0xFDF0, 0xFDFF, 1), (0x1D15E, 0x1D1C0, 1), (0x1D400, 0x1D7FF, 2),
        (0x2F800, 0x2FA1D, 1), (0xE000, 0xE0FF, 1), (0xFFF0, 0xFFFF, 1), (0xE0000, 0xE007F, 1), (0x0340, 0x0345, 1),
        (0x0F70, 0x0F8F, 2), (0x0590, 0x06FF, 2), (0x10000, 0x2FFFF, 1),
    ];

    /// <summary>Random code points from <see cref="Ranges"/>.</summary>
    /// <param name="random">The generator.</param>
    /// <param name="count">How many.</param>
    /// <returns>The code points.</returns>
    private static int[] RandomCodePoints(Random random, int count)
    {
        int total = Ranges.Sum(r => r.Weight);
        var cps = new int[count];
        for (int i = 0; i < count; i++)
        {
            int pick = random.Next(total);
            (int first, int last, int weight) = Ranges.First(r => (pick -= r.Weight) < 0);
            cps[i] = random.Next(first, last + 1);
        }

        return cps;
    }

    /// <summary>The attribute types random names use: common DirectoryString ones, domainComponent,
    /// emailAddress (IA5String), and one the library does not know.</summary>
    private static readonly string[] NameTypes = ["2.5.4.3", "2.5.4.10", "2.5.4.11", "2.5.4.6", DomainComponent, "1.2.840.113549.1.9.1", "1.2.3.4.5"];

    /// <summary>The texts random values are drawn from: pieces that prepare alike in many spellings.</summary>
    private static readonly string[] Pieces = ["ab", "AB", "a b", "a  b", " ab", "ab ", "\uFB01", "fi", "\u00E9", "e\u0301", "E\u0301", "\uFF21", "a", "\u00DF", "ss", "\t", "\u00A0", "\u200B", "x\uE000", "\uAC00", "\u1100\u1161", "1", "-", "'",
        "\u00B4", " \u0301", "\u00A8x", "\u00B8"];                  // NFKC's SPACE + mark: a SPACE that is no space

    /// <summary>A random name: 0 to 4 RDNs of 1 to 3 attributes, string values of random pieces in a
    /// type that holds them, a few INTEGER values.</summary>
    /// <param name="random">The generator.</param>
    /// <returns>The name.</returns>
    private static Attribute[][] RandomName(Random random)
    {
        var rdns = new Attribute[random.Next(0, 5)][];
        for (int r = 0; r < rdns.Length; r++)
        {
            rdns[r] = new Attribute[random.Next(1, 4)];
            for (int i = 0; i < rdns[r].Length; i++)
            {
                string oid = NameTypes[random.Next(NameTypes.Length)];
                if (random.Next(20) == 0)
                {
                    rdns[r][i] = Raw(oid, [0x02, 0x01, (byte)random.Next(0, 3)]);
                    continue;
                }

                string text = string.Concat(Enumerable.Range(0, random.Next(0, 4)).Select(_ => Pieces[random.Next(Pieces.Length)]));
                rdns[r][i] = RandomlyTyped(random, oid, text);
            }
        }

        return rdns;
    }

    /// <summary>A string attribute in a random type that can hold the text (UniversalString can).</summary>
    /// <param name="random">The generator.</param>
    /// <param name="oid">The type.</param>
    /// <param name="text">The text.</param>
    /// <returns>The attribute.</returns>
    private static Attribute RandomlyTyped(Random random, string oid, string text)
    {
        int[] cps = [.. text.EnumerateRunes().Select(r => r.Value)];
        for (int attempt = 0; ; attempt++)
        {
            uint tag = attempt < 8 ? Types[random.Next(Types.Length)] : Universal;
            if (Encode(tag, cps) is byte[] content)
            {
                return new Attribute(oid, tag, content);
            }
        }
    }

    /// <summary>A near copy of a name: each value maybe re-typed, re-cased, re-spaced, composed or
    /// decomposed; maybe an RDN dropped or a character changed.</summary>
    /// <param name="random">The generator.</param>
    /// <param name="name">The name.</param>
    /// <returns>The copy.</returns>
    private static Attribute[][] Mutate(Random random, Attribute[][] name)
    {
        var copy = name.Select(rdn => rdn.Select(a =>
        {
            if (a.Encoded is not null || random.Next(3) == 0)
            {
                return a;
            }

            string text = Decode(a);
            text = random.Next(6) switch
            {
                0 => text.ToUpperInvariant(),
                1 => text.ToLowerInvariant(),
                2 => " " + text.Replace(" ", "  ") + " ",
                3 => text.Normalize(NormalizationForm.FormD),
                4 => text.Normalize(NormalizationForm.FormKC),
                _ => text,
            };
            return RandomlyTyped(random, a.Oid, text);
        }).ToArray()).ToList();
        int change = random.Next(10);
        if (change == 0 && copy.Count > 0)
        {
            copy.RemoveAt(random.Next(copy.Count));
        }
        else if (change == 1 && copy.Count > 0)
        {
            int r = random.Next(copy.Count);
            int i = random.Next(copy[r].Length);
            if (copy[r][i].Encoded is null)
            {
                copy[r][i] = RandomlyTyped(random, copy[r][i].Oid, Decode(copy[r][i]) + "z");
            }
        }

        return [.. copy];
    }

    /// <summary>A string attribute's text.</summary>
    /// <param name="a">The attribute.</param>
    /// <returns>Its code points as a string.</returns>
    private static string Decode(Attribute a) => a.Tag switch
    {
        Utf8 => Encoding.UTF8.GetString(a.Content),
        Bmp => string.Concat(Enumerable.Range(0, a.Content.Length / 2).Select(i => (char)(a.Content[2 * i] << 8 | a.Content[2 * i + 1]))),
        Universal => string.Concat(Enumerable.Range(0, a.Content.Length / 4).Select(i => char.ConvertFromUtf32(a.Content[4 * i] << 24 | a.Content[4 * i + 1] << 16 | a.Content[4 * i + 2] << 8 | a.Content[4 * i + 3]))),
        _ => Encoding.Latin1.GetString(a.Content),
    };

    /// <summary>RFC 5280 7.1's relation, as the library documents it, on the oracle's preparations:
    /// the same RDN count; RDN by RDN the same attribute count, matched as sets (greedily: matching is
    /// an equivalence); an attribute matching by the same type and the same value octets, or (domain
    /// component) two IA5Strings equal ignoring ASCII case, or two prepared types whose preparations
    /// are defined, within HTTPASM_NAME_VALUE_MAX octets, and equal.</summary>
    /// <param name="a">One name.</param>
    /// <param name="b">The other.</param>
    /// <param name="oracle">Each string value's preparation (null: Undefined).</param>
    /// <returns>Whether they match.</returns>
    private static bool ModelEqual(Attribute[][] a, Attribute[][] b, Dictionary<(uint, string), byte[]?> oracle)
    {
        if (a.Length != b.Length)
        {
            return false;
        }

        for (int r = 0; r < a.Length; r++)
        {
            if (a[r].Length != b[r].Length)
            {
                return false;
            }

            bool[] used = new bool[b[r].Length];
            foreach (Attribute x in a[r])
            {
                int found = -1;
                for (int k = 0; k < b[r].Length; k++)
                {
                    if (!used[k] && AttributeEqual(x, b[r][k], oracle))
                    {
                        found = k;
                        break;
                    }
                }

                if (found < 0)
                {
                    return false;
                }

                used[found] = true;
            }
        }

        return true;
    }

    /// <summary>One attribute pair under the model (see <see cref="ModelEqual"/>).</summary>
    /// <param name="x">One attribute.</param>
    /// <param name="y">The other.</param>
    /// <param name="oracle">The preparations.</param>
    /// <returns>Whether they match.</returns>
    private static bool AttributeEqual(Attribute x, Attribute y, Dictionary<(uint, string), byte[]?> oracle)
    {
        if (x.Oid != y.Oid)
        {
            return false;
        }

        if (x.Value.AsSpan().SequenceEqual(y.Value))
        {
            return true;
        }

        if (x.Oid == DomainComponent)
        {
            return x.Encoded is null && y.Encoded is null && x.Tag == Ia5 && y.Tag == Ia5
                && Encoding.ASCII.GetString(x.Content).Equals(Encoding.ASCII.GetString(y.Content), StringComparison.OrdinalIgnoreCase);
        }

        if (x.Encoded is not null || y.Encoded is not null)
        {
            return false;
        }

        byte[]? px = oracle[(x.Tag, Convert.ToHexString(x.Content))], py = oracle[(y.Tag, Convert.ToHexString(y.Content))];
        return px is not null && py is not null && px.Length <= 4096 && py.Length <= 4096 && px.AsSpan().SequenceEqual(py);
    }
}

/// <summary>tests/oracles/ldapprep.py, RFC 4518 in Python, run once over a batch of requests.</summary>
internal static class LdapPrepOracle
{
    /// <summary>Each value's preparation by the oracle.</summary>
    /// <param name="requests">The (string type, contents) values.</param>
    /// <returns>Each one's prepared UTF-8, or null for Undefined.</returns>
    /// <exception cref="Xunit.Sdk.FailException">python3 could not run the oracle, or it answered other than
    /// once per request.</exception>
    /// <exception cref="InvalidDataException">An answer line is neither "ok &lt;hex&gt;" nor "undefined".</exception>
    public static IReadOnlyList<byte[]?> Prepare(IReadOnlyList<(uint Type, byte[] Value)> requests)
    {
        string script = Path.Combine(AppContext.BaseDirectory, "oracles", "ldapprep.py");
        string rfc3454 = Path.Combine(AppContext.BaseDirectory, "specs", "rfc", "rfc3454.txt");   // its table B.2
        // The Linux interpreter by its path: a WSL login shell (tests/run-linux.sh's bash -l) can
        // put Windows' python3.exe ahead of it through interop, which cannot open a Linux path
        // (the coverage gate's runs failed so). HTTPASM_PYTHON names another one.
        string python = Environment.GetEnvironmentVariable("HTTPASM_PYTHON") is { Length: > 0 } chosen ? chosen
            : File.Exists("/usr/bin/python3") ? "/usr/bin/python3" : "python3";
        var start = new ProcessStartInfo(python, $"-I \"{script}\" \"{rfc3454}\"")
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            StandardInputEncoding = new UTF8Encoding(false),         // no BOM before the first request
        };
        Process? p = null;
        try
        {
            p = Process.Start(start);
        }
        catch (System.ComponentModel.Win32Exception e)
        {
            Assert.Fail($"python3 is needed for the RFC 4518 oracle (tests/oracles/ldapprep.py): {e.Message}");
        }

        using Process process = p!;
        // Written from another task while this one reads: neither pipe can fill and stall the other.
        // A pipe the oracle stopped reading (it exited) fails the write: kept as the writer's
        // outcome, so the report below can say why with the oracle's own stderr and exit status
        // rather than a bare broken pipe.
        Task<Exception?> writer = Task.Run(() =>
        {
            try
            {
                var line = new StringBuilder();
                foreach ((uint type, byte[] value) in requests)
                {
                    line.Clear().Append(type).Append(' ').Append(Convert.ToHexString(value)).Append('\n');
                    process.StandardInput.Write(line);
                }

                process.StandardInput.Close();
                return null;
            }
            catch (IOException e)
            {
                return (Exception?)e;
            }
        });
        Task<string> error = process.StandardError.ReadToEndAsync();
        var answers = new List<byte[]?>(requests.Count);
        while (process.StandardOutput.ReadLine() is string answer)
        {
            answers.Add(answer == "undefined" ? null
                : answer.StartsWith("ok ", StringComparison.Ordinal) ? Convert.FromHexString(answer.AsSpan(3))
                : throw new InvalidDataException($"the oracle answered \"{answer}\""));
        }

        Exception? written = writer.Result;
        process.WaitForExit();
        Assert.True(answers.Count == requests.Count && written is null,
            $"the oracle answered {answers.Count} of {requests.Count} requests (exit status {process.ExitCode}; writing: {written?.Message ?? "done"}): {error.Result}");
        return answers;
    }
}
