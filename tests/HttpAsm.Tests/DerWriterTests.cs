using System.Formats.Asn1;
using System.Numerics;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// DER's writer (asn1/der.asm, M3 step 3): every typed element and every structure held to .NET's
/// AsnWriter under DER (System.Formats.Asn1, an independent writer), octet for octet - random
/// INTEGERs, OIDs, strings, times, octet and bit strings, lengths across every form boundary,
/// high tag numbers, and random trees of SEQUENCEs, SET OFs (sorted) and explicit and implicit
/// tags; RFC 5280's choice of time type at its edges; X.690 11.6's order for SET OF against a
/// C# comparison; and the refusals - DER's rules the read-back enforces (an INTEGER not minimal,
/// a BOOLEAN not 0xFF, nonzero unused bits, a string's foreign characters), arguments out of
/// range, every capacity too small (nothing written outside the buffer) - each leaving the
/// writer failed for good.
/// </summary>
public sealed unsafe class DerWriterTests
{
    /// <summary>A step of a writer test, given the writer.</summary>
    /// <param name="w">The writer.</param>
    private delegate void Build(DerWriter* w);

    /// <summary>The struct's size (id 46, 32 octets). The size table's end moved on with step 4b's
    /// structs (ids 47 to 52): <see cref="CertificateExtensionsTests.StructuresMatchTheLibrary"/>
    /// checks it now.</summary>
    [Fact]
    public void StructureMatchesTheLibrary()
    {
        Platform.RequireLinuxX64();
        Assert.Equal((uint)Unsafe.SizeOf<DerWriter>(), Native.StructSize(46));
        Assert.Equal(32u, Native.StructSize(46));
        Assert.Equal(320u, Native.StructSize(47));                  // the next id: step 4b's first struct
    }

    /// <summary>
    /// INTEGERs from magnitudes (httpasm_der_integer) - random big-endian octets of 0 to 70, many
    /// with leading zeros and with the top bit set - and from 64-bit values (httpasm_der_int64:
    /// the edges of every octet count, signed) equal .NET's WriteInteger of the same value: the
    /// fewest octets of two's complement (X.690 8.3.2).
    /// </summary>
    [Fact]
    public void WritesIntegersAsDotNetDoes()
    {
        Platform.RequireLinuxX64();
        var random = new Random(6901);
        for (int i = 0; i < 400; i++)
        {
            byte[] magnitude = new byte[random.Next(0, 71)];
            random.NextBytes(magnitude);
            if (magnitude.Length > 0 && i % 3 == 0)
            {
                magnitude.AsSpan(0, random.Next(0, magnitude.Length + 1)).Clear();     // leading zeros
            }

            var value = new BigInteger(magnitude, isUnsigned: true, isBigEndian: true);
            Assert.Equal(DotNet(w => w.WriteInteger(value)), Ours(w =>
            {
                fixed (byte* m = magnitude)
                {
                    Native.DerInteger(w, m, (nuint)magnitude.Length);
                }
            }));
        }

        var values = new List<long> { 0, 1, -1, long.MinValue, long.MaxValue };
        for (int bits = 7; bits < 63; bits += 8)
        {
            values.AddRange([(1L << bits) - 1, 1L << bits, -(1L << bits), -(1L << bits) - 1]);
        }

        for (int i = 0; i < 300; i++)
        {
            values.Add(random.NextInt64(long.MinValue, long.MaxValue) >> random.Next(0, 63));
        }

        foreach (long v in values)
        {
            Assert.Equal(DotNet(w => w.WriteInteger(v)), Ours(w => Native.DerInt64(w, v)));
        }
    }

    /// <summary>
    /// The simple types: BOOLEAN (TRUE is 0xFF, X.690 11.1; any nonzero int is TRUE), NULL, and
    /// OCTET STRINGs of every length across the length's forms (0, 1, 127, 128, 255, 256, 65,535,
    /// 65,536, 70,000 octets: the short form and one, two and three long octets), as .NET writes
    /// them.
    /// </summary>
    [Fact]
    public void WritesSimpleTypesAsDotNetDoes()
    {
        Platform.RequireLinuxX64();
        Assert.Equal(DotNet(w => w.WriteBoolean(true)), Ours(w => Native.DerBoolean(w, 1)));
        Assert.Equal(DotNet(w => w.WriteBoolean(true)), Ours(w => Native.DerBoolean(w, -7)));
        Assert.Equal(DotNet(w => w.WriteBoolean(false)), Ours(w => Native.DerBoolean(w, 0)));
        Assert.Equal(DotNet(w => w.WriteNull()), Ours(w => Native.DerNull(w)));
        foreach (int length in new[] { 0, 1, 127, 128, 255, 256, 65_535, 65_536, 70_000 })
        {
            byte[] octets = RandomNumberGenerator.GetBytes(length);
            Assert.Equal(DotNet(w => w.WriteOctetString(octets)), Ours(w =>
            {
                fixed (byte* o = octets)
                {
                    Native.DerOctetString(w, o, (nuint)length);
                }
            }));
        }
    }

    /// <summary>
    /// BIT STRINGs of 0 to 40 octets with 0 to 7 unused bits (zeroed, as DER has them, 11.2.1) as
    /// .NET writes them; nonzero unused bits, more than 7, and unused bits in an empty string are
    /// refused.
    /// </summary>
    [Fact]
    public void WritesBitStringsAsDotNetDoes()
    {
        Platform.RequireLinuxX64();
        var random = new Random(6902);
        for (int i = 0; i < 300; i++)
        {
            byte[] bits = new byte[random.Next(0, 41)];
            random.NextBytes(bits);
            int unused = bits.Length == 0 ? 0 : random.Next(0, 8);
            if (bits.Length > 0)
            {
                bits[^1] &= (byte)(0xFF << unused);
            }

            Assert.Equal(DotNet(w => w.WriteBitString(bits, unused)), Ours(w =>
            {
                fixed (byte* b = bits)
                {
                    Native.DerBitString(w, b, (nuint)bits.Length, (uint)unused);
                }
            }));
        }

        byte[] one = [0x81];
        Refused(w => { fixed (byte* b = one) { Native.DerBitString(w, b, 1, 1); } });      // a nonzero unused bit
        Refused(w => { fixed (byte* b = one) { Native.DerBitString(w, b, 1, 8); } });      // more than 7
        Refused(w => Native.DerBitString(w, null, 0, 1));                                   // unused bits of nothing
    }

    /// <summary>
    /// OBJECT IDENTIFIERs from their arcs - random ones (first 0-2, second under 40 unless the
    /// first is 2, then 0 to 10 more of any 32-bit size), the real ones a certificate names, and
    /// 2.999 and 2.4294967295 (the combined first subidentifier past 32 bits) - as .NET writes
    /// them (X.690 8.19); arcs out of range are refused.
    /// </summary>
    [Fact]
    public void WritesObjectIdentifiersAsDotNetDoes()
    {
        Platform.RequireLinuxX64();
        var random = new Random(6903);
        List<uint[]> cases =
        [
            [2, 5, 4, 3], [1, 2, 840, 113549, 1, 1, 11], [2, 999], [2, 4294967295], [0, 39], [1, 0], [2, 16, 840, 1, 101, 3, 4, 2, 1],
        ];
        for (int i = 0; i < 300; i++)
        {
            uint first = (uint)random.Next(0, 3);
            uint second = first < 2 ? (uint)random.Next(0, 40) : (uint)random.NextInt64(0, uint.MaxValue + 1L);
            uint[] arcs = [first, second, .. Enumerable.Range(0, random.Next(0, 11)).Select(_ => (uint)random.NextInt64(0, 1L << random.Next(1, 33)))];
            cases.Add(arcs);
        }

        foreach (uint[] arcs in cases)
        {
            Assert.Equal(DotNet(w => w.WriteObjectIdentifier(string.Join('.', arcs))), Ours(w =>
            {
                fixed (uint* a = arcs)
                {
                    Native.DerOid(w, a, (nuint)arcs.Length);
                }
            }));
        }

        foreach (uint[] bad in new[] { new uint[] { 1 }, [], [3, 1], [0, 40], [1, 40] })
        {
            uint[] copy = bad.Length == 0 ? [0] : bad;
            Refused(w => { fixed (uint* a = copy) { Native.DerOid(w, a, (nuint)bad.Length); } });
        }
    }

    /// <summary>
    /// The restricted character strings .NET writes - UTF8String (random text of every plane),
    /// PrintableString, IA5String, NumericString, VisibleString, BMPString (UCS-2) - as it writes
    /// them; T61String, VideotexString, GraphicString, GeneralString and UniversalString by their
    /// encoding (tag, length, the octets as given). Characters outside a type's set are refused
    /// (X.680's sets as the reader checks them), and so is a type that is no string.
    /// </summary>
    [Fact]
    public void WritesStringsAsDotNetDoes()
    {
        Platform.RequireLinuxX64();
        var random = new Random(6904);
        string Text(string alphabet, int n) => new([.. Enumerable.Range(0, n).Select(_ => alphabet[random.Next(alphabet.Length)])]);
        string printable = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789 '()+,-./:=?";
        string visible = new([.. Enumerable.Range(0x20, 0x5F).Select(c => (char)c)]);
        for (int i = 0; i < 60; i++)
        {
            int n = random.Next(0, 200);
            var unicode = new StringBuilder();
            while (unicode.Length < n)
            {
                int cp = random.Next(4) switch { 0 => random.Next(0x20, 0x80), 1 => random.Next(0xA0, 0x800), 2 => random.Next(0x800, 0xD800), _ => random.Next(0x10000, 0x110000) };
                unicode.Append(char.ConvertFromUtf32(cp));
            }

            Check(UniversalTagNumber.UTF8String, unicode.ToString(), Encoding.UTF8.GetBytes(unicode.ToString()));
            Check(UniversalTagNumber.PrintableString, Text(printable, n), null);
            Check(UniversalTagNumber.IA5String, Text(new([.. Enumerable.Range(0, 128).Select(c => (char)c)]), n), null);
            Check(UniversalTagNumber.NumericString, Text("0123456789 ", n), null);
            Check(UniversalTagNumber.VisibleString, Text(visible, n), null);
            string bmp = new([.. Enumerable.Range(0, n).Select(_ => (char)random.Next(0x20, 0xD800))]);
            Check(UniversalTagNumber.BMPString, bmp, Encoding.BigEndianUnicode.GetBytes(bmp));
        }

        // the types .NET does not write: their encoding by hand
        foreach (uint type in new uint[] { 20, 21, 25, 27 })
        {
            byte[] text = Encoding.ASCII.GetBytes("Hello, World");
            Assert.Equal([(byte)type, (byte)text.Length, .. text], OursString(type, text));
        }

        byte[] ucs4 = [0, 0, 0, 0x41, 0, 1, 0xF6, 0x00];                // "A", U+1F600
        Assert.Equal([28, 8, .. ucs4], OursString(28, ucs4));

        // refused: a character outside the type's set, invalid UTF-8, a surrogate, a type that is no string
        foreach ((uint type, byte[] text) in new (uint, byte[])[]
                 {
                     (19, "a@b"u8.ToArray()), (18, "12a"u8.ToArray()), (22, [0x41, 0x80]), (26, [0x41, 0x7F]),
                     (12, [0xC0, 0x80]), (12, [0xED, 0xA0, 0x80]), (30, [0xD8, 0x00]), (2, [0x01]), (4, [0x01]), (31, [0x41]), (40, [0x41]),
                 })
        {
            Refused(w => { fixed (byte* t = text) { Native.DerString(w, type, t, (nuint)text.Length); } });
        }

        void Check(UniversalTagNumber type, string text, byte[]? octets)
        {
            octets ??= Encoding.ASCII.GetBytes(text);
            Assert.Equal(DotNet(w => w.WriteCharacterString(type, text)), OursString((uint)type, octets));
        }
    }

    /// <summary>
    /// Times: httpasm_der_time chooses as RFC 5280 4.1.2.5 does - UTCTime through 2049,
    /// GeneralizedTime from 2050 and before 1950 - and httpasm_der_generalized_time always writes
    /// GeneralizedTime; both as .NET writes them (YYMMDDHHMMSSZ, YYYYMMDDHHMMSSZ: X.690 11.7 and
    /// 11.8's DER forms) for 1,000 random instants of years 1-9999 and the edges: 1949-12-31T23:59:59,
    /// 1950-01-01, 2049-12-31T23:59:59, 2050-01-01, leap days, the epoch and before it, the last
    /// second of 9999. Year 0's first second is written by hand ("00000101000000Z"); a second
    /// before it or after 9999 is refused.
    /// </summary>
    [Fact]
    [Requirement("RFC5280-4.1.2.5-p2#1", "RFC5280-4.1.2.5-p2#2", "RFC5280-4.1.2.5.1-p2#1", "RFC5280-4.1.2.5.1-p2#2",
        "RFC5280-4.1.2.5.2-p2#1", "RFC5280-4.1.2.5.2-p2#2")]
    public void WritesTimesAsRfc5280Chooses()
    {
        Platform.RequireLinuxX64();
        var random = new Random(6905);
        var instants = new List<long>
        {
            -631152001, -631152000, 2524607999, 2524608000, 0, -1, 951782400, 951868799, -2203891200, 4107456000, 253402300799,
            DateTimeOffset.MinValue.ToUnixTimeSeconds(),
        };
        for (int i = 0; i < 1000; i++)
        {
            instants.Add(random.NextInt64(DateTimeOffset.MinValue.ToUnixTimeSeconds(), 253402300800));
        }

        foreach (long t in instants)
        {
            DateTimeOffset when = DateTimeOffset.FromUnixTimeSeconds(t);
            bool utc = when.Year is >= 1950 and <= 2049;
            Assert.Equal(DotNet(w => { if (utc) { w.WriteUtcTime(when); } else { w.WriteGeneralizedTime(when, omitFractionalSeconds: true); } }),
                Ours(w => Native.DerTime(w, t)));
            Assert.Equal(DotNet(w => w.WriteGeneralizedTime(when, omitFractionalSeconds: true)), Ours(w => Native.DerGeneralizedTime(w, t)));
        }

        Assert.Equal([24, 15, .. "00000101000000Z"u8], Ours(w => Native.DerTime(w, -62167219200)));
        Refused(w => Native.DerTime(w, -62167219201));
        Refused(w => Native.DerGeneralizedTime(w, 253402300800));
    }

    /// <summary>
    /// Tags of every size (httpasm_der_wrap): context-specific numbers 0 to 30 (the low form),
    /// 31, 127, 128, 16,383, 16,384, 2^21 and 2^28 - 1 (one to four subsequent octets, X.690
    /// 8.1.2.4), application and private classes, primitive and constructed, as .NET writes them;
    /// 2^28 (past what the reader takes) is refused.
    /// </summary>
    [Fact]
    public void WritesTagsOfEverySize()
    {
        Platform.RequireLinuxX64();
        byte[] content = "contents"u8.ToArray();
        foreach (int number in new[] { 0, 1, 30, 31, 127, 128, 16_383, 16_384, 1 << 21, (1 << 28) - 1 })
        {
            foreach ((TagClass cls, uint bits) in new[] { (TagClass.ContextSpecific, 0x80000000u), (TagClass.Application, 0x40000000u), (TagClass.Private, 0xC0000000u) })
            {
                var tag = new Asn1Tag(cls, number);
                Assert.Equal(DotNet(w => w.WriteOctetString(content, tag)), Ours(w =>
                {
                    nuint mark = Native.DerMark(w);
                    fixed (byte* c = content)
                    {
                        Native.DerRaw(w, c, (nuint)content.Length);
                    }

                    Native.DerWrap(w, bits | (uint)number, mark);
                }));
                Asn1Tag constructed = new(cls, number, isConstructed: true);
                Assert.Equal(DotNet(w => { w.PushSequence(constructed); w.WriteNull(); w.PopSequence(constructed); }), Ours(w =>
                {
                    nuint mark = Native.DerMark(w);
                    Native.DerNull(w);
                    Native.DerWrap(w, bits | 0x20000000u | (uint)number, mark);
                }));
            }
        }

        Refused(w => Native.DerWrap(w, 0x80000000u | (1u << 28), Native.DerMark(w)));
    }

    /// <summary>
    /// Random structures, five levels deep: SEQUENCEs, SET OFs (put in DER's order by
    /// httpasm_der_sort, by .NET's PopSetOf), [n] EXPLICIT and [n] IMPLICIT tags around random
    /// typed leaves - the library's encoding, built back to front, equals .NET's built front to
    /// back, for 500 trees. A SEQUENCE OF keeps its components in the order written (X.690
    /// 8.10.3): the trees' sequences hold the same leaf types in random orders.
    /// </summary>
    [Fact]
    [Requirement("X690-8.10.3")]
    public void WritesRandomStructuresAsDotNetDoes()
    {
        Platform.RequireLinuxX64();
        var random = new Random(6906);
        for (int i = 0; i < 500; i++)
        {
            Node tree = Node.Random(random, 5);
            Assert.Equal(DotNet(w => tree.WriteDotNet(w)), Ours(w => tree.WriteOurs(w), 1 << 22));
        }
    }

    /// <summary>
    /// httpasm_der_sort against X.690 11.6 written out in C#: random SET OF components - INTEGERs
    /// and OCTET STRINGs of 0 to 6 octets over three octet values, so many are equal or share
    /// prefixes - sorted as octet strings with the shorter padded with zero octets, stably (equal
    /// ones keep their order). (Between whole DER elements the padding never decides: one that
    /// is a prefix of another has its tag and length, so its whole length; the comparison is X.690's
    /// all the same.) Octets that are not whole elements are refused.
    /// </summary>
    [Fact]
    public void SortsSetOfComponentsAsX690Orders()
    {
        Platform.RequireLinuxX64();
        var random = new Random(6907);
        for (int i = 0; i < 400; i++)
        {
            var components = new List<byte[]>();
            int count = random.Next(0, 12);
            for (int c = 0; c < count; c++)
            {
                byte[] body = new byte[random.Next(0, 7)];
                for (int k = 0; k < body.Length; k++)
                {
                    body[k] = (byte)random.Next(0, 3);           // few values: many ties and prefixes
                }

                components.Add([random.Next(2) == 0 ? (byte)4 : (byte)2, (byte)body.Length, .. body]);
            }

            components.RemoveAll(c => c[0] == 2 && !IsMinimalInteger(c));
            byte[] expected = [.. components.OrderBy(c => c, X690SetOfOrder.Instance).SelectMany(c => c)];
            byte[] written = Ours(w =>
            {
                nuint mark = Native.DerMark(w);
                for (int c = components.Count - 1; c >= 0; c--)
                {
                    fixed (byte* p = components[c])
                    {
                        Native.DerRaw(w, p, (nuint)components[c].Length);
                    }
                }

                Native.DerSort(w, mark);
            });
            Assert.Equal(expected, written);
        }

        byte[] notWhole = [0x04, 0x05, 0x01];                    // a length past the octets
        Refused(w =>
        {
            nuint mark = Native.DerMark(w);
            fixed (byte* p = notWhole)
            {
                Native.DerRaw(w, p, 3);
            }

            Native.DerSort(w, mark);
        });

        static bool IsMinimalInteger(byte[] e) => e[1] > 0 && (e[1] == 1 || !(e[2] == 0 && e[3] < 0x80) && !(e[2] == 0xFF && e[3] >= 0x80));
    }

    /// <summary>
    /// DER's rules held at the wrap (the read-back): an INTEGER's contents not minimal (00 01),
    /// empty, a BOOLEAN of 0x01, a NULL with contents, an OBJECT IDENTIFIER ending mid
    /// subidentifier, a constructed INTEGER, a primitive SEQUENCE, universal tag 0 and REAL are
    /// refused; and so are a mark past the capacity or behind the encoding's start, at a wrap and
    /// at a sort alike.
    /// </summary>
    [Fact]
    public void RefusesWhatDerDoesNot()
    {
        Platform.RequireLinuxX64();
        foreach ((uint tag, byte[] contents) in new (uint, byte[])[]
                 {
                     (2, [0x00, 0x01]), (2, []), (2, [0xFF, 0x80]), (1, [0x01]), (5, [0x00]), (6, [0x2A, 0x86]), (0x20000002, [0x02, 0x01, 0x05]),
                     (16, []), (0, []), (9, [0x00]),
                 })
        {
            Refused(w =>
            {
                nuint mark = Native.DerMark(w);
                fixed (byte* c = contents)
                {
                    Native.DerRaw(w, c, (nuint)contents.Length);
                }

                Native.DerWrap(w, tag, mark);
            });
        }

        Refused(w => Native.DerWrap(w, 0x20000010u, 1 << 20));                  // a mark past the capacity
        Refused(w => Native.DerWrap(w, 0x20000010u, Native.DerMark(w) - 1));    // a mark before the encoding's start
        Refused(w => Native.DerSort(w, 1 << 20));
        Refused(w => Native.DerSort(w, Native.DerMark(w) - 1));
    }

    /// <summary>
    /// The capacity: a fixed structure (a SEQUENCE of an INTEGER, a string, a time, an OID and a
    /// nested SET OF) written into every capacity from 0 to one short of its length fails - -1,
    /// and not one octet written outside the buffer (64 guard octets on each side keep their
    /// pattern) - and fits exactly at its length. Once failed, every later write is refused
    /// (the failure is sticky) and the result stays -1. Every typed writer alone fails in a
    /// buffer of no octets, at the octet it writes itself (a BOOLEAN's value, the zero INTEGER's
    /// one octet, a BIT STRING's initial octet) as at its wrap.
    /// </summary>
    [Fact]
    public void FailsForGoodWhenFull()
    {
        Platform.RequireLinuxX64();
        Build[] alone =
        [
            w => Native.DerBoolean(w, 1),
            w => Native.DerNull(w),
            w => Native.DerInteger(w, null, 0),                // the value 0: its own octet
            w => Native.DerInt64(w, -1),
            w => Native.DerBitString(w, null, 0, 0),           // the initial octet alone
            w => Native.DerOctetString(w, null, 0),
            w => Native.DerTime(w, 0),
            w => Native.DerGeneralizedTime(w, 0),
        ];
        foreach (Build write in alone)
        {
            byte[] guard = new byte[64];
            guard.AsSpan().Fill(0xA5);
            fixed (byte* g = guard)
            {
                DerWriter w;
                Native.DerInit(&w, g + 32, 0);
                write(&w);
                Assert.Equal(-1, Native.DerResult(&w, null));
            }

            Assert.True(guard.AsSpan().IndexOfAnyExcept((byte)0xA5) < 0, "a typed writer wrote outside an empty buffer");
        }

        Build build = w =>
        {
            nuint outer = Native.DerMark(w);
            nuint set = Native.DerMark(w);
            Native.DerInt64(w, 300);
            Native.DerInt64(w, 7);
            Native.DerSort(w, set);
            Native.DerWrap(w, 0x20000011u, set);
            uint[] arcs = [2, 5, 4, 3];
            fixed (uint* a = arcs)
            {
                Native.DerOid(w, a, 4);
            }

            Native.DerTime(w, 1_700_000_000);
            byte[] text = "HttpAsm test"u8.ToArray();
            fixed (byte* t = text)
            {
                Native.DerString(w, 12, t, (nuint)text.Length);
            }

            byte[] serial = [0x80, 0x01, 0x02];
            fixed (byte* s = serial)
            {
                Native.DerInteger(w, s, 3);
            }

            Native.DerWrap(w, 0x20000010u, outer);
        };
        byte[] full = Ours(build);
        for (int capacity = 0; capacity < full.Length; capacity++)
        {
            byte[] area = new byte[capacity + 128];
            area.AsSpan().Fill(0xA5);
            DerWriter w;
            long result;
            fixed (byte* a = area)
            {
                Native.DerInit(&w, a + 64, (nuint)capacity);
                build(&w);
                result = Native.DerResult(&w, null);
                Assert.Equal(-1, Native.DerNull(&w));                // sticky
                Assert.Equal(-1, Native.DerResult(&w, null));
            }

            Assert.Equal(-1, result);
            Assert.True(area.AsSpan(0, 64).IndexOfAnyExcept((byte)0xA5) < 0 && area.AsSpan(64 + capacity).IndexOfAnyExcept((byte)0xA5) < 0,
                $"capacity {capacity}: wrote outside the buffer");
        }

        Assert.Equal(full, Ours(build, full.Length));
    }

    /// <summary>.NET's DER encoding of what a step writes.</summary>
    /// <param name="write">The writes.</param>
    /// <returns>The encoding.</returns>
    private static byte[] DotNet(Action<AsnWriter> write)
    {
        var w = new AsnWriter(AsnEncodingRules.DER);
        write(w);
        return w.Encode();
    }

    /// <summary>The library's encoding of a step, in a buffer of capacity octets; the result must
    /// not be -1, and the same count with no place asked for (encoding NULL).</summary>
    /// <param name="build">The writes.</param>
    /// <param name="capacity">The buffer's size.</param>
    /// <returns>The encoding.</returns>
    private static byte[] Ours(Build build, int capacity = 1 << 18)
    {
        byte[] buffer = new byte[capacity];
        fixed (byte* b = buffer)
        {
            DerWriter w;
            Native.DerInit(&w, b, (nuint)capacity);
            build(&w);
            byte* encoding;
            long n = Native.DerResult(&w, &encoding);
            Assert.True(n >= 0, "the writer failed");
            Assert.Equal(n, Native.DerResult(&w, null));
            Assert.Equal((nuint)(capacity - n), Native.DerMark(&w));
            return new ReadOnlySpan<byte>(encoding, (int)n).ToArray();
        }
    }

    /// <summary>A restricted string's encoding by the library.</summary>
    /// <param name="type">Its universal type.</param>
    /// <param name="text">Its octets.</param>
    /// <returns>The encoding.</returns>
    private static byte[] OursString(uint type, byte[] text) => Ours(w =>
    {
        fixed (byte* t = text)
        {
            Native.DerString(w, type, t, (nuint)text.Length);
        }
    });

    /// <summary>A step that must fail: the writer's result is -1 afterwards, and every later write
    /// is refused (sticky).</summary>
    /// <param name="build">The writes.</param>
    private static void Refused(Build build)
    {
        byte[] buffer = new byte[4096];
        fixed (byte* b = buffer)
        {
            DerWriter w;
            Native.DerInit(&w, b, 4096);
            build(&w);
            Assert.Equal(-1, Native.DerResult(&w, null));
            Assert.Equal(-1, Native.DerNull(&w));
        }
    }

    /// <summary>X.690 11.6's order of a SET OF's encodings: as octet strings, the shorter padded at
    /// its end with zero octets (so a prefix followed by zeros ties with it).</summary>
    private sealed class X690SetOfOrder : IComparer<byte[]>
    {
        /// <summary>The one instance.</summary>
        public static readonly X690SetOfOrder Instance = new();

        /// <summary>Compares two encodings, padded with zeros to one length.</summary>
        /// <param name="x">One.</param>
        /// <param name="y">The other.</param>
        /// <returns>Their order.</returns>
        public int Compare(byte[]? x, byte[]? y)
        {
            int n = Math.Max(x!.Length, y!.Length);
            for (int i = 0; i < n; i++)
            {
                int a = i < x.Length ? x[i] : 0, b = i < y.Length ? y[i] : 0;
                if (a != b)
                {
                    return a - b;
                }
            }

            return 0;
        }
    }

    /// <summary>
    /// A random DER structure, written both ways: by .NET's AsnWriter front to back, and by the
    /// library back to front (a constructed node's children in reverse, then the wrap; a SET OF's
    /// sorted first).
    /// </summary>
    private abstract class Node
    {
        /// <summary>Writes the node with .NET.</summary>
        /// <param name="w">.NET's writer.</param>
        public abstract void WriteDotNet(AsnWriter w);

        /// <summary>Writes the node with the library.</summary>
        /// <param name="w">The library's writer.</param>
        public abstract void WriteOurs(DerWriter* w);

        /// <summary>A random node: constructed (while depth lasts) or a random typed leaf.</summary>
        /// <param name="random">The source.</param>
        /// <param name="depth">Levels left.</param>
        /// <returns>The node.</returns>
        public static Node Random(Random random, int depth)
        {
            int kind = random.Next(depth > 0 ? 9 : 5);
            List<Node> Children() => [.. Enumerable.Range(0, random.Next(0, 5)).Select(_ => Random(random, depth - 1))];
            return kind switch
            {
                0 => new IntegerNode(random.NextInt64(long.MinValue, long.MaxValue) >> random.Next(0, 63)),
                1 => new OctetsNode(RandomNumberGenerator.GetBytes(random.Next(0, 300)), random.Next(4) == 0 ? random.Next(0, 40) : -1),
                2 => new OidNode([(uint)random.Next(0, 2), (uint)random.Next(0, 40), .. Enumerable.Range(0, random.Next(0, 6)).Select(_ => (uint)random.Next())]),
                3 => new TimeNode(random.NextInt64(-2208988800, 4102444800)),
                4 => new Utf8Node(new string([.. Enumerable.Range(0, random.Next(0, 30)).Select(_ => (char)random.Next(0x20, 0x7F))])),
                5 or 6 => new SequenceNode(Children(), random.Next(3) == 0 ? random.Next(0, 31) : -1),
                7 => new SetOfNode(Children()),
                _ => new ExplicitNode(Random(random, depth - 1), random.Next(0, 300)),
            };
        }
    }

    /// <summary>An INTEGER leaf.</summary>
    /// <param name="value">Its value.</param>
    private sealed class IntegerNode(long value) : Node
    {
        /// <inheritdoc/>
        public override void WriteDotNet(AsnWriter w) => w.WriteInteger(value);

        /// <inheritdoc/>
        public override void WriteOurs(DerWriter* w) => Native.DerInt64(w, value);
    }

    /// <summary>An OCTET STRING leaf, under its own tag or [n] IMPLICIT.</summary>
    /// <param name="octets">Its octets.</param>
    /// <param name="implicitTag">The context-specific number, or -1.</param>
    private sealed class OctetsNode(byte[] octets, int implicitTag) : Node
    {
        /// <inheritdoc/>
        public override void WriteDotNet(AsnWriter w) =>
            w.WriteOctetString(octets, implicitTag < 0 ? null : new Asn1Tag(TagClass.ContextSpecific, implicitTag));

        /// <inheritdoc/>
        public override void WriteOurs(DerWriter* w)
        {
            fixed (byte* o = octets)
            {
                if (implicitTag < 0)
                {
                    Native.DerOctetString(w, o, (nuint)octets.Length);
                    return;
                }

                nuint mark = Native.DerMark(w);
                Native.DerRaw(w, o, (nuint)octets.Length);
                Native.DerWrap(w, 0x80000000u | (uint)implicitTag, mark);
            }
        }
    }

    /// <summary>An OBJECT IDENTIFIER leaf.</summary>
    /// <param name="arcs">Its arcs.</param>
    private sealed class OidNode(uint[] arcs) : Node
    {
        /// <inheritdoc/>
        public override void WriteDotNet(AsnWriter w) => w.WriteObjectIdentifier(string.Join('.', arcs));

        /// <inheritdoc/>
        public override void WriteOurs(DerWriter* w)
        {
            fixed (uint* a = arcs)
            {
                Native.DerOid(w, a, (nuint)arcs.Length);
            }
        }
    }

    /// <summary>A time leaf, RFC 5280's choice of type (years 1900-2099 here).</summary>
    /// <param name="seconds">The instant.</param>
    private sealed class TimeNode(long seconds) : Node
    {
        /// <inheritdoc/>
        public override void WriteDotNet(AsnWriter w)
        {
            DateTimeOffset when = DateTimeOffset.FromUnixTimeSeconds(seconds);
            if (when.Year is >= 1950 and <= 2049)
            {
                w.WriteUtcTime(when);
            }
            else
            {
                w.WriteGeneralizedTime(when, omitFractionalSeconds: true);
            }
        }

        /// <inheritdoc/>
        public override void WriteOurs(DerWriter* w) => Native.DerTime(w, seconds);
    }

    /// <summary>A UTF8String leaf.</summary>
    /// <param name="text">Its text.</param>
    private sealed class Utf8Node(string text) : Node
    {
        /// <inheritdoc/>
        public override void WriteDotNet(AsnWriter w) => w.WriteCharacterString(UniversalTagNumber.UTF8String, text);

        /// <inheritdoc/>
        public override void WriteOurs(DerWriter* w)
        {
            byte[] octets = Encoding.UTF8.GetBytes(text);
            fixed (byte* t = octets)
            {
                Native.DerString(w, 12, t, (nuint)octets.Length);
            }
        }
    }

    /// <summary>A SEQUENCE, under its own tag or [n] IMPLICIT (constructed).</summary>
    /// <param name="children">Its components, in order.</param>
    /// <param name="implicitTag">The context-specific number, or -1.</param>
    private sealed class SequenceNode(List<Node> children, int implicitTag) : Node
    {
        /// <inheritdoc/>
        public override void WriteDotNet(AsnWriter w)
        {
            Asn1Tag? tag = implicitTag < 0 ? null : new Asn1Tag(TagClass.ContextSpecific, implicitTag, isConstructed: true);
            w.PushSequence(tag);
            foreach (Node child in children)
            {
                child.WriteDotNet(w);
            }

            w.PopSequence(tag);
        }

        /// <inheritdoc/>
        public override void WriteOurs(DerWriter* w)
        {
            nuint mark = Native.DerMark(w);
            for (int i = children.Count - 1; i >= 0; i--)
            {
                children[i].WriteOurs(w);
            }

            Native.DerWrap(w, implicitTag < 0 ? 0x20000010u : 0xA0000000u | (uint)implicitTag, mark);
        }
    }

    /// <summary>A SET OF: .NET sorts at PopSetOf; the library at httpasm_der_sort.</summary>
    /// <param name="children">Its components, in any order.</param>
    private sealed class SetOfNode(List<Node> children) : Node
    {
        /// <inheritdoc/>
        public override void WriteDotNet(AsnWriter w)
        {
            w.PushSetOf();
            foreach (Node child in children)
            {
                child.WriteDotNet(w);
            }

            w.PopSetOf();
        }

        /// <inheritdoc/>
        public override void WriteOurs(DerWriter* w)
        {
            nuint mark = Native.DerMark(w);
            foreach (Node child in children)
            {
                child.WriteOurs(w);
            }

            Native.DerSort(w, mark);
            Native.DerWrap(w, 0x20000011u, mark);
        }
    }

    /// <summary>[n] EXPLICIT around one node.</summary>
    /// <param name="child">The node.</param>
    /// <param name="number">The context-specific number.</param>
    private sealed class ExplicitNode(Node child, int number) : Node
    {
        /// <inheritdoc/>
        public override void WriteDotNet(AsnWriter w)
        {
            var tag = new Asn1Tag(TagClass.ContextSpecific, number, isConstructed: true);
            w.PushSequence(tag);
            child.WriteDotNet(w);
            w.PopSequence(tag);
        }

        /// <inheritdoc/>
        public override void WriteOurs(DerWriter* w)
        {
            nuint mark = Native.DerMark(w);
            child.WriteOurs(w);
            Native.DerWrap(w, 0xA0000000u | (uint)number, mark);
        }
    }
}
