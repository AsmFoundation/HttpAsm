using System.Text;
using System.Text.RegularExpressions;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) A URI reference resolved against its base (semantics/resolve.asm's httpasm_uri_resolve; RFC 3986 5.2). Its
/// answers are held four ways: the RFC's own examples, read from the pinned document; .NET's <see cref="Uri"/> on random
/// references where it follows the RFC, with each place where it does not written down; <see cref="UriModel"/>, the RFC's
/// pseudocode in C#, on every octet in every part and on forty thousand mutated references; and explicit values for what no
/// grammar allows. Both texts and the room end at guard pages: a read or a write past them kills the run.
/// </summary>
public sealed unsafe class UriResolveTests
{
    /// <summary>The base of 5.4's examples.</summary>
    private const string Base = "http://a/b/c/d;p?q";

    /// <summary>The three guarded buffers a call uses: the base's, the reference's, the result's.</summary>
    private sealed class Guards : IDisposable
    {
        /// <summary>The base's pages.</summary>
        public GuardedBuffer Base { get; } = new();

        /// <summary>The reference's.</summary>
        public GuardedBuffer Reference { get; } = new();

        /// <summary>The result's.</summary>
        public GuardedBuffer Out { get; } = new();

        /// <summary>Unmaps all three.</summary>
        public void Dispose()
        {
            Base.Dispose();
            Reference.Dispose();
            Out.Dispose();
        }
    }

    /// <summary>Resolves a reference, both texts ending at guard pages and the room exactly as large as it has to be.</summary>
    /// <param name="guards">The pages.</param>
    /// <param name="baseUri">The base, Latin-1.</param>
    /// <param name="reference">The reference, Latin-1.</param>
    /// <returns>The result, Latin-1, or null for -1.</returns>
    private static string? Resolve(Guards guards, string baseUri, string reference)
    {
        byte* b = guards.Base.AtPageEnd(Encoding.Latin1.GetBytes(baseUri));
        byte* r = guards.Reference.AtPageEnd(Encoding.Latin1.GetBytes(reference));
        byte[] room = new byte[Native.UriRoom(baseUri.Length, reference.Length)];
        room.AsSpan().Fill(0xA5);
        byte* o = guards.Out.AtPageEnd(room);
        long length = Native.UriResolve(o, (nuint)room.Length, b, (nuint)baseUri.Length, r, (nuint)reference.Length);
        Assert.InRange(length, -1, room.Length);
        return length < 0 ? null : Encoding.Latin1.GetString(o, (int)length);
    }

    /// <summary>Every example of 5.4.1 and 5.4.2, as the pinned document prints them. The last one, "http:g", has two answers there: ours is
    /// the one "for backward compatibility", what .NET's Uri and the browsers do.</summary>
    [Fact]
    public void ResolvesTheRfcsExamples()
    {
        Platform.RequireLinuxX64();
        using var guards = new Guards();
        string text = File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "specs", "rfc", "rfc3986.txt"));
        string examples = text[text.IndexOf("\n5.4.1.  Normal Examples", StringComparison.Ordinal)..text.IndexOf("\n6.  Normalization and Comparison", StringComparison.Ordinal)];
        MatchCollection found = Regex.Matches(examples, "^      \"([^\"\n]*)\" +=  \"([^\"\n]*)\"", RegexOptions.Multiline);
        Assert.Equal(42, found.Count);
        foreach (Match m in found)
        {
            string reference = m.Groups[1].Value, target = m.Groups[2].Value;
            Assert.Equal(reference == "http:g" ? "http://a/b/c/g" : target, Resolve(guards, Base, reference));
        }

        Assert.Contains("\"http:g\"", examples);
        Assert.Contains("/  \"http://a/b/c/g\" ; for backward compatibility", examples);
    }

    /// <summary>What the examples leave open - bases without a path, with one that ends in "/", other schemes -, and what no grammar
    /// allows: base, reference, result.</summary>
    public static TheoryData<string, string, string?> Values => new()
    {
        // the merge (5.2.3): a base without a path, one that ends in "/", one without an authority
        { "http://a", "g", "http://a/g" },
        { "http://a", "../g", "http://a/g" },
        { "http://a", "", "http://a" },
        { "http://a", "?y", "http://a?y" },
        { "http://a", "#s", "http://a#s" },
        { "http://a?q", "g", "http://a/g" },
        { "http://a?q", "#s", "http://a?q#s" },
        { "http://a/", "g", "http://a/g" },
        { "http://a/b/", "g", "http://a/b/g" },
        { "http://a/b/", "..", "http://a/" },
        { "http://a/b/c#old", "g", "http://a/b/g" },
        { "http://a/b/c#old", "", "http://a/b/c" },
        { "http://[2001:db8::7]:8080/x", "/y", "http://[2001:db8::7]:8080/y" },
        { "http://[2001:db8::7]:8080/x", "//[::1]/z", "http://[::1]/z" },
        { "http://u:p@a/b", "c", "http://u:p@a/c" },
        { "http://a/b/c/d;p?q", "?", "http://a/b/c/d;p?" },
        { "http://a/b/c/d;p?q", "#", "http://a/b/c/d;p?q#" },
        { "http://a/b/c/d;p?q", "?#", "http://a/b/c/d;p?#" },
        { "http://a/b/c/d;p?q", "g?#", "http://a/b/c/g?#" },
        // the base's own dot segments go only where its path is merged (5.2.2 takes it as it is for an empty one)
        { "http://a/b/../c/./d", "?y", "http://a/b/../c/./d?y" },
        { "http://a/b/../c/./d", "g", "http://a/c/g" },
        // empty segments stay, and ".." takes one back as it takes any
        { "http://a/b/c", "//d//e", "http://d//e" },
        { "http://a/b/c", "x//y", "http://a/b/x//y" },
        { "http://a/b/c", "x//../y", "http://a/b/x/y" },
        { "http://a/b/c", "/x/..", "http://a/" },
        { "http://a/b/c", "/..", "http://a/" },
        { "http://a/b/c", "/x/.", "http://a/x/" },
        { "http://a/b/c", "/.../x", "http://a/.../x" },
        { "http://a/b/c", "/x/..y/z.", "http://a/x/..y/z." },
        // "%2e" is a "." where dot segments are looked for (6.2.2.2), and nowhere else
        { "http://a/b/c", "/x/%2e%2e/y", "http://a/y" },
        { "http://a/b/c", "/x/%2E/y", "http://a/x/y" },
        { "http://a/b/c", "/x/.%2e/y", "http://a/y" },
        { "http://a/b/c", "/x/%2e./y", "http://a/y" },
        { "http://a/b/c", "%2e%2E", "http://a/" },
        { "http://a/b/c", "/x/%2e%2e%2e/y", "http://a/x/%2e%2e%2e/y" },
        { "http://a/b/c", "/x/%2f../y", "http://a/x/%2f../y" },
        { "http://a/b/c", "/x/%2", "http://a/x/%252" },
        { "http://a/b/c", "/x/.%2", "http://a/x/.%252" },
        // a scheme goes out in lower case, whatever else is as it was
        { "HTTP://A/B", "C", "http://A/C" },
        { "http://a/b", "HtTpS://X/Y", "https://X/Y" },
        { "http://a/b", "a+b-c.1:x/../y", "a+b-c.1:/y" },
        // the same scheme and no authority is relative for http and https alone
        { "https://a/b/c", "https:g", "https://a/b/g" },
        { "https://a/b/c", "HTTPS:/g", "https://a/g" },
        { "https://a/b/c", "https:", "https://a/b/c" },
        { "https://a/b/c", "https:?y", "https://a/b/c?y" },
        { "http://a/b/c", "https:g", "https:g" },
        { "https://a/b/c", "http:g", "http:g" },
        { "http://a/b/c", "http:////g", "http:////g" },
        { "urn:a:b", "urn:c", "urn:c" },
        { "g://a/b", "g:h", "g:h" },
        // ":" before a first "/": a scheme only when it reads as one (3.1)
        { "http://a/b/c", "1a:b", "http://a/b/1a:b" },
        { "http://a/b/c", ":x", "http://a/b/:x" },
        { "http://a/b/c", "a_b:c", "http://a/b/a_b:c" },
        { "http://a/b/c", "./a:b", "http://a/b/a:b" },
        // bases of another kind: rootless paths, no authority, and the "//" that would be read as one (3.3)
        { "mid:content=5/../6", "", "mid:content=5/../6" },
        { "g:mid/content=5/x", "../6", "g:mid/6" },
        { "g:a/b", "../../c", "g:/c" },
        { "g:a", "b", "g:b" },
        { "g:a", "..", "g:" },
        { "g:a", "../b", "g:b" },
        { "g:a/b", "/.//c", "g:/.//c" },
        { "g:/a/b", "..//c", "g:/.//c" },
        { "g:a", "//h/x", "g://h/x" },
        { "", "g:h", "g:h" },
        { "", "http://a/../b", "http://a/b" },
        { "", "g", null },
        { "/b/c", "g", null },
        { "1a:b", "g", null },
        // what no URI holds, octet by octet (2.1, 2.4); a "%" that starts no escape
        { "http://a/b", "c d", "http://a/c%20d" },
        { "http://a/b", "c\td", "http://a/c%09d" },
        { "http://a/b", "\u00e9", "http://a/%E9" },
        { "http://a/b", "\u00c3\u00a9?\u00c3\u00a9#\u00c3\u00a9", "http://a/%C3%A9?%C3%A9#%C3%A9" },
        { "http://a/b", "<\">^`{|}", "http://a/%3C%22%3E%5E%60%7B%7C%7D" },
        { "http://a/b", "%zz%4?%#%", "http://a/%25zz%254?%25#%25" },
        { "http://a/b", "%e9%E9", "http://a/%e9%E9" },
        { "http://a/b", "\u0000\u0001\u007f", "http://a/%00%01%7F" },
        { "http://b\u00c3\u00bccher.example/", "x", "http://b%C3%BCcher.example/x" },
        // reserved characters where the grammar has no place for them stay: encoding one would name another resource (2.2)
        { "http://a/b", "c[d]?e[f]=g#h#i[j]", "http://a/c[d]?e[f]=g#h#i[j]" },
        // a "\" before the query of an http or https URI is a "/"
        { "http://a/b/c", "\\d\\e", "http://a/d/e" },
        { "http://a/b/c", "d\\..\\e", "http://a/b/e" },
        { "http://a/b/c", "\\\\d\\e", "http://d/e" },
        { "http://a/b/c", "/\\d", "http://d" },
        { "http://a/b/c", "\\/d", "http://d" },
        { "http://a/b/c", "http:\\\\d\\e?\\f#\\g", "http://d/e?%5Cf#%5Cg" },
        { "http://a\\b\\c", "d", "http://a/b/d" },
        { "http://a\\b\\c", "", "http://a/b/c" },
        { "g://a/b/c", "\\d", "g://a/b/%5Cd" },
        // whitespace around a reference is no part of it (appendix C)
        { " http://a/b ", "\t g \t", "http://a/g" },
        { "http://a/b", " \t ", "http://a/b" },
    };

    /// <summary>References resolved, each by explicit value and by the model.</summary>
    /// <param name="baseUri">The base, Latin-1.</param>
    /// <param name="reference">The reference, Latin-1.</param>
    /// <param name="expected">The result; null: neither has a scheme.</param>
    [Theory]
    [MemberData(nameof(Values))]
    public void Resolves(string baseUri, string reference, string? expected)
    {
        Platform.RequireLinuxX64();
        using var guards = new Guards();
        Assert.Equal(expected, Resolve(guards, baseUri, reference));
        Assert.Equal(expected, UriModel.Resolve(baseUri, reference));
    }

    /// <summary>The room is asked for by the texts' lengths, whatever the result needs: one octet less is refused with nothing written, and
    /// so is a text past 4 GiB, whose pointer is never followed. Null pointers are empty texts.</summary>
    [Fact]
    public void AsksForItsRoomFirst()
    {
        Platform.RequireLinuxX64();
        byte[] b = Encoding.ASCII.GetBytes(Base), r = "g"u8.ToArray(), o = new byte[Native.UriRoom(b.Length, r.Length)];
        o.AsSpan().Fill(0xA5);
        fixed (byte* bp = b, rp = r, op = o)
        {
            Assert.Equal(-2, Native.UriResolve(op, (nuint)o.Length - 1, bp, (nuint)b.Length, rp, 1));
            Assert.Equal(-2, Native.UriResolve(null, 0, bp, (nuint)b.Length, rp, 1));
            Assert.Equal(-1, Native.UriResolve(op, nuint.MaxValue, bp, (nuint)1 << 32, rp, 1));
            Assert.Equal(-1, Native.UriResolve(op, nuint.MaxValue, bp, (nuint)b.Length, rp, (nuint)1 << 32));
            Assert.DoesNotContain(o, x => x != 0xA5);
            Assert.Equal(14, Native.UriResolve(op, (nuint)o.Length, bp, (nuint)b.Length, rp, 1));
            Assert.Equal(Base.Length, Native.UriResolve(op, (nuint)o.Length, bp, (nuint)b.Length, null, 0));
            Assert.Equal(-1, Native.UriResolve(op, (nuint)o.Length, null, 0, null, 0));
        }
    }

    /// <summary>Every octet in every part of a base and of a reference comes out as the model has it.</summary>
    [Fact]
    public void JudgesEveryOctetInEveryPlace()
    {
        Platform.RequireLinuxX64();
        using var guards = new Guards();
        (string Base, string Reference)[] shapes =
        [
            (Base, "{0}"), (Base, "{0}g"), (Base, "g{0}"), (Base, "g{0}h"), (Base, "/{0}"), (Base, "/{0}g"), (Base, "/g{0}/.."), (Base, "g{0}:h"), (Base, "ht{0}tp://x/"),
            (Base, "http{0}//x/"), (Base, "//x{0}y/z"), (Base, "//x{0}"), (Base, "g?x{0}y"), (Base, "g#x{0}y"), (Base, "%{0}1"), (Base, "%4{0}"), (Base, "/x/%2{0}/y"), (Base, "/x/.{0}/y"),
            (Base, "/x/.{0}"), ("http://a{0}b/c", "d"), ("http://a/b{0}c", "d"), ("http://a/b{0}c", "?e"), ("http://a/b?c{0}d", "#e"), ("ht{0}tp://a/b", "c"), ("g:a{0}b", "c"), ("{0}http://a/", "b"),
        ];
        foreach ((string baseShape, string referenceShape) in shapes)
        {
            for (int c = 0; c < 256; c++)
            {
                string octet = ((char)c).ToString(), b = baseShape.Replace("{0}", octet, StringComparison.Ordinal), r = referenceShape.Replace("{0}", octet, StringComparison.Ordinal);
                Assert.True(UriModel.Resolve(b, r) == Resolve(guards, b, r), $"0x{c:X2} in {baseShape} and {referenceShape}: {Resolve(guards, b, r)}");
            }
        }
    }

    /// <summary>
    /// Long texts are looked through and copied sixteen octets at a time: runs of 0 to 40 octets, with each octet that means something to these loops at each of their places, in a path, a query and a fragment of
    /// the reference and in what is taken of the base, come out as the model has them. Each text ends at an inaccessible page, and so does the room, which is as large as it has to be.
    /// </summary>
    [Fact]
    public void CopiesRunsOfEveryLength()
    {
        Platform.RequireLinuxX64();
        using var guards = new Guards();
        string[] met = ["#", "?", "%", "%2", "%41", "%zz", "~", " ", "\\", "/", "/.", "/../", "/%2E/", "@", ":", "\"", "<", ">", "^", "`", "{", "|", "}", "\u007f", "\u0000", "\u00e9"];
        (string Base, string Reference)[] shapes =
        [
            (Base, "/{0}"), (Base, "{0}"), (Base, "?{0}"), (Base, "#{0}"), (Base, "/g?{0}#h"), (Base, "//{0}/g"), ("http://a/{0}", ""), ("http://a/{0}", "g"), ("http://a/b?{0}", "#g"), ("g:{0}", "?h"),
        ];
        for (int length = 0; length <= 40; length++)
        {
            for (int at = 0; at <= length; at++)
            {
                foreach (string one in met)
                {
                    string text = new string('a', at) + one + new string('b', length - at);
                    foreach ((string baseShape, string referenceShape) in shapes)
                    {
                        string b = baseShape.Replace("{0}", text, StringComparison.Ordinal), r = referenceShape.Replace("{0}", text, StringComparison.Ordinal);
                        string? expected = UriModel.Resolve(b, r), got = Resolve(guards, b, r);
                        Assert.True(expected == got, $"<{b}> <{r}>: {got}, not {expected}");
                    }
                }
            }
        }
    }

    /// <summary>A long text's last sixteen octets are looked at together, some of them for the second time; a shorter text is not read before its first one for that. Each begins
    /// right behind an inaccessible page here.</summary>
    [Fact]
    public void ReadsNothingBeforeAText()
    {
        Platform.RequireLinuxX64();
        const int page = GuardedBuffer.PageSize;
        nint pages = Native.Mmap(0, 4 * page, Native.ProtReadWrite, Native.MapPrivateAnonymous, -1, 0);
        Assert.NotEqual(-1, pages);
        try
        {
            Assert.Equal((0, 0), (Native.Mprotect(pages, page, Native.ProtNone), Native.Mprotect(pages + (2 * page), page, Native.ProtNone)));
            byte* bp = (byte*)(pages + page), rp = (byte*)(pages + (3 * page));
            byte[] room = new byte[Native.UriRoom(64, 64)];
            for (int n = 0; n < 40; n++)
            {
                foreach ((string b, string r) in new[] { ($"g:?{new string('x', n)}", ""), ($"g:?{new string('x', n)}#f", "#"), ("g:/b", $"?{new string('y', n)}"), ("g:/b", $"?{new string('y', n)}#z"), ("g:/b", new string('y', n)) })
                {
                    Encoding.ASCII.GetBytes(b, new Span<byte>(bp, page));
                    Encoding.ASCII.GetBytes(r, new Span<byte>(rp, page));
                    fixed (byte* op = room)
                    {
                        long length = Native.UriResolve(op, (nuint)room.Length, bp, (nuint)b.Length, rp, (nuint)r.Length);
                        Assert.Equal(UriModel.Resolve(b, r), Encoding.ASCII.GetString(op, (int)length));
                    }
                }
            }
        }
        finally
        {
            _ = Native.Munmap(pages, 4 * page);
        }
    }

    /// <summary>Forty thousand references and bases made of the grammar's pieces and then mutated - an octet changed, dropped, doubled,
    /// two texts of any length up to some hundred octets - come out as the model has them; and what comes out is a fixed
    /// point: resolved again, it is itself.</summary>
    [Fact]
    public void AgreesWithTheRfcsPseudocodeOnMutatedReferences()
    {
        Platform.RequireLinuxX64();
        using var guards = new Guards();
        var random = new Random(3986);
        string[] schemes = ["http:", "https:", "HTTP:", "g:", "urn:", "", "", "", ""], authorities = ["//a", "//a.example:8080", "//[::1]", "//u@h", "//", "\\\\a", "", "", "", ""];
        string[] segments = ["b", "c;x=1", ".", "..", "...", "", "%2e", "%2E%2e", ".%2e", "%41", "%zz", "a b", "\u00c3\u00a9", "[x]", "a:b", "long-enough-to-cross-a-vector"];
        string[] ends = ["", "", "?", "?q=1&r=/../x", "?a?b", "#", "#f", "?q#f", "#f?g", "?\\", "#a#b"];
        int absent = 0, dots = 0;
        for (int i = 0; i < 40_000; i++)
        {
            string b = Make(schemes[random.Next(4)]), r = Make(schemes[random.Next(schemes.Length)]);
            b = random.Next(2) == 0 ? Mutate(b) : b;
            r = random.Next(2) == 0 ? Mutate(r) : r;
            string? expected = UriModel.Resolve(b, r), got = Resolve(guards, b, r);
            Assert.True(expected == got, $"<{b}> <{r}>: {got}, not {expected}");
            absent += got is null ? 1 : 0;
            dots += r.Contains("..", StringComparison.Ordinal) ? 1 : 0;
            // (Two kinds are not: a base's path taken as it is keeps its dot segments, and loses them the second time; and an http URI without
            // an authority, which is none, is read as a relative one.)
            if (got is not null && UriModel.Split(r, true).Path.Length > 0 && (!got.StartsWith("http", StringComparison.Ordinal) || UriModel.Split(got, true).Authority is not null))
            {
                Assert.Equal(got, Resolve(guards, b, got));
            }
        }

        Assert.True(absent > 100 && dots > 10_000, $"{absent}, {dots}");     // the corners were met

        string Make(string scheme)
        {
            var text = new StringBuilder(scheme).Append(authorities[random.Next(authorities.Length)]);
            for (int n = random.Next(0, 7); n > 0; n--)
            {
                text.Append(random.Next(12) == 0 ? "\\" : random.Next(8) == 0 ? "" : "/").Append(segments[random.Next(segments.Length)]);
            }

            return text.Append(ends[random.Next(ends.Length)]).ToString();
        }

        string Mutate(string s)
        {
            var text = new StringBuilder(s);
            for (int n = random.Next(1, 4); n > 0 && text.Length > 0; n--)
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
                        text.Insert(at, ":/?#.%\\ "[random.Next(8)]);
                        break;
                }
            }

            return text.ToString();
        }
    }

    /// <summary>
    /// .NET's own <see cref="Uri"/> resolves twenty thousand random references as we do, once both results are brought to its form: every
    /// reference RFC 3986's grammar has, and of what it has not the spaces, the UTF-8, the "&lt;" and "|" and the broken escapes. Where .NET
    /// reads something otherwise is <see cref="WhereDotNetReadsOtherwise"/>'s.
    /// </summary>
    [Fact]
    public void AgreesWithDotNetsUri()
    {
        Platform.RequireLinuxX64();
        using var guards = new Guards();
        var random = new Random(17);
        string[] bases = ["http://a/b/c/d;p?q", "http://a.example", "https://a.example:8443/x/y/?z#f", "http://127.0.0.1/", "http://[::1]:81/a/b", "https://a.example/a//b/c"];
        string[] pieces = ["g", "/", "/", "/", ".", "..", "../", "./", "?", "#", ";x=1", "%41", "%2e", "%C3%A9", "%zz", "a b", "\u00e9", "<", "|", "&", "=", "+", ",", "x:y", "~", "[", "]", "@", "'"];
        string[] starts = ["", "", "", "", "/", "../", "?", "#", "//b.example/", "//b.example:99?", "//b.example#", "http://c.example/x/", "https://c.example?", "http:", "https:"];
        int compared = 0;
        var apart = new List<string>();
        for (int i = 0; i < 20_000; i++)
        {
            var b = new Uri(bases[random.Next(bases.Length)]);
            var text = new StringBuilder(starts[random.Next(starts.Length)]);
            for (int n = random.Next(0, 9); n > 0; n--)
            {
                text.Append(pieces[random.Next(pieces.Length)]);
            }

            string reference = text.ToString();
            // Not .NET's: an empty authority ("///x", "http:///x": it throws, or takes the next segment for a host), a scheme without an
            // authority that is not the base's, or with a query alone behind it, a ".." after a "%2e" (both in the list below), and nothing
            // at all, for which it gives the base back with its fragment.
            string trimmed = Regex.Replace(reference, "^https?:", "");
            if (trimmed.Length == 0 || (trimmed[0] is '?' or '#' && trimmed.Length < reference.Length) || trimmed.StartsWith("///", StringComparison.Ordinal) || (trimmed.StartsWith("//", StringComparison.Ordinal) && trimmed.Length > 2 && !char.IsAsciiLetter(trimmed[2])) || trimmed == "//"
                || (trimmed.Length != reference.Length && !trimmed.StartsWith("//", StringComparison.Ordinal) && !reference.StartsWith(b.Scheme + ":", StringComparison.Ordinal))
                || Regex.IsMatch(reference, @"%2e/.*\.\.") || (Regex.IsMatch(reference, "^[A-Za-z][A-Za-z0-9+.-]*:(?!//)") && !reference.StartsWith("http", StringComparison.Ordinal))
                || !Uri.TryCreate(b, reference, out Uri? theirs) || theirs.Scheme is not ("http" or "https"))
            {
                continue;
            }

            string? ours = Resolve(guards, b.AbsoluteUri, Encoding.Latin1.GetString(Encoding.UTF8.GetBytes(reference)));
            Assert.NotNull(ours);
            if (!Uri.TryCreate(ours, UriKind.Absolute, out Uri? read) || read.AbsoluteUri != theirs.AbsoluteUri)
            {
                apart.Add($"<{b}> <{reference}>: ours {ours}, .NET's {theirs.AbsoluteUri}");
            }

            compared++;
        }

        Assert.True(apart.Count == 0, $"{apart.Count} of {compared}:\n{string.Join('\n', apart.Take(12))}");
        Assert.True(compared > 15_000, $"{compared}");
    }

    /// <summary>References that .NET 10's <see cref="Uri"/> reads otherwise: the reference, what it resolves to here against http://a/b/c, and
    /// what .NET makes of it (null: no URI, or an exception).</summary>
    public static TheoryData<string, string, string?> OtherwiseInDotNet => new()
    {
        { "\\\\d\\e", "http://d/e", "file://d/e" },                 // two "\" first: a Windows share to .NET
        { "/\\d/e", "http://d/e", "http://a//d/e" },                // "/\": to .NET a path's, not an authority's
        { "http:\\\\d\\e", "http://d/e", null },
        { "///d", "http:///d", null },                              // an empty authority, which http does not have: a redirect refuses it
        { "http:///d", "http:///d", null },
        { "http:?y", "http://a/b/c?y", "http://a/b/?y" },           // to .NET a query behind the base's own scheme has no last segment
        { "%2e/../g", "http://a/g", "http://a/b/g" },               // and "%2e" is a segment that ".." takes back, a "." only afterwards
        { "g:h", "g:h", null },                                     // RFC 3986 5.4.1's first example: a drive letter to .NET
        { "%41", "http://a/b/%41", "http://a/b/A" },                // .NET decodes what need not be encoded (6.2.2.2),
        { "//D/", "http://D/", "http://d/" },                       // writes hosts in lower case,
        { "//d:80/", "http://d:80/", "http://d/" },                 // without the scheme's port,
        { "//d", "http://d", "http://d/" },                         // with a path,
        { "//127.1/", "http://127.1/", "http://127.0.0.1/" },       // and an address in full
    };

    /// <summary>
    /// Where .NET 10's <see cref="Uri"/> reads a Location otherwise than we do: written down because a program that moves from one to the
    /// other may meet it. (.NET's handler decodes the field as UTF-8 when it is that, as Latin-1 when not.)
    /// </summary>
    /// <param name="reference">The reference.</param>
    /// <param name="ours">What it resolves to here, against http://a/b/c.</param>
    /// <param name="theirs">What .NET makes of it; null: no URI, or an exception.</param>
    [Theory]
    [MemberData(nameof(OtherwiseInDotNet))]
    public void WhereDotNetReadsOtherwise(string reference, string ours, string? theirs)
    {
        Platform.RequireLinuxX64();
        using var guards = new Guards();
        Assert.Equal(ours, Resolve(guards, "http://a/b/c", reference));
        string? got = null;
        try
        {
            // As the handler does: the Location by itself first, and only a relative one against the request's URI.
            if (Uri.TryCreate(reference, UriKind.RelativeOrAbsolute, out Uri? location))
            {
                got = (location.IsAbsoluteUri ? location : new Uri(new Uri("http://a/b/c"), location)).AbsoluteUri;
            }
        }
        catch (UriFormatException)
        {
            // null: the exception .NET's handler lets out of SendAsync for "///d"
        }

        Assert.Equal(theirs, got);
    }
}
