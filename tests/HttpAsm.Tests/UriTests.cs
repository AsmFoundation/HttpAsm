using System.Text;
using System.Text.RegularExpressions;

namespace HttpAsm.Tests;

/// <summary>
/// RFC 5280 7.4's URI comparison (M3 step 10a: asn1/uri.asm's httpasm_uri_equal), which revocation meets a CRL's
/// issuing distribution point by. Its answers are held two ways: hand-written pairs, one rule each (every pair both
/// ways round), and forty thousand random pairs against <see cref="Model"/>, RFC 3986's own algorithms written out
/// in C# apart from the assembly - Appendix B's regular expression for the parts, 5.2.4's remove_dot_segments run
/// forwards over a list (the assembly reads the segments backwards, without one), 6.2.2's and 6.2.3's normalizations
/// into a canonical form compared whole. Every URI sits at the end of a page a guard page follows, so a read past
/// its last octet kills the run instead of passing.
/// </summary>
public sealed unsafe class UriTests
{
    /// <summary>
    /// One rule a pair, both ways round: the scheme and host without regard to case (RFC 3987 5.3.2.1); the
    /// userinfo, path, query and fragment exactly; percent-encoding normalized - an unreserved character's "%XX" is
    /// the character, any other "%XX" its octet whatever the hex digits' case, never the delimiter it encodes, a
    /// '%' without two hex digits a '%' (5.3.2.3); dot segments removed from a path from "/", "%2E" forms among them
    /// (5.3.2.4: RFC 3986 5.2.4); for http, https, ftp and ldap the default port of an empty or absent one, a port
    /// compared as a number, an empty path "/" (5.3.3) - and none of that for another scheme; parts present in one
    /// URI alone; a URI without an RFC 3986 scheme octet for octet. The pairs come in that order (case,
    /// percent-encoding, dot segments, ports and empty paths, parts in one URI alone, IP literals, no scheme), and
    /// <see cref="Model"/> is held to each of them before the library is.
    /// </summary>
    /// <param name="a">One URI.</param>
    /// <param name="b">The other.</param>
    /// <param name="same">Whether 7.4 has them the same.</param>
    [Theory]
    [InlineData("http://crl.example.com/ca.crl", "HTTP://CRL.Example.COM/ca.crl", true)]
    [InlineData("http://crl.example.com/ca.crl", "http://crl.example.com/CA.crl", false)]
    [InlineData("http://User@crl.example.com/ca.crl", "http://user@crl.example.com/ca.crl", false)]
    [InlineData("http://[2001:DB8::1]/ca.crl", "http://[2001:db8::1]/ca.crl", true)]
    [InlineData("http://crl.example.com/ca.crl?Q=A", "http://crl.example.com/ca.crl?q=a", false)]
    [InlineData("http://crl.example.com/ca.crl#F", "http://crl.example.com/ca.crl#f", false)]
    [InlineData("http://crl.example.com/%63a.crl", "http://crl.example.com/ca.crl", true)]
    [InlineData("http://crl.example.com/a%41", "http://crl.example.com/aA", true)]
    [InlineData("http://crl.example.com/a%41", "http://crl.example.com/aa", false)]
    [InlineData("http://crl.example.com/%7Euser", "http://crl.example.com/~user", true)]
    [InlineData("http://crl.example.com/%2D%2e%5F%7e", "http://crl.example.com/-._~", true)]
    [InlineData("http://crl.example.com/a%2fb", "http://crl.example.com/a%2Fb", true)]
    [InlineData("http://crl.example.com/a%2Fb", "http://crl.example.com/a/b", false)]
    [InlineData("http://crl.example.com/a%20b", "http://crl.example.com/a b", false)]
    [InlineData("http://crl.example.com/%", "http://crl.example.com/%", true)]
    [InlineData("http://crl.example.com/%", "http://crl.example.com/%25", false)]
    [InlineData("http://crl.example.com/%4", "http://crl.example.com/%4", true)]
    [InlineData("http://crl.example.com/%G1", "http://crl.example.com/%g1", false)]
    [InlineData("http://%63rl.example.com/ca.crl", "http://CRL.example.com/ca.crl", true)]
    [InlineData("http://us%65r@crl.example.com/", "http://user@crl.example.com/", true)]
    [InlineData("http://crl.example.com/ca.crl?a=%7e", "http://crl.example.com/ca.crl?a=~", true)]
    [InlineData("http://crl.example.com/ca.crl#%7E", "http://crl.example.com/ca.crl#~", true)]
    [InlineData("http://crl.example.com/a/./b/../ca.crl", "http://crl.example.com/a/ca.crl", true)]
    [InlineData("http://crl.example.com/a/%2E%2E/ca.crl", "http://crl.example.com/ca.crl", true)]
    [InlineData("http://crl.example.com/a/.%2e/ca.crl", "http://crl.example.com/ca.crl", true)]
    [InlineData("http://crl.example.com/a/%2E./ca.crl", "http://crl.example.com/ca.crl", true)]
    [InlineData("http://crl.example.com/a/%2E/ca.crl", "http://crl.example.com/a/ca.crl", true)]
    [InlineData("http://crl.example.com/a/b/..", "http://crl.example.com/a/", true)]
    [InlineData("http://crl.example.com/a/b/.", "http://crl.example.com/a/b/", true)]
    [InlineData("http://crl.example.com/a/b/..", "http://crl.example.com/a", false)]
    [InlineData("http://crl.example.com/../../ca.crl", "http://crl.example.com/ca.crl", true)]
    [InlineData("http://crl.example.com/a/b/../../../c", "http://crl.example.com/c", true)]
    [InlineData("http://crl.example.com/a//../b", "http://crl.example.com/a/b", true)]
    [InlineData("http://crl.example.com/a//b", "http://crl.example.com/a/b", false)]
    [InlineData("http://crl.example.com/a/...", "http://crl.example.com/a", false)]
    [InlineData("http://crl.example.com/a/.b", "http://crl.example.com/a", false)]
    [InlineData("http://crl.example.com/a/%2E%2E%2E", "http://crl.example.com/a/...", true)]
    [InlineData("urn:a/../b", "urn:b", false)]
    [InlineData("x:/a/../b", "X:/b", true)]
    [InlineData("x:/a", "x:a", false)]
    [InlineData("http://crl.example.com:80/ca.crl", "http://crl.example.com/ca.crl", true)]
    [InlineData("http://crl.example.com:/ca.crl", "http://crl.example.com/ca.crl", true)]
    [InlineData("http://crl.example.com:0080/ca.crl", "http://crl.example.com:80/ca.crl", true)]
    [InlineData("http://crl.example.com:8080/ca.crl", "http://crl.example.com/ca.crl", false)]
    [InlineData("http://crl.example.com:443/ca.crl", "https://crl.example.com/ca.crl", false)]
    [InlineData("https://crl.example.com:443/ca.crl", "https://crl.example.com/ca.crl", true)]
    [InlineData("HTTPS://crl.example.com:443/ca.crl", "https://crl.example.com/ca.crl", true)]
    [InlineData("ftp://crl.example.com:21/ca.crl", "ftp://crl.example.com/ca.crl", true)]
    [InlineData("ldap://crl.example.com:389/cn=ca", "ldap://crl.example.com/cn=ca", true)]
    [InlineData("ldap://crl.example.com:636/cn=ca", "ldap://crl.example.com/cn=ca", false)]
    [InlineData("http://crl.example.com:8x/ca.crl", "http://crl.example.com:8x/ca.crl", true)]
    [InlineData("http://crl.example.com:8x/ca.crl", "http://crl.example.com/ca.crl", false)]
    [InlineData("http://crl.example.com:99999999999/ca.crl", "http://crl.example.com:99999999999/ca.crl", true)]
    [InlineData("http://crl.example.com:4294967295/ca.crl", "http://crl.example.com:04294967295/ca.crl", true)]
    [InlineData("http://crl.example.com:4294967296/ca.crl", "http://crl.example.com:04294967296/ca.crl", false)]
    [InlineData("x://crl.example.com:/ca.crl", "x://crl.example.com/ca.crl", false)]
    [InlineData("x://crl.example.com:80/ca.crl", "x://crl.example.com:080/ca.crl", false)]
    [InlineData("http://crl.example.com", "http://crl.example.com/", true)]
    [InlineData("http://crl.example.com?q", "http://crl.example.com/?q", true)]
    [InlineData("ldap://crl.example.com", "ldap://crl.example.com/", true)]
    [InlineData("x://crl.example.com", "x://crl.example.com/", false)]
    [InlineData("http:/ca.crl", "http:ca.crl", false)]
    [InlineData("http:", "http:/", false)]
    [InlineData("http://crl.example.com/ca.crl?", "http://crl.example.com/ca.crl", false)]
    [InlineData("http://crl.example.com/ca.crl#", "http://crl.example.com/ca.crl", false)]
    [InlineData("http://@crl.example.com/ca.crl", "http://crl.example.com/ca.crl", false)]
    [InlineData("http:///ca.crl", "http:/ca.crl", false)]
    [InlineData("http://crl.example.com/a?b#c", "http://crl.example.com/a?b#c", true)]
    [InlineData("http://crl.example.com/a#b?c", "http://crl.example.com/a#b?c", true)]
    [InlineData("http://crl.example.com/a#b?c", "http://crl.example.com/a?c#b", false)]
    [InlineData("http://[2001:DB8::1]:80/a", "http://[2001:db8::1]/a", true)]
    [InlineData("http://[2001:DB8::1", "http://[2001:db8::1", true)]
    [InlineData("http://[::1]x/a", "http://[::1]X/a", true)]
    [InlineData("http://[::1]x/a", "http://[::1]y/a", false)]
    [InlineData("no-scheme", "no-scheme", true)]
    [InlineData("no-scheme", "NO-SCHEME", false)]
    [InlineData("1http://crl.example.com/", "1http://crl.example.com/", true)]
    [InlineData("1http://crl.example.com/", "1HTTP://crl.example.com/", false)]
    [InlineData("ht_tp://a/%41", "ht_tp://a/A", false)]
    [InlineData("", "", true)]
    [InlineData("", "x:", false)]
    [InlineData("x:", "X:", true)]
    [Requirement("RFC5280-7.4-p6#1", "RFC5280-7.4-p6#2", "RFC5280-7.4-p11", "RFC5280-7.4-p12")]
    public void ComparesAsRfc5280SevenFourPrepares(string a, string b, bool same)
    {
        Platform.RequireLinuxX64();
        using var guardA = new GuardedBuffer();
        using var guardB = new GuardedBuffer();
        Assert.Equal(same, Model.Same(a, b));           // the model is held to the pairs too
        Assert.Equal(same, Equal(guardA, guardB, a, b));
        Assert.Equal(same, Equal(guardA, guardB, b, a));
    }

    /// <summary>
    /// Forty thousand random pairs - two renderings of one random URI, each varied in ways 7.4 erases (case,
    /// percent-encoding of unreserved characters in either hex case, dot segments and "x/.." detours, default and
    /// empty ports, an empty path), a third of them changed once in a way it may not (a character, a port, a part
    /// added or dropped) - each answered as <see cref="Model"/> answers it, both ways round, with every URI at a
    /// guard page. Both verdicts must be common (the pairs prove the "same" paths as much as the "different" ones).
    /// </summary>
    [Fact]
    [Requirement("RFC5280-7.4-p6#1", "RFC5280-7.4-p6#2", "RFC5280-7.4-p11", "RFC5280-7.4-p12")]
    public void AgreesWithTheModelOnRandomPairs()
    {
        Platform.RequireLinuxX64();
        using var guardA = new GuardedBuffer();
        using var guardB = new GuardedBuffer();
        var random = new Random(7404);
        int same = 0, pairs = 40_000;
        for (int i = 0; i < pairs; i++)
        {
            Logical uri = Logical.Random(random);
            string a = uri.Render(random);
            string b = uri.Render(random);
            if (random.Next(3) == 0)
            {
                b = Mutate(random, b);
            }

            bool expected = Model.Same(a, b);
            same += expected ? 1 : 0;
            Assert.True(expected == Equal(guardA, guardB, a, b), $"\"{a}\" against \"{b}\": the model says {expected}");
            Assert.True(expected == Equal(guardA, guardB, b, a), $"\"{b}\" against \"{a}\": the model says {expected}");
        }

        Assert.InRange(same, pairs / 4, pairs - pairs / 10);
    }

    /// <summary>
    /// Not a test: writes tests/fuzz/uri.c's seeds into the folder HTTPASM_URI_SEEDS names - run by name only
    /// (explicit). Each seed is three URIs ([a's length][a][b's length][b][c]): pairs of every rule's kind with a third
    /// that is the first again or a variant of it (percent-encoded, dot segments, ports, case, parts dropped), and 40
    /// random triples from <see cref="Logical"/>'s renderings - the same on every run (a fixed seed), so writing the
    /// seeds again changes no committed one.
    /// </summary>
    /// <exception cref="InvalidOperationException">HTTPASM_URI_SEEDS is not set.</exception>
    [Fact(Explicit = true)]
    public void WritesTheFuzzersSeeds()
    {
        string folder = Environment.GetEnvironmentVariable("HTTPASM_URI_SEEDS") ??
            throw new InvalidOperationException("HTTPASM_URI_SEEDS: the seeds' folder");
        Directory.CreateDirectory(folder);
        var triples = new List<(string A, string B, string C)>
        {
            ("http://crl.example.com/ca.crl", "HTTP://CRL.Example.COM/ca.crl", "http://crl.example.com:80/ca.crl"),
            ("http://crl.example.com/%63a.crl", "http://crl.example.com/ca.crl", "http://crl.example.com/a/../ca.crl"),
            ("http://crl.example.com/a%2fb", "http://crl.example.com/a%2Fb", "http://crl.example.com/a/b"),
            ("http://crl.example.com/a/./b/../ca.crl", "http://crl.example.com/a/%2E%2E/a/ca.crl", "http://crl.example.com/a/ca.crl"),
            ("https://crl.example.com:443/ca.crl", "https://crl.example.com:/ca.crl", "https://crl.example.com:0443/ca.crl"),
            ("ldap://crl.example.com:389/cn=ca?c?one", "ldap://crl.example.com/cn=ca?c?one", "LDAP://crl.example.com/cn=ca?c?one#x"),
            ("ftp://u:p@[2001:DB8::1]:21/f", "ftp://u:p@[2001:db8::1]/f", "ftp://U:p@[2001:db8::1]/f"),
            ("x://h:/p", "x://h/p", "X://h:/p"),
            ("http://crl.example.com", "http://crl.example.com/", "http://crl.example.com?"),
            ("urn:a/../b", "urn:b", "URN:a/../b"),
            ("http://h/%", "http://h/%25", "http://h/%4"),
            ("no-scheme", "NO-SCHEME", "1http://h/"),
            ("http://h/a?b=%7e#c", "http://h/a?b=~#c", "http://h/a?b=%7E#%63"),
            ("", "x:", ""),
        };
        var random = new Random(7405);
        for (int i = 0; i < 40; i++)
        {
            Logical uri = Logical.Random(random);
            triples.Add((uri.Render(random), uri.Render(random), Mutate(random, uri.Render(random))));
        }

        int n = 0;
        foreach ((string a, string b, string c) in triples)
        {
            byte[] octetsA = Encoding.ASCII.GetBytes(a), octetsB = Encoding.ASCII.GetBytes(b), octetsC = Encoding.ASCII.GetBytes(c);
            byte[] seed = [(byte)octetsA.Length, .. octetsA, (byte)octetsB.Length, .. octetsB, .. octetsC];
            File.WriteAllBytes(Path.Combine(folder, $"seed-{n++:D3}"), seed);
        }
    }

    /// <summary>A NULL pointer with a length of 0 is an empty URI: the same as another empty one, no other.</summary>
    [Fact]
    public void TakesNullAsAnEmptyUri()
    {
        Platform.RequireLinuxX64();
        byte* x = stackalloc byte[] { (byte)'x', (byte)':' };
        Assert.Equal(1, Native.UriEqual(null, 0, null, 0));
        Assert.Equal(0, Native.UriEqual(null, 0, x, 2));
        Assert.Equal(0, Native.UriEqual(x, 2, null, 0));
        Assert.Equal(1, Native.UriEqual(x, 2, x, 2));
    }

    /// <summary>httpasm_uri_equal over two URIs, each at the end of its own guarded page.</summary>
    /// <param name="guardA">The first URI's page.</param>
    /// <param name="guardB">The second's.</param>
    /// <param name="a">One URI (ASCII).</param>
    /// <param name="b">The other.</param>
    /// <returns>Whether the library has them the same.</returns>
    /// <exception cref="Xunit.Sdk.XunitException">The answer is neither 0 nor 1.</exception>
    private static bool Equal(GuardedBuffer guardA, GuardedBuffer guardB, string a, string b)
    {
        byte[] octetsA = Encoding.ASCII.GetBytes(a), octetsB = Encoding.ASCII.GetBytes(b);
        byte* pa = guardA.AtPageEnd(octetsA), pb = guardB.AtPageEnd(octetsB);
        int answer = Native.UriEqual(pa, (nuint)octetsA.Length, pb, (nuint)octetsB.Length);
        Assert.True(answer is 0 or 1, $"httpasm_uri_equal answered {answer}");
        return answer == 1;
    }

    /// <summary>One change 7.4 does not erase (or, by chance, one it does: the model decides): a character
    /// replaced, a segment added, the port changed, a '?' or '#' part added.</summary>
    /// <param name="random">The draws.</param>
    /// <param name="uri">A URI.</param>
    /// <returns>The URI changed.</returns>
    private static string Mutate(Random random, string uri)
    {
        const string Characters = "aAzZ09/.%?#:@[]~_-x";
        switch (random.Next(4))
        {
            case 0:
                if (uri.Length == 0)
                {
                    return "x";
                }

                int at = random.Next(uri.Length);
                return uri[..at] + Characters[random.Next(Characters.Length)] + uri[(at + 1)..];
            case 1:
                return uri + "/seg";
            case 2:
                return uri.Replace(":80", ":81", StringComparison.Ordinal).Replace("example", "examp1e", StringComparison.Ordinal);
            default:
                return uri + (random.Next(2) == 0 ? "?" : "#");
        }
    }

    /// <summary>
    /// A URI as its parts, rendered in random ways 7.4 erases: the generator of <see cref="AgreesWithTheModelOnRandomPairs"/>
    /// (a rendering may still differ from another in a way the generator did not mean - the model decides every pair).
    /// </summary>
    /// <param name="Scheme">The scheme (lower case).</param>
    /// <param name="Authority">Whether it has an authority.</param>
    /// <param name="User">The userinfo, or null.</param>
    /// <param name="Host">The host (lower case), an IP literal among them.</param>
    /// <param name="Port">The port as a number, or null for none.</param>
    /// <param name="Segments">The path's segments (rooted when an authority is there, or by Rooted).</param>
    /// <param name="Rooted">Whether a path without an authority starts with "/".</param>
    /// <param name="Query">The query, or null.</param>
    /// <param name="Fragment">The fragment, or null.</param>
    private sealed record Logical(string Scheme, bool Authority, string? User, string Host, int? Port, string[] Segments,
        bool Rooted, string? Query, string? Fragment)
    {
        /// <summary>The four schemes' default ports (RFC 5280 7.4's ldap, http, https and ftp).</summary>
        private static readonly Dictionary<string, int> Defaults = new() { ["http"] = 80, ["https"] = 443, ["ftp"] = 21, ["ldap"] = 389 };

        /// <summary>A random URI's parts, from small alphabets so two renderings often meet.</summary>
        /// <param name="random">The draws.</param>
        /// <returns>The parts.</returns>
        public static Logical Random(Random random)
        {
            string[] schemes = ["http", "https", "ftp", "ldap", "x", "urn", "h2"];
            string[] hosts = ["crl.example.com", "a.b", "[2001:db8::1]", "127.0.0.1", ""];
            string[] segments = ["a", "b", "ca.crl", "~u", "x-y_z", "", "%2f", "a%20b", "%25"];
            string scheme = schemes[random.Next(schemes.Length)];
            bool authority = random.Next(4) != 0;
            string? user = random.Next(5) == 0 ? (random.Next(2) == 0 ? "user" : "u:p") : null;
            int? port = random.Next(3) == 0 ? (random.Next(2) == 0 && Defaults.TryGetValue(scheme, out int d) ? d : random.Next(1, 70000)) : null;
            string[] path = new string[random.Next(0, 4)];
            for (int i = 0; i < path.Length; i++)
            {
                path[i] = segments[random.Next(segments.Length)];
            }

            string? query = random.Next(3) == 0 ? (random.Next(2) == 0 ? "a=b" : "") : null;
            string? fragment = random.Next(4) == 0 ? "f~" : null;
            return new Logical(scheme, authority, user, hosts[random.Next(hosts.Length)], port, path, random.Next(2) == 0, query, fragment);
        }

        /// <summary>One rendering: the scheme's and host's letters in random case, unreserved characters randomly
        /// percent-encoded (either hex case), "." and "x/.." detours in the path, "." and ".." themselves sometimes as
        /// "%2E" forms, the four schemes' default port written out, left empty or left out, an empty path as "/".</summary>
        /// <param name="random">The draws.</param>
        /// <returns>The URI.</returns>
        public string Render(Random random)
        {
            var text = new StringBuilder();
            text.Append(RandomCase(random, Scheme)).Append(':');
            bool known = Defaults.TryGetValue(Scheme, out int defaultPort);
            if (Authority)
            {
                text.Append("//");
                if (User is not null)
                {
                    text.Append(Encode(random, User)).Append('@');
                }

                text.Append(Host.StartsWith('[') ? RandomCase(random, Host) : Encode(random, RandomCase(random, Host)));
                if (Port is int port)
                {
                    text.Append(known && port == defaultPort ? random.Next(3) switch { 0 => "", 1 => ":", _ => ":" + port } : ":" + (random.Next(4) == 0 ? "0" : "") + port);
                }
                else if (known && random.Next(4) == 0)
                {
                    text.Append(random.Next(2) == 0 ? ":" : ":" + defaultPort);
                }
            }

            bool rooted = Authority || Rooted;
            if (Segments.Length == 0)
            {
                if (rooted && (!Authority || !known || random.Next(2) == 0))
                {
                    text.Append('/');
                }
            }
            else
            {
                for (int i = 0; i < Segments.Length; i++)
                {
                    if (i > 0 || rooted)
                    {
                        text.Append('/');
                    }

                    if (rooted && random.Next(4) == 0)
                    {
                        text.Append(random.Next(2) == 0 ? Dot(random) + "/" : "detour/" + Dot(random) + Dot(random) + "/");
                    }

                    text.Append(Encode(random, Segments[i]));
                }
            }

            if (Query is not null)
            {
                text.Append('?').Append(Encode(random, Query));
            }

            if (Fragment is not null)
            {
                text.Append('#').Append(Encode(random, Fragment));
            }

            return text.ToString();
        }

        /// <summary>A ".": as it is or as "%2E"/"%2e".</summary>
        /// <param name="random">The draws.</param>
        /// <returns>The dot.</returns>
        private static string Dot(Random random) => random.Next(3) switch { 0 => "%2E", 1 => "%2e", _ => "." };

        /// <summary>Letters in random case.</summary>
        /// <param name="random">The draws.</param>
        /// <param name="text">The text.</param>
        /// <returns>The text, its letters each upper or lower.</returns>
        private static string RandomCase(Random random, string text) =>
            string.Concat(text.Select(c => char.IsAsciiLetter(c) && random.Next(2) == 0 ? char.ToUpperInvariant(c) : c));

        /// <summary>Each unreserved character percent-encoded at random, in either hex case (a '%' already there
        /// and what follows it left as they are).</summary>
        /// <param name="random">The draws.</param>
        /// <param name="text">The text.</param>
        /// <returns>The text so encoded.</returns>
        private static string Encode(Random random, string text)
        {
            var output = new StringBuilder();
            for (int i = 0; i < text.Length; i++)
            {
                char c = text[i];
                if (c == '%' && i + 2 < text.Length)
                {
                    output.Append(text, i, 3);
                    i += 2;
                    continue;
                }

                bool unreserved = char.IsAsciiLetterOrDigit(c) || c is '-' or '.' or '_' or '~';
                if (unreserved && random.Next(5) == 0)
                {
                    string hex = ((int)c).ToString("X2", System.Globalization.CultureInfo.InvariantCulture);
                    output.Append('%').Append(random.Next(2) == 0 ? hex : hex.ToLowerInvariant());
                }
                else
                {
                    output.Append(c);
                }
            }

            return output.ToString();
        }
    }

    /// <summary>
    /// RFC 3986 and 3987's normalizations as RFC 5280 7.4 lists them, written apart from the assembly: a URI parsed by
    /// Appendix B's regular expression, its scheme checked against 3.1's grammar (else the URI is compared octet for
    /// octet), then made canonical - the scheme and host lower case, every part's characters percent-normalized (a
    /// token list: an unreserved "%XX" its character, any other "%XX" an encoded octet, distinct from every
    /// character), the path's dot segments removed by 5.2.4's algorithm over the list, the four schemes' ports and
    /// empty paths normalized (6.2.3) - and two URIs are the same when their canonical forms are.
    /// </summary>
    internal static class Model
    {
        /// <summary>Appendix B's regular expression: scheme (2), authority (4), path (5), query (7), fragment (9).</summary>
        private static readonly Regex Parts = new(@"^(([^:/?#]+):)?(//([^/?#]*))?([^?#]*)(\?([^#]*))?(#(.*))?$", RegexOptions.Singleline);

        /// <summary>RFC 3986 3.1's scheme.</summary>
        private static readonly Regex Scheme = new(@"^[A-Za-z][A-Za-z0-9+.\-]*$");

        /// <summary>The four schemes' default ports.</summary>
        private static readonly Dictionary<string, long> Defaults = new() { ["http"] = 80, ["https"] = 443, ["ftp"] = 21, ["ldap"] = 389 };

        /// <summary>Whether 7.4 has two URIs the same.</summary>
        /// <param name="a">One URI.</param>
        /// <param name="b">The other.</param>
        /// <returns>True when their canonical forms are equal (or, without schemes, their octets).</returns>
        public static bool Same(string a, string b)
        {
            string? ca = Canonical(a), cb = Canonical(b);
            return ca is null || cb is null ? string.Equals(a, b, StringComparison.Ordinal) : ca == cb;
        }

        /// <summary>A URI's canonical form, or null when it has no RFC 3986 scheme.</summary>
        /// <param name="uri">The URI.</param>
        /// <returns>The form: every part's normalized tokens, each part tagged so no two parts run together.</returns>
        private static string? Canonical(string uri)
        {
            Match m = Parts.Match(uri);
            if (!m.Success || !m.Groups[2].Success || !Scheme.IsMatch(m.Groups[2].Value))
            {
                return null;
            }

            string scheme = m.Groups[2].Value.ToLowerInvariant();
            bool known = Defaults.TryGetValue(scheme, out long defaultPort);
            var form = new StringBuilder("S:").Append(scheme);
            bool authority = m.Groups[3].Success;
            if (authority)
            {
                string text = m.Groups[4].Value;
                int at = text.LastIndexOf('@');
                form.Append("|U:").Append(at < 0 ? "-" : Show(Tokens(text[..at])));
                string rest = at < 0 ? text : text[(at + 1)..];
                string host;
                string? port = null;
                if (rest.StartsWith('['))
                {
                    int close = rest.IndexOf(']');
                    if (close < 0)
                    {
                        host = rest;
                    }
                    else if (close + 1 < rest.Length && rest[close + 1] == ':')
                    {
                        host = rest[..(close + 1)];
                        port = rest[(close + 2)..];
                    }
                    else
                    {
                        host = rest;
                    }
                }
                else
                {
                    int colon = rest.IndexOf(':');
                    host = colon < 0 ? rest : rest[..colon];
                    port = colon < 0 ? null : rest[(colon + 1)..];
                }

                form.Append("|H:").Append(Show(Tokens(host).Select(t => t is >= 'A' and <= 'Z' ? t | 0x20 : t)));
                form.Append("|P:").Append(Port(known, defaultPort, port));
            }

            List<int> path = Tokens(m.Groups[5].Value);
            if (path.Count == 0 && known && authority)
            {
                path.Add('/');
            }

            if (path.Count > 0 && path[0] == '/')
            {
                path = RemoveDotSegments(path);
            }

            form.Append("|A:").Append(authority ? '1' : '0').Append("|R:").Append(Show(path));
            form.Append("|Q:").Append(m.Groups[6].Success ? Show(Tokens(m.Groups[7].Value)) : "-");
            form.Append("|F:").Append(m.Groups[8].Success ? Show(Tokens(m.Groups[9].Value)) : "-");
            return form.ToString();
        }

        /// <summary>A port's canonical form: for the four schemes a number (the default for an empty or absent
        /// port) unless it holds more than digits or exceeds 2^32 - 1; otherwise its text, or "-" for no ':'.</summary>
        /// <param name="known">Whether the scheme is one of the four.</param>
        /// <param name="defaultPort">Its default port.</param>
        /// <param name="port">The port's text after the ':', or null without one.</param>
        /// <returns>The form.</returns>
        private static string Port(bool known, long defaultPort, string? port)
        {
            if (known)
            {
                if (string.IsNullOrEmpty(port))
                {
                    return "#" + defaultPort;
                }

                if (port.All(char.IsAsciiDigit))
                {
                    string digits = port.TrimStart('0');
                    if (digits.Length == 0)
                    {
                        return "#0";
                    }

                    if (digits.Length <= 10 && long.Parse(digits, System.Globalization.CultureInfo.InvariantCulture) <= uint.MaxValue)
                    {
                        return "#" + long.Parse(digits, System.Globalization.CultureInfo.InvariantCulture);
                    }
                }
            }

            return port is null ? "-" : "'" + port;
        }

        /// <summary>RFC 3986 2.1 and 6.2.2.2 over a part's characters: each a token - a character, or for "%XX"
        /// (two hex digits) the character when it is unreserved, else 0x100 + its octet; a '%' without two hex
        /// digits after it is the character '%'.</summary>
        /// <param name="text">The part.</param>
        /// <returns>Its tokens.</returns>
        private static List<int> Tokens(string text)
        {
            var tokens = new List<int>();
            for (int i = 0; i < text.Length; i++)
            {
                if (text[i] == '%' && i + 2 < text.Length + 0 && Uri.IsHexDigit(text[i + 1]) && Uri.IsHexDigit(text[i + 2]))
                {
                    int octet = Convert.ToInt32(text.Substring(i + 1, 2), 16);
                    char c = (char)octet;
                    tokens.Add(char.IsAsciiLetterOrDigit(c) || c is '-' or '.' or '_' or '~' ? octet : 0x100 + octet);
                    i += 2;
                }
                else
                {
                    tokens.Add(text[i]);
                }
            }

            return tokens;
        }

        /// <summary>RFC 3986 5.2.4's remove_dot_segments, as written there (input and output buffers, rules A to E),
        /// over a rooted path's tokens.</summary>
        /// <param name="input">The path's tokens; its first is '/'.</param>
        /// <returns>The path with its dot segments removed.</returns>
        private static List<int> RemoveDotSegments(List<int> input)
        {
            var output = new List<int>();
            var rest = new List<int>(input);
            static bool Starts(List<int> s, string p) => s.Count >= p.Length && p.Select((c, i) => s[i] == c).All(x => x);
            static bool Is(List<int> s, string p) => s.Count == p.Length && Starts(s, p);
            while (rest.Count > 0)
            {
                if (Starts(rest, "../"))
                {
                    rest.RemoveRange(0, 3);
                }
                else if (Starts(rest, "./"))
                {
                    rest.RemoveRange(0, 2);
                }
                else if (Starts(rest, "/./"))
                {
                    rest.RemoveRange(0, 2);
                }
                else if (Is(rest, "/."))
                {
                    rest = ['/'];
                }
                else if (Starts(rest, "/../") || Is(rest, "/.."))
                {
                    rest = Starts(rest, "/../") ? rest.GetRange(3, rest.Count - 3) : ['/'];
                    int last = output.LastIndexOf('/');
                    output.RemoveRange(last < 0 ? 0 : last, output.Count - (last < 0 ? 0 : last));
                }
                else if (Is(rest, ".") || Is(rest, ".."))
                {
                    rest.Clear();
                }
                else
                {
                    int next = rest.IndexOf('/', rest[0] == '/' ? 1 : 0);
                    int take = next < 0 ? rest.Count : next;
                    output.AddRange(rest.GetRange(0, take));
                    rest.RemoveRange(0, take);
                }
            }

            return output;
        }

        /// <summary>Tokens as text no two lists share unless they are equal (each token in hex, comma-separated).</summary>
        /// <param name="tokens">The tokens.</param>
        /// <returns>The text.</returns>
        private static string Show(IEnumerable<int> tokens) => string.Join(',', tokens.Select(t => t.ToString("X", System.Globalization.CultureInfo.InvariantCulture)));
    }
}
