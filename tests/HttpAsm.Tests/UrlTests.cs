using System.Numerics;
using System.Runtime.CompilerServices;
using System.Text;
using System.Text.RegularExpressions;

namespace HttpAsm.Tests;

/// <summary>
/// The http URI reader (M3 step 7d: semantics/url.asm's httpasm_url_read), which turns what a certificate's CRL
/// distribution points and authority information access name into a host, a port and a request target for the
/// library's own client. Its answers are held three ways: explicit vectors (each one also checked against the
/// reference, so the reference is held to them too), every octet in every part of a URI, and twenty thousand
/// mutated URIs - each against <see cref="Reference"/>, RFC 3986's grammar written out as regular expressions from
/// its ABNF, independently of the assembly. Every URI sits at the end of a page a guard page follows, so a read past
/// its last octet kills the run instead of passing.
/// </summary>
public sealed unsafe class UrlTests
{
    /// <summary>httpasm_url_read's flag: the URI's path is empty, so the request's target is "/" then the target.</summary>
    internal const int Slash = 1;

    /// <summary>httpasm_url_read's flag: the host is an IPv4address, its address in <see cref="ReadUri.Address"/>.</summary>
    internal const int Ipv4 = 2;

    /// <summary>What the reader made of a URI, its pointers turned into text (Latin-1) and checked to lie inside it.</summary>
    /// <param name="Result">0, -1 or -2.</param>
    /// <param name="Host">The host's octets, or null on failure.</param>
    /// <param name="Target">The target's octets, or null on failure.</param>
    /// <param name="Address">The IPv4 address (network order: its first octet lowest), or 0.</param>
    /// <param name="Port">The port, or 0 on failure.</param>
    /// <param name="Flags">HTTPASM_URL_* bits.</param>
    internal sealed record ReadUri(int Result, string? Host, string? Target, uint Address, int Port, int Flags);

    // ---- the reader, from managed code ------------------------------------------------------------------------

    /// <summary>Reads a URI given as Latin-1 text.</summary>
    /// <param name="uri">The URI; each char one octet.</param>
    /// <returns>What the reader made of it.</returns>
    internal static ReadUri Read(string uri) => Read(Encoding.Latin1.GetBytes(uri));

    /// <summary>Reads a URI placed at the end of a page a guard page follows (a longer one: in native memory
    /// without the guard), and checks the struct the reader wrote: on failure all zeros, on success pointers
    /// inside the URI.</summary>
    /// <param name="uri">The URI's octets.</param>
    /// <returns>What the reader made of it.</returns>
    /// <exception cref="Xunit.Sdk.XunitException">The struct breaks the contract (a stray octet on failure, a
    /// pointer outside the URI).</exception>
    internal static ReadUri Read(byte[] uri)
    {
        using var guard = new GuardedBuffer();
        return Read(guard, uri);
    }

    /// <summary>Reads a URI through a guard the caller keeps (the differential reuses one for every URI).</summary>
    /// <param name="guard">The guard pages; the URI is copied to the end of the first.</param>
    /// <param name="uri">The URI's octets, a page at most.</param>
    /// <returns>What the reader made of it.</returns>
    /// <exception cref="Xunit.Sdk.XunitException">The struct breaks the contract.</exception>
    private static ReadUri Read(GuardedBuffer guard, byte[] uri)
    {
        byte* at = guard.AtPageEnd(uri);
        Url url;
        // Filled first, so a field the reader forgot to write shows as 0xA5 octets.
        new Span<byte>(&url, sizeof(Url)).Fill(0xA5);
        int result = Native.UrlRead(&url, at, (nuint)uri.Length);
        if (result != 0)
        {
            Assert.True(new ReadOnlySpan<byte>(&url, sizeof(Url)).IndexOfAnyExcept((byte)0) < 0,
                $"the url is not all zeros after {result}");
            return new ReadUri(result, null, null, 0, 0, 0);
        }

        long host = url.Host - at, target = url.Target - at;
        Assert.True(host >= 0 && host + url.HostLength <= uri.Length, "the host lies outside the URI");
        Assert.True(target >= 0 && target + url.TargetLength <= uri.Length, "the target lies outside the URI");
        return new ReadUri(0, Encoding.Latin1.GetString(uri, (int)host, (int)url.HostLength),
            Encoding.Latin1.GetString(uri, (int)target, (int)url.TargetLength), url.Address, url.Port, url.Flags);
    }

    // ---- the reference: RFC 3986's ABNF, written out ----------------------------------------------------------

    /// <summary>RFC 3986 2.3's unreserved octets, as a character-class body.</summary>
    private const string Unreserved = @"A-Za-z0-9\-._~";

    /// <summary>RFC 3986 2.2's sub-delims, as a character-class body.</summary>
    private const string SubDelims = @"!$&'()*+,;=";

    /// <summary>pct-encoded = "%" HEXDIG HEXDIG (RFC 3986 2.1).</summary>
    private const string Pct = "%[0-9A-Fa-f]{2}";

    /// <summary>pchar = unreserved / pct-encoded / sub-delims / ":" / "@" (RFC 3986 3.3).</summary>
    private const string Pchar = $"(?:[{Unreserved}{SubDelims}:@]|{Pct})";

    /// <summary>dec-octet (RFC 3986 3.2.2): 0 to 255, no leading zero.</summary>
    private const string DecOctet = "(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9][0-9]|[0-9])";

    /// <summary>IPv4address = dec-octet "." dec-octet "." dec-octet "." dec-octet.</summary>
    private const string Ipv4Address = $@"{DecOctet}\.{DecOctet}\.{DecOctet}\.{DecOctet}";

    /// <summary>h16 = 1*4HEXDIG.</summary>
    private const string H16 = "[0-9A-Fa-f]{1,4}";

    /// <summary>ls32 = ( h16 ":" h16 ) / IPv4address.</summary>
    private const string Ls32 = $"(?:{H16}:{H16}|{Ipv4Address})";

    /// <summary>IPv6address: RFC 3986 3.2.2's nine alternatives, as written there.</summary>
    private static readonly string Ipv6Address = "(?:" + string.Join("|",
        $"(?:{H16}:){{6}}{Ls32}",
        $"::(?:{H16}:){{5}}{Ls32}",
        $"(?:{H16})?::(?:{H16}:){{4}}{Ls32}",
        $"(?:(?:{H16}:){{0,1}}{H16})?::(?:{H16}:){{3}}{Ls32}",
        $"(?:(?:{H16}:){{0,2}}{H16})?::(?:{H16}:){{2}}{Ls32}",
        $"(?:(?:{H16}:){{0,3}}{H16})?::{H16}:{Ls32}",
        $"(?:(?:{H16}:){{0,4}}{H16})?::{Ls32}",
        $"(?:(?:{H16}:){{0,5}}{H16})?::{H16}",
        $"(?:(?:{H16}:){{0,6}}{H16})?::") + ")";

    /// <summary>The scheme and its ":" (RFC 3986 3.1).</summary>
    private static readonly Regex Scheme = new(@"\A[A-Za-z][A-Za-z0-9+\-.]*:", RegexOptions.CultureInvariant);

    /// <summary>An authority without userinfo: host [ ":" port ], the host an IP-literal or a reg-name (an
    /// IPv4address is a reg-name too, syntactically).</summary>
    internal static readonly Regex Authority = new(
        $@"\A(?<host>\[(?:{Ipv6Address}|v[0-9A-Fa-f]+\.[{Unreserved}{SubDelims}:]+)\]|(?:[{Unreserved}{SubDelims}]|{Pct})*)(?::(?<port>[0-9]*))?\z",
        RegexOptions.CultureInvariant);

    /// <summary>path-abempty [ "?" query ] [ "#" fragment ].</summary>
    private static readonly Regex Rest = new($@"\A(?:/{Pchar}*)*(?:\?(?:{Pchar}|[/?])*)?(?:#(?:{Pchar}|[/?])*)?\z",
        RegexOptions.CultureInvariant);

    /// <summary>An IPv4address, whole.</summary>
    private static readonly Regex Ipv4Host = new($@"\A{Ipv4Address}\z", RegexOptions.CultureInvariant);

    /// <summary>
    /// What httpasm_url_read must answer, from RFC 3986's grammar and the reader's documented rules alone: a scheme
    /// or -1; another scheme -2; "//"; no userinfo; host [ ":" port ] with a host, a port of 1 to 65535 or empty;
    /// the path, query and fragment by their ABNF; then -2 for an IP-literal or a pct-encoded host, else the parts.
    /// </summary>
    /// <param name="uri">The URI as Latin-1 text.</param>
    /// <returns>The expected answer.</returns>
    internal static ReadUri Reference(string uri)
    {
        ReadUri Malformed() => new(-1, null, null, 0, 0, 0);
        Match scheme = Scheme.Match(uri);
        if (!scheme.Success)
        {
            return Malformed();
        }

        if (!scheme.Value.Equals("http:", StringComparison.OrdinalIgnoreCase))
        {
            return new ReadUri(-2, null, null, 0, 0, 0);
        }

        string afterScheme = uri[scheme.Length..];
        if (!afterScheme.StartsWith("//", StringComparison.Ordinal))
        {
            return Malformed();
        }

        string hierarchy = afterScheme[2..];
        int authorityEnd = hierarchy.IndexOfAny(['/', '?', '#']);
        string authority = authorityEnd < 0 ? hierarchy : hierarchy[..authorityEnd];
        string rest = authorityEnd < 0 ? "" : hierarchy[authorityEnd..];
        // userinfo: an "@" in the authority (no host or port holds one) - refused (RFC 9110 4.2.4)
        Match parts = Authority.Match(authority);
        if (authority.Contains('@') || !parts.Success || parts.Groups["host"].Value.Length == 0 || !Rest.IsMatch(rest))
        {
            return Malformed();
        }

        int port = 80;
        string digits = parts.Groups["port"].Value;
        if (digits.Length > 0)
        {
            BigInteger value = BigInteger.Parse(digits);
            if (value < 1 || value > 65535)
            {
                return Malformed();
            }

            port = (int)value;
        }

        string host = parts.Groups["host"].Value;
        if (host.StartsWith('[') || host.Contains('%'))
        {
            return new ReadUri(-2, null, null, 0, 0, 0);
        }

        int fragment = rest.IndexOf('#');
        string target = fragment < 0 ? rest : rest[..fragment];
        int flags = target.StartsWith('/') ? 0 : Slash;
        uint address = 0;
        if (Ipv4Host.IsMatch(host))
        {
            flags |= Ipv4;
            byte[] octets = host.Split('.').Select(byte.Parse).ToArray();
            address = BitConverter.ToUInt32(octets); // the first octet lowest: network order in memory
        }

        return new ReadUri(0, host, target, address, port, flags);
    }

    // ---- the structure ----------------------------------------------------------------------------------------

    /// <summary>httpasm_url is the size the header gives it, in .NET's copy too (httpasm_struct_size 72; the table goes
    /// on with the fetch's structures, whose class checks them and the table's end).</summary>
    [Fact]
    public void SizesItsStructureAsTheHeaderSays()
    {
        Platform.RequireLinuxX64();
        Assert.Equal(32u, Native.StructSize(72));
        Assert.Equal((uint)Unsafe.SizeOf<Url>(), Native.StructSize(72));
    }

    // ---- explicit vectors -------------------------------------------------------------------------------------

    /// <summary>http URIs read whole: host, port, target, flags, address (each vector also the reference's).</summary>
    public static TheoryData<string, string, int, string, int, uint> HttpUris => new()
    {
        // the shapes CRL distribution points and AIA use
        { "http://crl.example.com/ca.crl", "crl.example.com", 80, "/ca.crl", 0, 0 },
        { "http://ocsp.example.com", "ocsp.example.com", 80, "", Slash, 0 },
        { "http://ocsp.example.com/", "ocsp.example.com", 80, "/", 0, 0 },
        { "http://pki.example.com:8080/a/b/c.p7c", "pki.example.com", 8080, "/a/b/c.p7c", 0, 0 },
        // the scheme is case-insensitive (RFC 3986 3.1); the host's case is kept
        { "HTTP://Example.COM/X", "Example.COM", 80, "/X", 0, 0 },
        { "hTtP://h/", "h", 80, "/", 0, 0 },
        // ports: empty is the default (RFC 3986 3.2.3), leading zeros are digits, 1 and 65535 the edges
        { "http://h:/", "h", 80, "/", 0, 0 },
        { "http://h:0080/", "h", 80, "/", 0, 0 },
        { "http://h:000000000000000000000080/", "h", 80, "/", 0, 0 },
        { "http://h:1", "h", 1, "", Slash, 0 },
        { "http://h:65535/", "h", 65535, "/", 0, 0 },
        // the query without a path, the fragment dropped
        { "http://h?x=1", "h", 80, "?x=1", Slash, 0 },
        { "http://h/p?q#f", "h", 80, "/p?q", 0, 0 },
        { "http://h#f", "h", 80, "", Slash, 0 },
        { "http://h/#", "h", 80, "/", 0, 0 },
        { "http://h/p?#", "h", 80, "/p?", 0, 0 },
        { "http://h/a/b?c/d?e#f/g?h", "h", 80, "/a/b?c/d?e", 0, 0 },
        // every octet a path and a query hold as is; pct-encodings kept as written
        { "http://h/!$&'()*+,;=:@-._~", "h", 80, "/!$&'()*+,;=:@-._~", 0, 0 },
        { "http://h/a%2Fb%41%7e?%3D", "h", 80, "/a%2Fb%41%7e?%3D", 0, 0 },
        { "http://h//x", "h", 80, "//x", 0, 0 },
        // a reg-name's octets
        { "http://a-b.c_d~e!$&'()*+,;=/", "a-b.c_d~e!$&'()*+,;=", 80, "/", 0, 0 },
        { "http://h./", "h.", 80, "/", 0, 0 },
        // IPv4address: four dec-octets (RFC 3986 3.2.2), the address in network order
        { "http://1.2.3.4/", "1.2.3.4", 80, "/", Ipv4, 0x04030201u },
        { "http://0.0.0.0/", "0.0.0.0", 80, "/", Ipv4, 0u },
        { "http://255.255.255.255:65535", "255.255.255.255", 65535, "", Ipv4 | Slash, 0xFFFFFFFFu },
        { "http://127.0.0.1:8080/x", "127.0.0.1", 8080, "/x", Ipv4, 0x0100007Fu },
        { "http://10.200.30.4", "10.200.30.4", 80, "", Ipv4 | Slash, 0x041EC80Au },
        // not IPv4address by the grammar: reg-names, for a resolver (whose policy then judges the address)
        { "http://01.2.3.4/", "01.2.3.4", 80, "/", 0, 0 },
        { "http://1.2.3/", "1.2.3", 80, "/", 0, 0 },
        { "http://1.2.3.4.5/", "1.2.3.4.5", 80, "/", 0, 0 },
        { "http://256.1.1.1/", "256.1.1.1", 80, "/", 0, 0 },
        { "http://1.2.3.04/", "1.2.3.04", 80, "/", 0, 0 },
        { "http://1.2.3.4./", "1.2.3.4.", 80, "/", 0, 0 },
        { "http://1..2.3/", "1..2.3", 80, "/", 0, 0 },
        { "http://.1.2.3/", ".1.2.3", 80, "/", 0, 0 },
        { "http://1.2.3.400/", "1.2.3.400", 80, "/", 0, 0 },
        { "http://1.2.3.2555/", "1.2.3.2555", 80, "/", 0, 0 },
        { "http://0x7f.0.0.1/", "0x7f.0.0.1", 80, "/", 0, 0 },
        { "http://2130706433/", "2130706433", 80, "/", 0, 0 },
        { "http://127.1/", "127.1", 80, "/", 0, 0 },
        { "http://1.2.3.4a/", "1.2.3.4a", 80, "/", 0, 0 },
        { "http://a1.2.3.4/", "a1.2.3.4", 80, "/", 0, 0 },
    };

    /// <summary>
    /// Each http URI reads into its parts: the host as written (case kept, no port), the port or 80, the path and
    /// query without the fragment, HTTPASM_URL_SLASH for an empty path, and HTTPASM_URL_IPV4 with the address for
    /// a host that is an IPv4address by RFC 3986's grammar - only then: "01.2.3.4", "127.1" and "2130706433" are
    /// reg-names, which a resolver may still read as addresses (the fetcher judges the address it connects to).
    /// </summary>
    /// <param name="uri">The URI.</param>
    /// <param name="host">The host expected.</param>
    /// <param name="port">The port expected.</param>
    /// <param name="target">The target expected.</param>
    /// <param name="flags">The flags expected.</param>
    /// <param name="address">The address expected (0 without HTTPASM_URL_IPV4).</param>
    [Theory]
    [MemberData(nameof(HttpUris))]
    [Requirement("RFC9110-4.2.1-2")]
    public void ReadsHttpUrisIntoTheirParts(string uri, string host, int port, string target, int flags, uint address)
    {
        Platform.RequireLinuxX64();
        var expected = new ReadUri(0, host, target, address, port, flags);
        Assert.Equal(expected, Reference(uri));
        Assert.Equal(expected, Read(uri));
    }

    /// <summary>What is no http URI: each answered -1.</summary>
    public static TheoryData<string> Malformed => new()
    {
        // no scheme
        "", "h", "http", "//h/", ":http://h/", "1http://h/", "ht~tp://h/", "ht tp://h/", "-http://h/",
        // http without its "//" authority
        "http:", "http:/", "http:/h/", "http:h", "http:?x", "HTTP:x",
        // an empty host (RFC 9110 4.2.1)
        "http://", "http:///", "http://?x", "http://#f", "http://:80/", "http://:/",
        // userinfo (RFC 9110 4.2.4)
        "http://@h/", "http://u@h/", "http://u:p@h/", "http://h@/", "http://a@b@c/",
        // ports
        "http://h:0/", "http://h:00000/", "http://h:65536/", "http://h:99999999999999999999/", "http://h:8a/",
        "http://h:-1/", "http://h:+1/", "http://h:1:2/", "http://h::/", "http://[::1]:0/", "http://[::1]:65536/",
        // octets a host does not hold
        "http://exa mple/", "http://a[b/", "http://a]b/", "http://a\"b/", "http://a{b/", "http://a\\b/",
        "http://a\0b/", "http://a\tb/", "http://h\u00e9/", "http://h%/", "http://h%4/", "http://h%zz/", "http://h%g1/",
        // IP-literals that are none
        "http://[/", "http://[]/", "http://[::1/", "http://[::1]x/", "http://[1.2.3.4]/", "http://[::1%25eth0]/",
        "http://[v1.]/", "http://[v.x]/", "http://[::g]/",
        // the path, the query and the fragment
        "http://h/ a", "http://h/a b", "http://h/[", "http://h/]", "http://h/a\"b", "http://h/{", "http://h/^",
        "http://h/|", "http://h/`", "http://h/\\", "http://h/\u007f", "http://h/\u0080", "http://h/\u00ff",
        "http://h/%", "http://h/%4", "http://h/%4g", "http://h/%g4", "http://h/%%41", "http://h/?%", "http://h/?a b",
        "http://h/#%", "http://h/#a b", "http://h/#a#b", "http://h##", "http://h/#[", "http://h/?[",
        // a malformed rest outweighs a host the library would pass over
        "http://[::1]/a b", "http://h%41/%", "http://[::1]/#a#b",
    };

    /// <summary>
    /// Each of these is no http URI - no scheme, no "//", no host, a userinfo (refused as RFC 9110 4.2.4 advises: it
    /// hides the real authority behind a lookalike), a port of 0 or past 65535, an octet some part may not hold, a
    /// broken pct-encoding, a second "#" - and is answered -1 with the struct all zeros, even where the host is one
    /// the reader would otherwise pass over as -2.
    /// </summary>
    /// <param name="uri">The URI.</param>
    [Theory]
    [MemberData(nameof(Malformed))]
    [Requirement("RFC9110-4.2.1-2", "RFC9110-4.2.1-4#2", "RFC9110-4.2.4-4")]
    public void RefusesWhatIsNoHttpUri(string uri)
    {
        Platform.RequireLinuxX64();
        var expected = new ReadUri(-1, null, null, 0, 0, 0);
        Assert.Equal(expected, Reference(uri));
        Assert.Equal(expected, Read(uri));
    }

    /// <summary>URIs the library does not fetch: each answered -2.</summary>
    public static TheoryData<string> NotFetched => new()
    {
        // other schemes, their rest unread (RFC 5280 4.2.1.13 and 4.2.2.1 name http, ldap and ftp)
        "https://h/", "HTTPS://h/", "ldap://ldap.example.com/cn=CA,o=Example?certificateRevocationList;binary",
        "ftp://h/a.crl", "httpx://h/", "htt://h/", "http+s://h/", "a:", "x:y z", "h-t.tp:", "file:///etc/passwd",
        // http URIs whose host is an IP-literal (the client connects over IPv4)
        "http://[::1]/", "http://[::1]:8080/x", "http://[2001:DB8::8:800:200C:417A]", "http://[::FFFF:1.2.3.4]/",
        "http://[v7.a:b]/", "http://[fe80::1]:/",
        // or a reg-name with a pct-encoding (a resolver takes names; IDNA is not made)
        "http://ex%61mple.com/", "http://%31%32%37.0.0.1/", "http://h%2Fevil/", "http://h%00/", "http://%C3%A9.example/",
    };

    /// <summary>
    /// Another scheme is passed over with its rest unread (an https fetch would need a validation of its own, the
    /// chicken-and-egg RFC 5280 avoids with http; LDAP is not spoken), and an http URI valid whole whose host the
    /// client cannot reach - an IP-literal, or a reg-name with a pct-encoding that would need decoding (and IDNA)
    /// before any resolver - is answered -2, the struct all zeros. "%2F" and "%00" in particular never reach a
    /// resolver as "/" or a NUL.
    /// </summary>
    /// <param name="uri">The URI.</param>
    [Theory]
    [MemberData(nameof(NotFetched))]
    [Requirement("RFC9110-4.2.1-2")]
    public void PassesOverUrisItDoesNotFetch(string uri)
    {
        Platform.RequireLinuxX64();
        var expected = new ReadUri(-2, null, null, 0, 0, 0);
        Assert.Equal(expected, Reference(uri));
        Assert.Equal(expected, Read(uri));
    }

    /// <summary>
    /// The reader reads uri[0..length) only: a null URI of length 0 is -1 without a read, a length past 4 GiB is -1
    /// before any octet is read (the struct's lengths are uint32s), and a URI cut at each of its octets answers what
    /// the reference answers for the prefix - each prefix at a page's end, so a read past it faults.
    /// </summary>
    [Fact]
    public void ReadsOnlyTheOctetsItIsGiven()
    {
        Platform.RequireLinuxX64();
        Url url;
        Assert.Equal(-1, Native.UrlRead(&url, null, 0));
        // a valid URI at a page's end, its length claimed past 4 GiB: refused before any octet is read - a reader
        // that went on would read the URI, then fault on the guard page after it
        using (var guard = new GuardedBuffer())
        {
            byte* at = guard.AtPageEnd("http://h/a"u8);
            nuint past4GiB = unchecked((nuint)uint.MaxValue + 1); // (x64 only, so 64 bits: no wrap)
            Assert.Equal(-1, Native.UrlRead(&url, at, past4GiB));
            Assert.Equal(-1, Native.UrlRead(&url, at, nuint.MaxValue));
        }
        Assert.True(new ReadOnlySpan<byte>(&url, sizeof(Url)).IndexOfAnyExcept((byte)0) < 0);
        foreach (string uri in new[] { "http://user@[::1]:65535/a%41?b#c", "http://1.2.3.4:80/x?y#z", "https://h/", "http://h%41/" })
        {
            for (int cut = 0; cut <= uri.Length; cut++)
            {
                string prefix = uri[..cut];
                Assert.True(Reference(prefix) == Read(prefix), $"\"{prefix}\"");
            }
        }
    }

    // ---- every octet, every part ------------------------------------------------------------------------------

    /// <summary>
    /// Every octet, 0 to 255, in every part of a URI - the scheme, the host (alone, between letters, before a port),
    /// the port, the path, the query, the fragment, and after a "%" there - answers what the reference answers:
    /// 2,560 URIs that hold each class of RFC 3986's octets at each place the grammar treats differently.
    /// </summary>
    [Fact]
    public void ReadsEveryOctetInEveryPartAsTheGrammarSays()
    {
        Platform.RequireLinuxX64();
        string[] shapes =
        [
            "h{0}tp://h/", "http{0}//h/", "http://{0}/", "http://a{0}b/", "http://a{0}:80/", "http://h:8{0}/", "http://h/a{0}b",
            "http://h/?a{0}b", "http://h/#a{0}b", "http://h/%4{0}",
        ];
        var differences = new List<string>();
        using var guard = new GuardedBuffer();
        foreach (string shape in shapes)
        {
            for (int octet = 0; octet < 256; octet++)
            {
                string uri = string.Format(shape, (char)octet);
                ReadUri actual = Read(guard, Encoding.Latin1.GetBytes(uri)), expected = Reference(uri);
                if (actual != expected)
                {
                    differences.Add($"{shape} with 0x{octet:X2}: expected {expected}, got {actual}");
                }
            }
        }

        Assert.True(differences.Count == 0, string.Join("\n", differences.Take(40)));
    }

    // ---- a differential over mutated URIs ---------------------------------------------------------------------

    /// <summary>The URIs mutations start from: valid, malformed and passed-over ones of every shape.</summary>
    private static readonly string[] Seeds =
    [
        "http://crl.example.com/ca.crl", "http://ocsp.example.com", "HTTP://1.2.3.4:8080/a?b#c", "http://[::1]:80/x",
        "http://[v1.x]/", "https://h/", "ldap://h/cn=x", "http://u@h/", "http://h:65535", "http://ex%41mple/p%2F?q",
        "http://255.255.255.255/", "http://h/#f", "http://h?q", "http://a.b-c_d~/!$&'()*+,;=:@",
    ];

    /// <summary>The pieces mutations insert: each a place where the grammar decides something.</summary>
    private static readonly string[] Pieces =
    [
        "%", "%4", "%41", "%zz", "%2F", ":", "::", "@", "[", "]", "[::1]", "[v1.x]", "/", "//", "?", "#", ".", "0", "1",
        "9", "25", "255", "256", "65535", "65536", "0000", "a", "Z", "v", "~", "!", " ", "\0", "\u007f", "\u0080",
        "\u00ff", "http://", "HTTP:", "https:", "\\", "\"", "{", "^", "|", "`",
    ];

    /// <summary>
    /// Twenty thousand URIs, each a seed with one to four random edits (a piece inserted, a span deleted, an octet
    /// replaced by any octet), read by the reader and by the reference: every answer and every part must agree.
    /// The generator is seeded, so a failure names a URI that fails again.
    /// </summary>
    [Fact]
    public void AgreesWithTheGrammarOnMutatedUris()
    {
        Platform.RequireLinuxX64();
        var random = new Random(7_0420);
        var differences = new List<string>();
        int[] answers = new int[3];
        using var guard = new GuardedBuffer();
        for (int i = 0; i < 20_000; i++)
        {
            var uri = new StringBuilder(Seeds[random.Next(Seeds.Length)]);
            for (int edits = random.Next(1, 5); edits > 0; edits--)
            {
                int at = random.Next(uri.Length + 1);
                switch (random.Next(3))
                {
                    case 0:
                        uri.Insert(at, Pieces[random.Next(Pieces.Length)]);
                        break;
                    case 1 when uri.Length > 0:
                        int from = Math.Min(at, uri.Length - 1);
                        uri.Remove(from, Math.Min(random.Next(1, 4), uri.Length - from));
                        break;
                    default:
                        if (uri.Length > 0)
                        {
                            uri[Math.Min(at, uri.Length - 1)] = (char)random.Next(256);
                        }

                        break;
                }
            }

            string text = uri.ToString();
            ReadUri actual = Read(guard, Encoding.Latin1.GetBytes(text)), expected = Reference(text);
            answers[-actual.Result]++;
            if (actual != expected)
            {
                differences.Add($"\"{text}\": expected {expected}, got {actual}");
            }
        }

        Assert.True(differences.Count == 0, string.Join("\n", differences.Take(40)));
        // The mutations must reach all three answers in numbers, or the comparison proves little.
        Assert.All(answers, count => Assert.True(count > 1000, $"answers 0/-1/-2: {string.Join("/", answers)}"));
    }
}
