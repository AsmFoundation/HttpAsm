using System.Net;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// Service identity (M3 step 6e, asn1/identity.asm, RFC 9525): an end entity's subjectAltName
/// dNSNames against a DNS-ID (label by label, ASCII case ignored, the left-most wildcard for
/// exactly one label), its iPAddresses against an IP-ID (octet for octet), RFC 9110 4.3.4's
/// choice between them from a URI's host, the IP literal parser under it, and the common name
/// never used. The certificates are <see cref="Pki"/>'s; each check reads the end entity with
/// httpasm_certificate_read and httpasm_certificate_extensions, as an engine would.
/// </summary>
public sealed unsafe class IdentityTests
{
    // ---- DNS-IDs ---------------------------------------------------------------------------------------

    /// <summary>
    /// A DNS-ID matches a dNSName with every label the same, ASCII case ignored (9525 6.3), A-labels
    /// as ASCII; an absolute name's trailing "." is left out on either side. The apex, a name a
    /// label longer or shorter, another top-level domain, a label short by a letter: no match.
    /// </summary>
    [Fact]
    [Requirement("RFC9525-6.2-3.1", "RFC9525-6.2-4#1", "RFC9525-6.3-2#1", "RFC9525-6.3-2#2", "RFC9525-6.3-3#2", "RFC9525-6.3-3#3",
        "RFC9110-4.3.4-2#1", "RFC5280-7.2-p7#1", "RFC9549-2.3-3.3#1")]
    public void MatchesDnsNamesLabelByLabel()
    {
        Platform.RequireLinuxX64();
        using Cert root = Pki.Root("CN=Root");
        using Cert leaf = root.IssueLeaf("CN=leaf",
            Pki.SubjectAltName(Gn.Dns("www.example.com"), Gn.Dns("Example.ORG"), Gn.Dns("xn--bcher-kva.example"), Gn.Dns("absolute.example.")));
        (string Reference, int Answer)[] cases =
        [
            ("www.example.com", 1), ("WWW.EXAMPLE.COM", 1), ("www.example.com.", 1), ("example.org", 1), ("EXAMPLE.org", 1),
            ("xn--bcher-kva.example", 1), ("XN--BCHER-KVA.EXAMPLE", 1), ("absolute.example", 1), ("absolute.example.", 1),
            ("example.com", 0), ("a.www.example.com", 0), ("www.example.co", 0), ("ww.example.com", 0), ("www.example.org", 0),
            ("bücher.example", -1),
        ];
        foreach ((string reference, int answer) in cases)
        {
            Assert.True(answer == Dns(leaf.Der, reference), $"\"{reference}\": expected {answer}");
        }
    }

    /// <summary>
    /// A wildcard is "*" as the whole left-most label, standing for exactly one label (9525 6.3):
    /// "*.example.com" names "www.example.com" in any case, not the apex nor a name two labels
    /// below; a "*" anywhere else, two of them, "*" alone, or a wildcard over one label ("*.com")
    /// makes the dNSName invalid - ignored, though its bytes might seem to fit (6.3-6). A
    /// reference never holds a wildcard (-1).
    /// </summary>
    [Fact]
    [Requirement("RFC9525-6.3-4", "RFC9525-6.3-6")]
    public void MatchesTheLeftMostWildcardForOneLabel()
    {
        Platform.RequireLinuxX64();
        using Cert root = Pki.Root("CN=Root");
        (string Presented, string Reference, int Answer)[] cases =
        [
            ("*.example.com", "www.example.com", 1), ("*.example.com", "WWW.Example.Com", 1), ("*.EXAMPLE.com", "a-b.example.com", 1),
            ("*.example.com", "example.com", 0), ("*.example.com", "a.b.example.com", 0), ("*.example.com", "www.example.org", 0),
            ("*.example.com", "www.example.com.", 1), ("*.example.com.", "www.example.com", 1),
            ("ba*.example.com", "baz.example.com", 0), ("*z.example.com", "baz.example.com", 0), ("a.*.example.com", "a.b.example.com", 0),
            ("*.*.example.com", "a.b.example.com", 0), ("**.example.com", "ab.example.com", 0), ("*", "localhost", 0),
            ("*.com", "example.com", 0), ("*.localhost", "a.localhost", 0), ("xn--*-1b3c148a.example.com", "xn--bliss-1b3c148a.example.com", 0),
            ("*.example.com", "*.example.com", -1), ("*.example.com", "localhost", 0), ("*.example.com", "www.example.comm", 0),
            ("*ab.example.com", "x.b.example.com", 0),
        ];
        foreach ((string presented, string reference, int answer) in cases)
        {
            using Cert leaf = root.IssueLeaf("CN=leaf", Pki.SubjectAltName(Gn.Dns(presented)));
            Assert.True(answer == Dns(leaf.Der, reference), $"presented \"{presented}\", reference \"{reference}\": expected {answer}");
        }
    }

    /// <summary>
    /// The subject's common name is never a presented identifier (9525 2: neither it nor any other
    /// RDN; RFC 9110 4.3.4: a CN-ID MUST NOT be used): a certificate naming the host only in its
    /// CN, or in another attribute, names no service; nor does one whose CN names the host and whose
    /// subjectAltName names another; a certificate without subjectAltName matches nothing.
    /// </summary>
    [Fact]
    [Requirement("RFC9525-2-9", "RFC9525-2-10", "RFC9110-4.3.4-3")]
    public void NeverUsesTheCommonName()
    {
        Platform.RequireLinuxX64();
        using Cert root = Pki.Root("CN=Root");
        using Cert cnOnly = root.IssueLeaf("CN=www.example.com");
        Assert.Equal(0, Dns(cnOnly.Der, "www.example.com"));
        Assert.Equal(0, Host(cnOnly.Der, "www.example.com"));
        using Cert other = root.IssueLeaf("CN=www.example.com, O=www.example.com, OU=www.example.com",
            Pki.SubjectAltName(Gn.Dns("other.example.com")));
        Assert.Equal(0, Dns(other.Der, "www.example.com"));
        Assert.Equal(1, Dns(other.Der, "other.example.com"));
        using Cert ipCn = root.IssueLeaf("CN=192.0.2.1");
        Assert.Equal(0, Host(ipCn.Der, "192.0.2.1"));
    }

    /// <summary>
    /// A reference that is no name in preferred syntax is the caller's mistake (-1): empty, a lone
    /// ".", an empty label, a hyphen first or last in a label, an underscore, a space, UTF-8 (U-labels
    /// are the caller's to turn into A-labels, 9525 6.3), a label of 64 octets, a name of 254, a
    /// last label all digits (an address's text, RFC 1123 2.1); a label of 63 and a name of 253 are
    /// names. Null extensions are -1 too.
    /// </summary>
    [Fact]
    [Requirement("RFC9525-6.3-3#1")]
    public void RefusesReferencesThatAreNoNames()
    {
        Platform.RequireLinuxX64();
        using Cert root = Pki.Root("CN=Root");
        string label63 = new('a', 63), name253 = string.Join('.', Enumerable.Repeat(new string('b', 49), 5)) + ".ccc";
        Assert.Equal(253, name253.Length);
        using Cert leaf = root.IssueLeaf("CN=leaf", Pki.SubjectAltName(Gn.Dns(label63 + ".example"), Gn.Dns(name253)));
        Assert.Equal(1, Dns(leaf.Der, label63 + ".example"));
        Assert.Equal(1, Dns(leaf.Der, name253));
        string[] refused = ["", ".", "..", "a..b.example", ".a.example", "-a.example", "a-.example", "a_b.example", "a b.example",
            "bücher.example", new string('a', 64) + ".example", "a" + name253, "8.8.8.8", "a.123", "example.com..", "*.example.com",
            "a.example-", "example-"];
        foreach (string reference in refused)
        {
            Assert.True(Dns(leaf.Der, reference) == -1, $"\"{reference}\"");
        }

        byte[] name = Encoding.ASCII.GetBytes("www.example.com");
        fixed (byte* p = name)
        {
            Assert.Equal(-1, Native.IdentityDns(null, p, (nuint)name.Length));
            Assert.Equal(-1, Native.IdentityHost(null, p, (nuint)name.Length));
        }
    }

    // ---- IP-IDs --------------------------------------------------------------------------------------------

    /// <summary>
    /// An IP-ID matches an iPAddress octet for octet, with no network matching (9525 6.4): IPv4 and
    /// IPv6, another address of each, the IPv4-mapped IPv6 form of the IPv4 entry (another
    /// address), a dNSName holding the address's text (never an iPAddress). Another length or null
    /// arguments are -1.
    /// </summary>
    [Fact]
    [Requirement("RFC9525-6.2-3.2", "RFC9525-6.2-4#2")]
    public void MatchesAddressesOctetForOctet()
    {
        Platform.RequireLinuxX64();
        using Cert root = Pki.Root("CN=Root");
        using Cert leaf = root.IssueLeaf("CN=leaf", Pki.SubjectAltName(Gn.Ip("192.0.2.1"), Gn.Ip("2001:db8::1"), Gn.Dns("www.example.com")));
        Assert.Equal(1, Ip(leaf.Der, IPAddress.Parse("192.0.2.1").GetAddressBytes()));
        Assert.Equal(1, Ip(leaf.Der, IPAddress.Parse("2001:db8::1").GetAddressBytes()));
        Assert.Equal(0, Ip(leaf.Der, IPAddress.Parse("192.0.2.2").GetAddressBytes()));
        Assert.Equal(0, Ip(leaf.Der, IPAddress.Parse("2001:db8::2").GetAddressBytes()));
        Assert.Equal(0, Ip(leaf.Der, IPAddress.Parse("::ffff:192.0.2.1").GetAddressBytes()));
        Assert.Equal(0, Ip(leaf.Der, [0x20, 0x01, 0x0d, 0xb8]));          // the IPv6 entry's first four octets
        Assert.Equal(-1, Ip(leaf.Der, [192, 0, 2, 1, 0]));
        Assert.Equal(-1, Ip(leaf.Der, []));
        using Cert textual = root.IssueLeaf("CN=leaf", Pki.SubjectAltName(Gn.Dns("192.0.2.1")));
        Assert.Equal(0, Ip(textual.Der, IPAddress.Parse("192.0.2.1").GetAddressBytes()));
        Assert.Equal(0, Host(textual.Der, "192.0.2.1"));
        using Cert none = root.IssueLeaf("CN=leaf");
        Assert.Equal(0, Ip(none.Der, IPAddress.Parse("192.0.2.1").GetAddressBytes()));
        byte[] address = [192, 0, 2, 1];
        fixed (byte* a = address)
        {
            Assert.Equal(-1, Native.IdentityIp(null, a, 4));
        }

        Assert.Equal(-1, Ip(leaf.Der, null));                       // a NULL address
    }

    /// <summary>
    /// Names that do not read - in an extensions struct made by hand, which the contract leaves out
    /// (httpasm_certificate_extensions read every name before an engine asks) and the fuzzer hands
    /// over - end the search where they start, for both kinds of identifier: a name before them
    /// still matches (1), a reference none of those before them names answers 0, and nothing past
    /// the names is read (they lie in native memory of their exact size, against which a read past
    /// would fault under the fuzzer's guard page and here read the allocator's).
    /// </summary>
    [Fact]
    public void StopsWhereTheNamesStopReading()
    {
        Platform.RequireLinuxX64();
        // a dNSName, an iPAddress, then a dNSName that claims 9 octets and has 1
        byte[] names = [0x82, 0x0F, .. "www.example.com"u8, 0x87, 0x04, 192, 0, 2, 1, 0x82, 0x09, (byte)'a'];
        byte[] address = [192, 0, 2, 1], other = [192, 0, 2, 2];
        byte* copy = (byte*)System.Runtime.InteropServices.NativeMemory.Alloc((nuint)names.Length);
        // the struct native too: the local functions below take its pointer, not a local's address
        var extensions = (X509Extensions*)System.Runtime.InteropServices.NativeMemory.AllocZeroed((nuint)sizeof(X509Extensions));
        try
        {
            names.CopyTo(new Span<byte>(copy, names.Length));
            extensions->SubjectAltNames = copy;
            extensions->SubjectAltNamesLength = (nuint)names.Length;
            int Dns(string reference)
            {
                byte[] r = Encoding.ASCII.GetBytes(reference);
                fixed (byte* p = r)
                {
                    return Native.IdentityDns(extensions, p, (nuint)r.Length);
                }
            }

            int IpOf(byte[] a)
            {
                fixed (byte* p = a)
                {
                    return Native.IdentityIp(extensions, p, (nuint)a.Length);
                }
            }

            Assert.Equal(1, Dns("www.example.com"));
            Assert.Equal(0, Dns("other.example.com"));                     // the broken name ends it
            Assert.Equal(1, IpOf(address));
            Assert.Equal(0, IpOf(other));
            extensions->SubjectAltNames = copy + names.Length - 3;          // the broken name alone
            extensions->SubjectAltNamesLength = 3;
            Assert.Equal(0, Dns("a.example.com"));
            Assert.Equal(0, IpOf(address));
        }
        finally
        {
            System.Runtime.InteropServices.NativeMemory.Free(extensions);
            System.Runtime.InteropServices.NativeMemory.Free(copy);
        }
    }

    /// <summary>
    /// The address parser takes RFC 3986's IPv4address (no leading zeros, 0 to 255, four octets)
    /// and IPv6address (RFC 4291 2.2: up to eight groups of 1 to 4 hex digits, "::" once for one
    /// group of zeros or more, an IPv4 tail) - each answer's octets the ones .NET's parser gives - and
    /// nothing else: shorthands, signs, spaces, zones, brackets, a ninth group, a fifth hex digit,
    /// a second "::", an IPv4 tail without room.
    /// </summary>
    [Fact]
    public void ParsesAddressText()
    {
        Platform.RequireLinuxX64();
        string[] v4 = ["0.0.0.0", "255.255.255.255", "192.0.2.1", "10.0.0.255", "1.2.3.4"];
        string[] v6 = ["::", "::1", "1::", "1::2", "1:2:3:4:5:6:7:8", "1:2:3:4:5:6:7::", "::2:3:4:5:6:7:8", "::ffff:192.0.2.1",
            "2001:DB8::8a2e:370:7334", "1:2:3:4:5:6:1.2.3.4", "::1.2.3.4", "fe80::1:2", "FFFF:ffff:FfFf:0:0:0:0:1", "0:0:0:0:0:0:0:0"];
        foreach (string text in v4.Concat(v6))
        {
            (int answer, byte[] octets) = Parse(text);
            byte[] expected = IPAddress.Parse(text).GetAddressBytes();
            Assert.True(answer == expected.Length && octets.AsSpan(0, answer).SequenceEqual(expected), $"\"{text}\": {answer}");
        }

        string[] refused = ["", "1.2.3", "1.2.3.", "1.2.3.4.5", "256.0.0.1", "01.2.3.4", "1.02.3.4", "1..2.3", "1.2.3.4.", ".1.2.3.4", " 1.2.3.4",
            "1.2.3.4 ", "0x7f.0.0.1", "1.2.3.-4", "+1.2.3.4", "1.2.3.a", "1000.0.0.1",
            ":::", ":1", "1:", "1:::2", "1::2::3", "12345::", "1:2:3:4:5:6:7:8:9", "1:2", "1:2:3:4:5:6:7:1.2.3.4", "1::3:4:5:6:7:1.2.3.4",
            "::2:3:4:5:6:7:1.2.3.4", "fe80::1%eth0",
            "[::1]", "g::1", "1:2:3:4:5:6:7:8::", "::1.2.3", "1.2.3.4::", "::-1", ":", "1:2:3:4:5:6:7:8:"];
        foreach (string text in refused)
        {
            Assert.True(Parse(text).Answer == -1, $"\"{text}\"");
        }

        byte* address = stackalloc byte[16];
        Assert.Equal(-1, Native.IpParse(address, null, 0));
    }

    /// <summary>
    /// RFC 9110 4.3.4's reference identity from a URI's host: a name is a DNS-ID, a literal IPv4 or
    /// IPv6 address (bare, or IPv6 in brackets) an IP-ID - so a dNSName holding the address's text
    /// does not name it; a bracketed host that is no IPv6 address, no host, or a host that is
    /// neither a name nor an address is -1.
    /// </summary>
    [Fact]
    [Requirement("RFC9110-4.3.4-2#2", "RFC9525-6.1.1-7")]
    public void ChoosesTheIdentityByTheHost()
    {
        Platform.RequireLinuxX64();
        using Cert root = Pki.Root("CN=Root");
        using Cert leaf = root.IssueLeaf("CN=leaf",
            Pki.SubjectAltName(Gn.Dns("www.example.com"), Gn.Ip("192.0.2.1"), Gn.Ip("2001:db8::1"), Gn.Dns("192.0.2.9")));
        (string Host, int Answer)[] cases =
        [
            ("www.example.com", 1), ("WWW.example.com.", 1), ("192.0.2.1", 1), ("[2001:db8::1]", 1), ("2001:db8::1", 1),
            ("[2001:DB8:0:0:0:0:0:1]", 1), ("192.0.2.2", 0), ("[2001:db8::2]", 0), ("192.0.2.9", 0), ("other.example.com", 0),
            ("[192.0.2.1]", -1), ("[]", -1), ("[2001:db8::1", -1), ("[", -1), ("", -1), ("8.8.8.8.", -1), ("fe80::1%eth0", -1),
            ("a_b.example.com", -1),
        ];
        foreach ((string host, int answer) in cases)
        {
            Assert.True(answer == Host(leaf.Der, host), $"\"{host}\": expected {answer}");
        }
    }

    // ---- the fuzzer's seeds --------------------------------------------------------------------------------

    /// <summary>
    /// Not a test: writes tests/fuzz/identity.c's seeds into the folder HTTPASM_IDENTITY_SEEDS names
    /// (tests/fuzz/seeds/identity), run by name only (explicit). Each seed is the reference's length
    /// (one octet), the reference, then a subjectAltName's GeneralNames contents - the harness's
    /// input. The references are of every kind the functions tell apart (names in any case and
    /// absolute, wildcards that match and that do not, A-labels, the longest label and name, IPv4
    /// and IPv6 text in every shape, brackets, zones, leading zeros, an IPv4 tail without room,
    /// texts that are no names); the names of every form the matchers meet or pass over (dNSNames
    /// plain, wildcard, partial-label and absolute; iPAddresses of both families, an IPv4-mapped
    /// one; a URI and an rfc822Name; none at all).
    /// </summary>
    /// <exception cref="InvalidOperationException">HTTPASM_IDENTITY_SEEDS is not set.</exception>
    [Fact(Explicit = true)]
    public void WritesTheFuzzersSeeds()
    {
        string folder = Environment.GetEnvironmentVariable("HTTPASM_IDENTITY_SEEDS") ??
            throw new InvalidOperationException("HTTPASM_IDENTITY_SEEDS: the seeds' folder");
        Directory.CreateDirectory(folder);
        Gn[] mixed = [Gn.Dns("www.example.com"), Gn.Dns("*.example.net"), Gn.Ip("192.0.2.1"), Gn.Ip("2001:db8::1"),
            Gn.Uri("https://www.example.org/"), Gn.Email("a@example.com"), Gn.Dns("absolute.example."), Gn.Dns("XN--BCHER-KVA.EXAMPLE")];
        Gn[] wildcards = [Gn.Dns("*.example.com"), Gn.Dns("f*.example.org"), Gn.Dns("*.com"), Gn.Dns("*")];
        Gn[] addresses = [Gn.Ip("::ffff:192.0.2.1"), Gn.Ip("::"), Gn.Ip("1:2:3:4:5:6:102:304"), Gn.Ip("0.0.0.0"), Gn.Ip("255.255.255.255")];
        string label = new('a', 63);
        string longest = string.Join('.', label, label, label, new string('b', 61));     // 253 octets: the longest name
        (string Reference, Gn[] Names)[] seeds =
        [
            ("www.example.com", mixed), ("WWW.Example.COM.", mixed), ("foo.example.net", mixed), ("example.net", mixed),
            ("a.b.example.net", mixed), ("absolute.example", mixed), ("xn--bcher-kva.example", mixed), ("192.0.2.1", mixed),
            ("[2001:db8::1]", mixed), ("2001:DB8:0:0:0:0:0:1", mixed), ("192.0.2.2", mixed), ("www.example.org", mixed),
            ("foo.example.com", wildcards), ("example.com", wildcards), ("fa.example.org", wildcards), ("com", wildcards),
            ("foo.com", wildcards), ("*.example.com", wildcards), ("::ffff:192.0.2.1", addresses), ("::", addresses),
            ("1:2:3:4:5:6:1.2.3.4", addresses), ("0.0.0.0", addresses), ("[::]", addresses), ("fe80::1%eth0", addresses),
            ("01.2.3.4", addresses), ("1::3:4:5:6:7:1.2.3.4", addresses), ("8.8.8.8.", mixed), ("a_b.example.com", mixed),
            ("-a.example.com", mixed), ("", mixed), (label + ".example.com", [Gn.Dns(label + ".example.com")]),
            (longest, [Gn.Dns("*." + longest[64..])]), ("www.example.com", []),
        ];
        int n = 0;
        foreach ((string reference, Gn[] names) in seeds)
        {
            byte[] text = Encoding.ASCII.GetBytes(reference);
            byte[] sequence = Pki.Der(w =>
            {
                w.PushSequence();
                foreach (Gn name in names)
                {
                    name.Write(w);
                }

                w.PopSequence();
            });

            // the harness takes GeneralNames' contents (what httpasm_x509_extensions holds), not the SEQUENCE
            System.Formats.Asn1.AsnDecoder.ReadSequence(sequence, System.Formats.Asn1.AsnEncodingRules.DER, out int offset, out int length, out _);
            File.WriteAllBytes(Path.Combine(folder, $"seed-{n++:D3}"), [(byte)text.Length, .. text, .. sequence.AsSpan(offset, length)]);
        }
    }

    // ---- helpers ----------------------------------------------------------------------------------------------

    /// <summary>httpasm_identity_dns over a certificate's extensions, read as an engine reads them.</summary>
    /// <param name="der">The end entity's DER.</param>
    /// <param name="reference">The DNS-ID reference (ASCII, or UTF-8 octets for a U-label).</param>
    /// <returns>The answer: 1, 0, -1.</returns>
    private static int Dns(byte[] der, string reference) =>
        WithExtensions(der, Encoding.UTF8.GetBytes(reference), (x, p, n) => Native.IdentityDns((X509Extensions*)x, (byte*)p, n));

    /// <summary>httpasm_identity_ip over a certificate's extensions.</summary>
    /// <param name="der">The end entity's DER.</param>
    /// <param name="address">The reference address's octets, or null for a NULL pointer.</param>
    /// <returns>The answer: 1, 0, -1.</returns>
    private static int Ip(byte[] der, byte[]? address) => WithExtensions(der, address, (x, p, n) => Native.IdentityIp((X509Extensions*)x, (byte*)p, n));

    /// <summary>httpasm_identity_host over a certificate's extensions.</summary>
    /// <param name="der">The end entity's DER.</param>
    /// <param name="host">The URI's host.</param>
    /// <returns>The answer: 1, 0, -1.</returns>
    private static int Host(byte[] der, string host) =>
        WithExtensions(der, Encoding.UTF8.GetBytes(host), (x, p, n) => Native.IdentityHost((X509Extensions*)x, (byte*)p, n));

    /// <summary>A check over a certificate's extensions and a reference copied to native memory of its exact size (so a
    /// read past it is a fault ASan or the guard page could see, not a silent success).</summary>
    /// <param name="der">The certificate.</param>
    /// <param name="reference">The reference's octets; null passes a NULL pointer with a length of 4 (an IPv4 address's,
    /// so only the pointer is wrong).</param>
    /// <param name="check">The identity function.</param>
    /// <returns>Its answer.</returns>
    /// <exception cref="InvalidOperationException">The certificate does not read.</exception>
    private static int WithExtensions(byte[] der, byte[]? reference, Func<nint, nint, nuint, int> check)
    {
        Certificate certificate;
        X509Extensions extensions;
        byte* copy = reference is null ? null : (byte*)System.Runtime.InteropServices.NativeMemory.Alloc((nuint)Math.Max(1, reference.Length));
        try
        {
            reference?.CopyTo(new Span<byte>(copy, reference.Length));
            fixed (byte* d = der)
            {
                if (Native.CertificateRead(&certificate, d, (nuint)der.Length) != 0 || Native.CertificateExtensions(&extensions, &certificate) != 0)
                {
                    throw new InvalidOperationException("the certificate does not read");
                }

                return check((nint)(&extensions), (nint)copy, reference is null ? 4u : (nuint)reference.Length);
            }
        }
        finally
        {
            System.Runtime.InteropServices.NativeMemory.Free(copy);
        }
    }

    /// <summary>
    /// httpasm_ip_parse of a text, copied to native memory of its exact size, into the 16 octets of
    /// room the header promises followed by 16 canary octets - checked on every call, whatever the
    /// answer: a -1 leaves the 16 octets undefined, but nothing past them may ever be written (an
    /// IPv4 tail after a seventh group would land 2 octets beyond the room if its check were lost,
    /// and the answer alone would still say -1).
    /// </summary>
    /// <param name="text">The text.</param>
    /// <returns>The answer and the 16 octets of room after it.</returns>
    /// <exception cref="Xunit.Sdk.TrueException">An octet past the 16 octets of room changed.</exception>
    private static (int Answer, byte[] Octets) Parse(string text)
    {
        byte[] bytes = Encoding.UTF8.GetBytes(text);
        byte[] room = new byte[32];
        room.AsSpan(16).Fill(0xA5);
        byte* copy = (byte*)System.Runtime.InteropServices.NativeMemory.Alloc((nuint)Math.Max(1, bytes.Length));
        try
        {
            bytes.CopyTo(new Span<byte>(copy, bytes.Length));
            fixed (byte* o = room)
            {
                int answer = Native.IpParse(o, copy, (nuint)bytes.Length);
                Assert.True(room.AsSpan(16).IndexOfAnyExcept((byte)0xA5) < 0, $"\"{text}\": written past the 16 octets of room");
                return (answer, room[..16]);
            }
        }
        finally
        {
            System.Runtime.InteropServices.NativeMemory.Free(copy);
        }
    }
}
