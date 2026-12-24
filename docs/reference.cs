// =============================================================================
// reference.cs - the knowledge base's C ABI reference (docs/reference/): one page for each section of
// src/HttpAsm/include/httpasm.h, every declaration shown with its contract exactly as the header writes
// it, an index of the sections by area, the known fields of httpasm_fields.h, and the NASM page - written
// from the headers themselves, so the reference says what the ABI is.
//
// Commands (a .NET 10 file-based app; run them from the repository root):
//   dotnet run docs/reference.cs -- write    write docs/reference/ (index.md, toc.yml, fields.md, nasm.md,
//                                            a page a section of httpasm.h)
//   dotnet run docs/reference.cs -- check    exit 1 when a page differs from what write would make, or one
//                                            is missing or left over
//
// Inputs: src/HttpAsm/include/httpasm.h (its sections are the banners "/* ----" ... "---- */"; each must be
// named in Sections below, and each name must find exactly one banner, or the tool fails rather than
// guess), src/HttpAsm/include/httpasm_fields.h (the known fields) and src/HttpAsm/include/httpasm.inc (the
// NASM externs, compared with the header's functions).
//
// The knowledge base's rule: its pages name no .md file but its own. The header names a few of the
// repository's documents in its comments; Rewrites below replaces each of those passages (each must occur
// exactly once, so a header that changed fails the tool), PointerShapes then drops a pointer to the plan
// written in one of its two common parenthesized shapes, and the tool fails when any ".md" name is left
// in what it would write.
//
// Exit status: 0 success; 1 a check failed or an input is missing or malformed; 2 wrong usage.
// =============================================================================
using System.Text;
using System.Text.RegularExpressions;

if (args.Length != 1 || (args[0] != "write" && args[0] != "check"))
{
    Console.Error.WriteLine("usage: dotnet run docs/reference.cs -- write | check");
    return 2;
}

string root = Directory.GetCurrentDirectory();
string include = Path.Combine(root, "src", "HttpAsm", "include");
if (!File.Exists(Path.Combine(include, "httpasm.h")))
{
    Console.Error.WriteLine("reference: run this from the repository root (src/HttpAsm/include/httpasm.h was not found)");
    return 2;
}

try
{
    Header header = Header.Load(Path.Combine(include, "httpasm.h"));
    IReadOnlyDictionary<string, string> pages = Reference.Make(header,
        File.ReadAllText(Path.Combine(include, "httpasm_fields.h")).Replace("\r\n", "\n"),
        File.ReadAllText(Path.Combine(include, "httpasm.inc")).Replace("\r\n", "\n"));
    string folder = Path.Combine(root, "docs", "reference");
    return args[0] == "write" ? Output.Write(folder, pages) : Output.Check(folder, pages);
}
catch (InvalidDataException e)
{
    Console.Error.WriteLine($"reference: {e.Message}");
    return 1;
}

/// <summary>Where a section of httpasm.h goes in the reference.</summary>
/// <param name="Prefix">How its banner's first line starts: the one thing that identifies it in the header.</param>
/// <param name="Slug">Its page's file name, without ".md".</param>
/// <param name="Title">Its page's title.</param>
/// <param name="Area">The area of the index and the menu it is listed under.</param>
internal sealed record SectionName(string Prefix, string Slug, string Title, string Area);

/// <summary>A section of httpasm.h: its banner's text and the groups of lines under it.</summary>
/// <param name="Name">Where it goes (the table's entry its banner matched).</param>
/// <param name="Banner">The banner's text, its comment markers removed, one string per line.</param>
/// <param name="Groups">Its content in blank-line-separated groups (a group never splits a comment or a
/// braced definition), each as written in the header, with the declarations each group makes.</param>
internal sealed record Section(SectionName Name, IReadOnlyList<string> Banner, IReadOnlyList<Group> Groups);

/// <summary>One group of a section: lines of the header kept together, and what they declare.</summary>
/// <param name="Text">The lines, as the header has them (after Rewrites), joined by "\n".</param>
/// <param name="Functions">The functions the group declares, in order.</param>
/// <param name="Types">The types the group defines (structures, opaque types, callback types), in order.</param>
internal sealed record Group(string Text, IReadOnlyList<string> Functions, IReadOnlyList<string> Types);

/// <summary>httpasm.h read into its sections.</summary>
internal sealed class Header
{
    /// <summary>
    /// The header's passages that name another of the repository's .md files, and what each becomes in the
    /// reference. Each must occur exactly once in the header: a passage that changed or vanished fails the
    /// tool, so an edit there is noticed and this table is updated with it, never silently skipped.
    /// </summary>
    private static readonly (string From, string To)[] Rewrites =
    [
        ("(RFC 9846; docs/DESIGN.md M2 4c, 4d)", "(RFC 9846)"),
        ("(M4 step 2; docs/DESIGN.md, M4)", "(M4 step 2)"),
        ("step-by-step pair in docs/DESIGN.md (M4 step 10e)", "step-by-step pair (M4 step 10e)"),
        ("block granularity (docs/DESIGN.md, M4 step 2, records this residual - which", "block granularity (M4 step 2 recorded this residual - which"),
        ("(docs/DESIGN.md, M4's datapath)", "(M4's datapath)"),
        ("(M4 step 4a-2; docs/DESIGN.md, M4)", "(M4 step 4a-2)"),
        ("measured in its P0: docs/DESIGN.md section 7)", "measured in its P0)"),
        ("(Linux 5.15, benchmarks/README.md):", "(Linux 5.15):"),
        ("more server CPU: docs/DESIGN.md,\n * 7d)", "more server CPU: M4 step\n * 7d)"),
    ];

    /// <summary>
    /// The two shapes of a pointer to the plan inside parentheses, which a new header comment takes most often:
    /// "(docs/DESIGN.md, M4 step 11)" keeps what follows the name, "(M4 step 2; docs/DESIGN.md, M4)" keeps what
    /// precedes it. Applied after <see cref="Rewrites"/>, to any passage the table does not hold, so a comment
    /// written this way during a milestone's step does not fail the docs build. A pointer in any other shape - in
    /// a sentence, or the only thing inside its parentheses - still reaches the .md check and fails it, so its
    /// passage gets a rewrite of its own, written by a person who read it.
    /// </summary>
    /// <remarks>
    /// Dropping only the pointer is safe in both shapes: the knowledge base's reader cannot follow it (the plan is
    /// not part of the site), and the rest of the parentheses - the step, the RFC - still says where the passage
    /// comes from. Neither pattern crosses a parenthesis or a line, so it never reaches into the next comment.
    /// </remarks>
    private static readonly (Regex Pattern, string Replacement)[] PointerShapes =
    [
        (new Regex(@"\(docs/DESIGN\.md, ([^()\n]+)\)", RegexOptions.Compiled), "($1)"),
        (new Regex(@"\(([^()\n]+?); docs/DESIGN\.md[^()\n]*\)", RegexOptions.Compiled), "($1)"),
    ];

    /// <summary>
    /// Every section of httpasm.h, by its banner's first words, in the order the index lists them within
    /// their areas. A banner no entry names, or one two entries name, fails the tool; so does an entry that
    /// names no banner (a section renamed or removed).
    /// </summary>
    internal static readonly SectionName[] Sections =
    [
        new("Structures", "structures", "Structures", "Basics"),
        new("The library", "library", "The library", "Basics"),
        // (2026-12-18, one address type everywhere) httpasm_address, which the clients, the members, the peer and
        // tls_select take: QUIC's httpasm_quic_address renamed and moved to a section of its own.
        new("Addresses", "addresses", "Addresses", "Basics"),
        new("CPU tiers", "cpu", "CPU tiers", "Basics"),
        new("Randomness", "random", "Randomness", "Basics"),
        new("Field rules", "field-rules", "Field rules", "HTTP"),
        // (M5's client, C5) Challenges, Basic, Digest: what a client answers a 401 or a 407 with.
        new("HTTP authentication", "authentication", "Authentication", "HTTP"),
        new("HTTP/1.1 (RFC 9112)", "http1", "HTTP/1.1", "HTTP"),
        new("HPACK (RFC 7541)", "hpack", "HPACK", "HTTP"),
        new("HTTP/2 (RFC 9113)", "http2", "HTTP/2", "HTTP"),
        new("(M4 step 7a) QPACK", "qpack", "QPACK", "HTTP"),
        new("(M4 step 7b) HTTP/3's frames", "http3", "HTTP/3", "HTTP"),
        new("The server (Linux)", "server", "The server", "Server and client"),
        new("The client (Linux)", "client", "The client", "Server and client"),
        new("SOCKS, a client's side", "socks", "SOCKS", "Server and client"),
        // What lies above the wire (M5's client, C5): where an answer sends a client next, and the cookies that go along.
        new("Redirects (M5's client, C5)", "redirects", "Redirects", "HTTP"),
        new("Cookies (M5's client, C5)", "cookies", "Cookies", "HTTP"),
        // Phase G (the gateway's library parts), merged into M5's branch on 2026-12-12: the asynchronous client
        // inside the server's workers, and the proxy handler built on it.
        new("Upstreams (phase G)", "upstreams", "Upstreams", "Server and client"),
        new("The proxy (phase G2)", "proxy", "The proxy", "Server and client"),
        new("QUIC's integers and packet protection", "quic-protection", "QUIC: integers and packet protection", "QUIC"),
        new("QUIC's codecs", "quic-codecs", "QUIC: codecs", "QUIC"),
        new("The QUIC connection", "quic-connection", "QUIC: the connection", "QUIC"),
        new("TLS 1.3 (RFC 9846): the key schedule", "tls13-records", "TLS 1.3: key schedule and records", "TLS"),
        new("TLS 1.2's record layer", "tls12-records", "TLS 1.2: records and key schedule", "TLS"),
        new("The TLS 1.3 engine", "tls-engine", "The TLS engine", "TLS"),
        new("TLS 1.3's QUIC mode", "tls-quic", "TLS: QUIC's mode", "TLS"),
        new("The engines' validation", "tls-validation", "TLS: the engines' validation", "TLS"),
        new("HPKE:", "hpke", "HPKE", "TLS"),
        new("ASN.1's encodings", "asn1", "ASN.1", "Certificates"),
        new("PEM (RFC 7468)", "pem", "PEM", "Certificates"),
        new("DER's writer", "der", "The DER writer", "Certificates"),
        new("Private keys from their files", "private-keys", "Private keys", "Certificates"),
        new("Certificates (RFC 5280 4.1)", "certificates", "Certificates", "Certificates"),
        new("Names (RFC 5280", "names", "Names", "Certificates"),
        new("Certificate extensions", "extensions", "Certificate extensions", "Certificates"),
        new("Certificate revocation lists", "crls", "CRLs", "Certificates"),
        new("OCSP (RFC 6960", "ocsp", "OCSP", "Certificates"),
        new("URIs to fetch", "uris", "URIs to fetch", "Certificates"),
        new("Signatures under X.509", "signatures", "Signatures", "Certificates"),
        new("Trust stores", "trust-stores", "Trust stores", "Certificates"),
        new("CRL stores", "crl-stores", "CRL stores", "Certificates"),
        new("Path validation", "path-validation", "Path validation", "Certificates"),
        new("Path building", "path-building", "Path building", "Certificates"),
        new("Service identity", "identity", "Service identity", "Certificates"),
        new("Certificate Transparency", "ct", "Certificate Transparency", "Certificates"),
        new("PKCS #12", "pkcs12", "PKCS #12", "Certificates"),
        new("Fetching what certificates name", "fetching", "Fetching", "Certificates"),
        new("Online verification", "online", "Online verification", "Certificates"),
        new("Hashes (FIPS 180-4)", "hashes", "Hashes", "Cryptography"),
        new("MACs and key derivation", "macs", "MACs and key derivation", "Cryptography"),
        new("The block cipher", "aes", "AES", "Cryptography"),
        new("AES-GCM (NIST SP 800-38D)", "aes-gcm", "AES-GCM", "Cryptography"),
        new("ChaCha20, Poly1305", "chacha20-poly1305", "ChaCha20-Poly1305", "Cryptography"),
        new("X25519 (RFC 7748)", "x25519", "X25519", "Cryptography"),
        new("X448 (RFC 7748)", "x448", "X448", "Cryptography"),
        new("NIST P-256", "p256", "P-256", "Cryptography"),
        new("NIST P-384", "p384", "P-384", "Cryptography"),
        new("NIST P-521", "p521", "P-521", "Cryptography"),
        new("Ed25519 (RFC 8032", "ed25519", "Ed25519", "Cryptography"),
        new("Ed448 (RFC 8032", "ed448", "Ed448", "Cryptography"),
        new("ML-KEM (FIPS 203)", "ml-kem", "ML-KEM", "Cryptography"),
        new("FFDHE (RFC 7919)", "ffdhe", "FFDHE", "Cryptography"),
        new("RSA signatures", "rsa", "RSA", "Cryptography"),
        new("Compression (RFC 1950", "compression", "Compression", "Compression"),
        new("Content codings (RFC 9110 8.4)", "content-codings", "Content codings", "Compression"),
    ];

    /// <summary>A banner's first or last line: "/* ---..." or " * ---... */" (twenty dashes at least).</summary>
    private static readonly Regex BannerOpen = new(@"^/\* -{20,}$", RegexOptions.Compiled);

    /// <summary>A banner's closing line.</summary>
    private static readonly Regex BannerClose = new(@"^ \* -{20,} \*/$", RegexOptions.Compiled);

    /// <summary>The header's sections, in the header's order.</summary>
    public IReadOnlyList<Section> All { get; }

    /// <summary>Makes a header of its sections.</summary>
    /// <param name="all">The sections, in the header's order.</param>
    private Header(IReadOnlyList<Section> all) => All = all;

    /// <summary>
    /// Reads httpasm.h: applies Rewrites, then PointerShapes, splits it at its banners, names each section by the
    /// table, and groups each section's lines.
    /// </summary>
    /// <param name="path">httpasm.h's path.</param>
    /// <returns>The header's sections.</returns>
    /// <exception cref="InvalidDataException">A rewrite's passage does not occur exactly once; a banner is
    /// unnamed, doubly named or unclosed; a table entry names no banner; or the header's end is missing.</exception>
    /// <exception cref="IOException">The file cannot be read.</exception>
    public static Header Load(string path)
    {
        string text = File.ReadAllText(path).Replace("\r\n", "\n");
        foreach ((string from, string to) in Rewrites)
        {
            // Exactly once: zero means the header changed under the table, two would rewrite a passage the
            // table's author never looked at.
            int count = Regex.Matches(text, Regex.Escape(from)).Count;
            if (count != 1)
            {
                throw new InvalidDataException($"httpasm.h holds the rewrite's passage {count} times (1 expected): \"{from}\"");
            }

            text = text.Replace(from, to, StringComparison.Ordinal);
        }

        // Then the common shapes of a new pointer, wherever the table above does not already speak for the passage.
        foreach ((Regex pattern, string replacement) in PointerShapes)
        {
            text = pattern.Replace(text, replacement);
        }

        string[] lines = text.Split('\n');
        var sections = new List<Section>();
        var used = new HashSet<SectionName>();
        int i = 0;
        while (i < lines.Length && !BannerOpen.IsMatch(lines[i]))
        {
            i++;   // the file's own comment, the include guard and extern "C": not a section's
        }

        while (i < lines.Length && BannerOpen.IsMatch(lines[i]))
        {
            int start = i;
            var banner = new List<string>();
            i++;
            while (i < lines.Length && !BannerClose.IsMatch(lines[i]))
            {
                banner.Add(Strip(lines[i]));
                i++;
            }

            if (i == lines.Length)
            {
                throw new InvalidDataException($"httpasm.h:{start + 1}: a banner that never closes");
            }

            i++;   // past the closing line
            int bodyStart = i;
            // The body runs to the next banner, or - after the last - to the C++ guard's closing lines.
            while (i < lines.Length && !BannerOpen.IsMatch(lines[i]) && lines[i] != "#ifdef __cplusplus")
            {
                i++;
            }

            if (i == lines.Length)
            {
                throw new InvalidDataException("httpasm.h's end (#ifdef __cplusplus, closing extern \"C\") was not found");
            }

            SectionName name = Name(banner, start + 1);
            if (!used.Add(name))
            {
                throw new InvalidDataException($"httpasm.h:{start + 1}: a second section named \"{name.Prefix}\"");
            }

            sections.Add(new Section(name, banner, Groups(lines[bodyStart..i], bodyStart + 1)));
            if (lines[i] == "#ifdef __cplusplus")
            {
                break;
            }
        }

        SectionName[] unused = [.. Sections.Where(s => !used.Contains(s))];
        if (unused.Length > 0)
        {
            throw new InvalidDataException("sections the table names and httpasm.h does not have: "
                + string.Join(", ", unused.Select(s => $"\"{s.Prefix}\"")));
        }

        return new Header(sections);
    }

    /// <summary>A comment line without its markers: " * text" gives "text", " *" gives "".</summary>
    /// <param name="line">A line inside a block comment.</param>
    /// <returns>The line's text.</returns>
    private static string Strip(string line)
    {
        string t = line.TrimStart();
        if (t.StartsWith('*'))
        {
            t = t[1..];
        }

        return t.StartsWith(' ') ? t[1..] : t;
    }

    /// <summary>The table's one entry whose prefix the banner's first line starts with.</summary>
    /// <param name="banner">The banner's lines.</param>
    /// <param name="line">The banner's line number, for the message.</param>
    /// <returns>The entry.</returns>
    /// <exception cref="InvalidDataException">No entry, or more than one, matches.</exception>
    private static SectionName Name(IReadOnlyList<string> banner, int line)
    {
        string first = banner.Count > 0 ? banner[0] : "";
        SectionName[] matches = [.. Sections.Where(s => first.StartsWith(s.Prefix, StringComparison.Ordinal))];
        return matches.Length switch
        {
            1 => matches[0],
            0 => throw new InvalidDataException($"httpasm.h:{line}: a section the table does not name: \"{first}\" (add it to Sections)"),
            _ => throw new InvalidDataException($"httpasm.h:{line}: \"{first}\" matches {matches.Length} table entries"),
        };
    }

    /// <summary>
    /// Splits a section's lines into groups at blank lines - never inside a block comment or a braced
    /// definition, so a comment and the declaration it documents stay together - and finds what each group
    /// declares.
    /// </summary>
    /// <param name="lines">The section's lines.</param>
    /// <param name="first">The first line's number in the header, for messages.</param>
    /// <returns>The groups, empty ones left out.</returns>
    /// <exception cref="InvalidDataException">The section ends inside a comment or a braced definition.</exception>
    private static List<Group> Groups(string[] lines, int first)
    {
        var groups = new List<Group>();
        var current = new List<string>();
        bool inComment = false;
        int depth = 0;
        foreach (string line in lines)
        {
            if (line.Trim().Length == 0 && !inComment && depth == 0)
            {
                Flush(groups, current);
                continue;
            }

            current.Add(line);
            // Track comments and braces outside them, so a blank line inside either cannot split a group.
            for (int k = 0; k < line.Length; k++)
            {
                if (inComment)
                {
                    if (line[k] == '*' && k + 1 < line.Length && line[k + 1] == '/')
                    {
                        inComment = false;
                        k++;
                    }
                }
                else if (line[k] == '/' && k + 1 < line.Length && line[k + 1] == '*')
                {
                    inComment = true;
                    k++;
                }
                else if (line[k] == '/' && k + 1 < line.Length && line[k + 1] == '/')
                {
                    break;
                }
                else if (line[k] == '{')
                {
                    depth++;
                }
                else if (line[k] == '}')
                {
                    depth--;
                }
            }
        }

        if (inComment || depth != 0)
        {
            throw new InvalidDataException($"httpasm.h: the section from line {first} ends inside a comment or braces");
        }

        Flush(groups, current);
        return groups;
    }

    /// <summary>Closes the current group: adds it, with what it declares, unless it is empty.</summary>
    /// <param name="groups">The groups so far.</param>
    /// <param name="current">The current group's lines (cleared).</param>
    private static void Flush(List<Group> groups, List<string> current)
    {
        if (current.Count == 0)
        {
            return;
        }

        string text = string.Join('\n', current);
        (List<string> functions, List<string> types) = Declarations(text);
        groups.Add(new Group(text, functions, types));
        current.Clear();
    }

    /// <summary>
    /// The functions and types C text declares: comments and preprocessor lines removed, the rest split into
    /// statements at semicolons outside braces; a statement that is no typedef and calls a name of the ABI's
    /// declares that function, a typedef declares its type (a structure's name after its braces, an opaque
    /// structure's alias, a callback's name).
    /// </summary>
    /// <param name="text">A group's text.</param>
    /// <returns>The function names and the type names, each in order.</returns>
    internal static (List<string> Functions, List<string> Types) Declarations(string text)
    {
        string code = Regex.Replace(text, @"/\*.*?\*/", " ", RegexOptions.Singleline);
        code = Regex.Replace(code, @"//[^\n]*", " ");
        code = string.Join('\n', code.Split('\n').Where(l => !l.TrimStart().StartsWith('#')));
        var functions = new List<string>();
        var types = new List<string>();
        var statement = new StringBuilder();
        int depth = 0;
        foreach (char c in code)
        {
            if (c == '{')
            {
                depth++;
            }
            else if (c == '}')
            {
                depth--;
            }

            if (c == ';' && depth == 0)
            {
                Classify(statement.ToString(), functions, types);
                statement.Clear();
            }
            else
            {
                statement.Append(c);
            }
        }

        return (functions, types);
    }

    /// <summary>Adds one statement's declaration to the right list, if it makes one.</summary>
    /// <param name="statement">The statement, without its semicolon.</param>
    /// <param name="functions">The function names found so far.</param>
    /// <param name="types">The type names found so far.</param>
    private static void Classify(string statement, List<string> functions, List<string> types)
    {
        string s = Regex.Replace(statement, @"\s+", " ").Trim();
        if (s.Length == 0)
        {
            return;
        }

        if (s.StartsWith("typedef ", StringComparison.Ordinal))
        {
            Match callback = Regex.Match(s, @"\(\s*\*\s*(httpasm_\w+)\s*\)\s*\(");
            Match braced = Regex.Match(s, @"\}\s*(httpasm_\w+)\s*$");
            Match alias = Regex.Match(s, @"^typedef (?:struct|union) \w+ (httpasm_\w+)$");
            Match plain = Regex.Match(s, @"^typedef [\w\s\*]+?\b(httpasm_\w+)$");
            Match found = callback.Success ? callback : braced.Success ? braced : alias.Success ? alias : plain;
            if (found.Success)
            {
                types.Add(found.Groups[1].Value);
            }

            return;
        }

        Match function = Regex.Match(s, @"\b(httpasm_\w+)\s*\(");
        if (function.Success)
        {
            functions.Add(function.Groups[1].Value);
        }
    }
}

/// <summary>The reference's pages, made from the header.</summary>
internal static class Reference
{
    /// <summary>The areas, in the order the index and the menu list them.</summary>
    private static readonly string[] Areas = ["Basics", "HTTP", "Server and client", "QUIC", "TLS", "Certificates", "Cryptography", "Compression"];

    /// <summary>A name of another .md file than the knowledge base's own: any "word.md" not a relative link.</summary>
    private static readonly Regex MdName = new(@"[\w/-]+\.md\b", RegexOptions.Compiled);

    /// <summary>
    /// Every page of docs/reference/: index.md, toc.yml, fields.md, nasm.md, and a page per section.
    /// </summary>
    /// <param name="header">httpasm.h, read.</param>
    /// <param name="fieldsHeader">httpasm_fields.h's text.</param>
    /// <param name="inc">httpasm.inc's text.</param>
    /// <returns>Each page's file name and content, "\n" line endings.</returns>
    /// <exception cref="InvalidDataException">A page would name an .md file that is not one of the reference's own
    /// pages, or httpasm_fields.h does not read.</exception>
    public static IReadOnlyDictionary<string, string> Make(Header header, string fieldsHeader, string inc)
    {
        var pages = new SortedDictionary<string, string>(StringComparer.Ordinal);
        foreach (Section section in header.All)
        {
            pages[section.Name.Slug + ".md"] = SectionPage(section);
        }

        pages["fields.md"] = FieldsPage(fieldsHeader);
        pages["nasm.md"] = NasmPage(header, inc);
        pages["index.md"] = IndexPage(header);
        pages["toc.yml"] = Toc(header);

        // The rule: no page names an .md file but the knowledge base's own. The reference links only to its own
        // pages, so any ".md" name that is not one of them came from the header's text: refuse it, naming the
        // passage's page, so a rewrite is added for it.
        foreach ((string name, string content) in pages)
        {
            foreach (Match m in MdName.Matches(content))
            {
                if (!pages.ContainsKey(m.Value))
                {
                    throw new InvalidDataException($"{name} would name \"{m.Value}\" (add a rewrite for its passage in httpasm.h)");
                }
            }
        }

        return pages;
    }

    /// <summary>
    /// A section's page: its title, its banner as prose, the declarations it makes as links, then each group of
    /// the header - the comment and the declaration together, verbatim, as C - under a heading naming what it
    /// declares (groups that declare nothing, constants and notes, come without one).
    /// </summary>
    /// <param name="section">The section.</param>
    /// <returns>The page's markdown.</returns>
    private static string SectionPage(Section section)
    {
        var b = new StringBuilder();
        b.Append("# ").Append(section.Name.Title).Append("\n\n");
        b.Append(Prose(section.Banner)).Append("\n\n");
        string[] names = [.. section.Groups.SelectMany(g => g.Functions.Concat(g.Types)).Distinct()];
        if (names.Length > 0)
        {
            b.Append("**In this section:** ").Append(string.Join(" · ", names.Select(n => $"[`{n}`](#{n})"))).Append("\n\n");
        }

        b.Append("> [!NOTE]\n> The declarations and their comments below are `httpasm.h`'s own. A label such as `(M4 step 6a)` names the\n> development step that added what follows it.\n\n");
        foreach (Group group in section.Groups)
        {
            string[] declared = [.. group.Functions.Concat(group.Types).Distinct()];
            if (declared.Length > 0)
            {
                // An anchor per name, so the section's links and other pages can point at any one of a group's
                // declarations; the heading names them all.
                foreach (string n in declared)
                {
                    b.Append("<a id=\"").Append(n).Append("\"></a>\n");
                }

                b.Append("\n### ").Append(string.Join(", ", declared.Select(n => $"`{n}`"))).Append("\n\n");
            }

            b.Append("```c\n").Append(group.Text).Append("\n```\n\n");
        }

        return b.ToString().TrimEnd('\n') + "\n";
    }

    /// <summary>
    /// A banner's lines as one markdown paragraph: joined with spaces, every character markdown could take for
    /// syntax escaped, so the header's words come through as written.
    /// </summary>
    /// <param name="lines">The banner's lines.</param>
    /// <returns>The paragraph.</returns>
    private static string Prose(IReadOnlyList<string> lines)
    {
        string joined = string.Join(' ', lines.Where(l => l.Length > 0).Select(l => l.Trim()));
        var b = new StringBuilder(joined.Length + 32);
        foreach (char c in joined)
        {
            if (c is '\\' or '*' or '_' or '`' or '<' or '>' or '[' or ']' or '#' or '|')
            {
                b.Append('\\');
            }

            b.Append(c);
        }

        return b.ToString();
    }

    /// <summary>The known fields' page: httpasm_fields.h's ids, names and constants as a table.</summary>
    /// <param name="fieldsHeader">httpasm_fields.h's text.</param>
    /// <returns>The page's markdown.</returns>
    /// <exception cref="InvalidDataException">No field reads, or the count the header states differs from the fields found.</exception>
    private static string FieldsPage(string fieldsHeader)
    {
        MatchCollection rows = Regex.Matches(fieldsHeader, @"^#define (HTTPASM_FIELD_\w+) (\d+) /\* (\S+) \*/$", RegexOptions.Multiline);
        Match count = Regex.Match(fieldsHeader, @"^#define HTTPASM_FIELD_COUNT (\d+)$", RegexOptions.Multiline);
        if (rows.Count == 0 || !count.Success || int.Parse(count.Groups[1].Value, System.Globalization.CultureInfo.InvariantCulture) != rows.Count)
        {
            throw new InvalidDataException($"httpasm_fields.h: {rows.Count} fields read, HTTPASM_FIELD_COUNT says {(count.Success ? count.Groups[1].Value : "nothing")}");
        }

        var b = new StringBuilder();
        b.Append("# Known fields\n\n");
        b.Append("Every field record carries its field's id (`httpasm_field.id`), 0 for a name that is not a known field, so code that\n");
        b.Append("looks for a field compares a number, not a string. `httpasm_field_id` finds a name's id and `httpasm_field_name` gives an\n");
        b.Append("id's name. `httpasm_fields.h` defines them, generated from RFC 7541 appendix A, RFC 9204 appendix A, RFC 9113 8.2.2 and\n");
        b.Append("RFC 9110 6.6.2; an id never changes once given.\n\n");
        b.Append($"{rows.Count} fields:\n\n");
        b.Append("| Id | Name | Constant |\n|---|---|---|\n");
        foreach (Match m in rows)
        {
            b.Append("| ").Append(m.Groups[2].Value).Append(" | `").Append(m.Groups[3].Value).Append("` | `").Append(m.Groups[1].Value).Append("` |\n");
        }

        return b.ToString();
    }

    /// <summary>
    /// The NASM page: how an assembly program uses the ABI, and - computed - the functions httpasm.h declares
    /// that httpasm.inc has no extern for, which such a program declares itself.
    /// </summary>
    /// <param name="header">httpasm.h, read.</param>
    /// <param name="inc">httpasm.inc's text.</param>
    /// <returns>The page's markdown.</returns>
    private static string NasmPage(Header header, string inc)
    {
        var declared = new SortedSet<string>(header.All.SelectMany(s => s.Groups).SelectMany(g => g.Functions), StringComparer.Ordinal);
        var externs = new SortedSet<string>(Regex.Matches(inc, @"^\s*extern\s+(httpasm_\w+)", RegexOptions.Multiline).Select(m => m.Groups[1].Value), StringComparer.Ordinal);
        string[] missing = [.. declared.Where(n => !externs.Contains(n))];
        string[] extra = [.. externs.Where(n => !declared.Contains(n))];
        var b = new StringBuilder();
        b.Append("# NASM\n\n");
        b.Append("An assembly program calls `libhttpasm.so` through the same C ABI as a C program, with the System V calling convention.\n");
        b.Append("`httpasm.inc` gives it the declarations: the functions as `extern`s, and - through `httpasm_abi.inc`, which it includes -\n");
        b.Append("every structure as a `struc` with the same offsets as `httpasm.h`, and every flag, id and constant as an `equ`.\n\n");
        b.Append("```nasm\n%include \"httpasm.inc\"\n\n        call    httpasm_abi_version wrt ..plt   ; eax = 0 until the first release\n```\n\n");
        b.Append("The structures' sizes are checked at run time by the tests, which hold every `struc` to `httpasm_struct_size`.\n\n");
        b.Append($"## Functions without an extern\n\n`httpasm.h` declares {declared.Count} functions; `httpasm.inc` has an `extern` for {declared.Count - missing.Length} of them.\n");
        if (missing.Length > 0)
        {
            b.Append($"The other {missing.Length} are called the same way once the program declares them itself (`extern httpasm_zlib_decompress`):\n\n");
            b.Append(string.Join(" · ", missing.Select(n => $"`{n}`"))).Append("\n");
        }

        if (extra.Length > 0)
        {
            b.Append($"\n`httpasm.inc` also declares {extra.Length} names `httpasm.h` does not: ").Append(string.Join(" · ", extra.Select(n => $"`{n}`"))).Append(".\n");
        }

        return b.ToString();
    }

    /// <summary>The index: what the reference is, its conventions, and the sections by area with what each declares.</summary>
    /// <param name="header">httpasm.h, read.</param>
    /// <returns>The page's markdown.</returns>
    private static string IndexPage(Header header)
    {
        int functions = header.All.SelectMany(s => s.Groups).SelectMany(g => g.Functions).Distinct().Count();
        int types = header.All.SelectMany(s => s.Groups).SelectMany(g => g.Types).Distinct().Count();
        var b = new StringBuilder();
        b.Append("# Reference\n\n");
        b.Append("The C ABI of `libhttpasm.so`, section by section, as `httpasm.h` declares it: every function, structure and callback\n");
        b.Append("with its contract - what it takes, what it returns, what it refuses, its footguns - in the header's own words. ");
        b.Append($"{functions} functions and {types} types in {header.All.Count} sections.\n\n");
        b.Append("> [!NOTE]\n> **Not released yet.** The ABI's version is 0 (`httpasm_abi_version`), and nothing is promised before the first\n> release: check the version against the header a program was compiled with.\n\n");
        b.Append("## Conventions\n\n");
        b.Append("- **System V AMD64**, Linux x64. Every function is `httpasm_*`; nothing else is exported.\n");
        // The function's contract is on the Basics section's library page, not the structures page: DocFX's
        // --warningsAsErrors build checks every bookmark, and refuses a link to an anchor the target page lacks.
        b.Append("- **Structures have fixed layouts.** `httpasm_struct_size(id)` returns each one's size (see [the library](library.md#httpasm_struct_size)),\n  so a binding checks its own copies.\n");
        b.Append("- **No function allocates unless it says so.** Parsers fill the caller's structures, with pointers into the caller's\n  buffers, valid while those are.\n");
        b.Append("- **Errors are negative:** `-errno` for the system's failures, `-(HTTPASM_ERROR_RULE + rule)` for an HTTP rule,\n  `HTTPASM_ERROR_TLS_ALERT + alert` for TLS, and each protocol's own codes negated.\n");
        b.Append("- **Footguns are marked** `Footgun:` in the comments.\n\n");
        foreach (string area in Areas)
        {
            Section[] inArea = [.. Header.Sections.Where(s => s.Area == area).Select(n => header.All.First(s => s.Name == n))];
            if (inArea.Length == 0 && area != "Basics")
            {
                continue;
            }

            b.Append("## ").Append(area).Append("\n\n| Section | Declares |\n|---|---|\n");
            foreach (Section s in inArea)
            {
                int f = s.Groups.SelectMany(g => g.Functions).Distinct().Count();
                int t = s.Groups.SelectMany(g => g.Types).Distinct().Count();
                b.Append("| [").Append(s.Name.Title).Append("](").Append(s.Name.Slug).Append(".md) | ")
                    .Append(Count(f, "function")).Append(", ").Append(Count(t, "type")).Append(" |\n");
            }

            if (area == "Basics")
            {
                b.Append("| [Known fields](fields.md) | the ids of `httpasm_fields.h` |\n");
                b.Append("| [NASM](nasm.md) | `httpasm.inc` for assembly programs |\n");
            }

            b.Append('\n');
        }

        return b.ToString().TrimEnd('\n') + "\n";
    }

    /// <summary>"1 function", "3 types", "no type": a count with its noun.</summary>
    /// <param name="n">The count.</param>
    /// <param name="noun">The singular noun.</param>
    /// <returns>The phrase.</returns>
    private static string Count(int n, string noun) => n == 0 ? $"no {noun}" : n == 1 ? $"1 {noun}" : $"{n} {noun}s";

    /// <summary>The menu: the overview, then each area's pages, the basics' two extra pages among them.</summary>
    /// <param name="header">httpasm.h, read.</param>
    /// <returns>toc.yml's text.</returns>
    private static string Toc(Header header)
    {
        var b = new StringBuilder();
        b.Append("- name: Overview\n  href: index.md\n");
        foreach (string area in Areas)
        {
            b.Append("- name: ").Append(area).Append("\n  items:\n");
            foreach (SectionName n in Header.Sections.Where(s => s.Area == area))
            {
                b.Append("  - name: ").Append(Yaml(n.Title)).Append("\n    href: ").Append(n.Slug).Append(".md\n");
            }

            if (area == "Basics")
            {
                b.Append("  - name: Known fields\n    href: fields.md\n  - name: NASM\n    href: nasm.md\n");
            }
        }

        return b.ToString();
    }

    /// <summary>A YAML scalar: quoted when it holds a character YAML could read as syntax.</summary>
    /// <param name="s">The text.</param>
    /// <returns>The scalar.</returns>
    private static string Yaml(string s) => s.IndexOfAny([':', '#', '\'', '"']) >= 0 ? "\"" + s.Replace("\"", "\\\"", StringComparison.Ordinal) + "\"" : s;
}

/// <summary>Writing the pages, or checking them.</summary>
internal static class Output
{
    /// <summary>Writes every page into the folder and removes any other file there (the folder is the tool's alone).</summary>
    /// <param name="folder">docs/reference.</param>
    /// <param name="pages">The pages.</param>
    /// <returns>0.</returns>
    /// <exception cref="IOException">A file cannot be written or removed.</exception>
    public static int Write(string folder, IReadOnlyDictionary<string, string> pages)
    {
        Directory.CreateDirectory(folder);
        foreach (string stale in Directory.EnumerateFiles(folder).Where(f => !pages.ContainsKey(Path.GetFileName(f))))
        {
            File.Delete(stale);
        }

        foreach ((string name, string content) in pages)
        {
            File.WriteAllText(Path.Combine(folder, name), content, new UTF8Encoding(false));
        }

        Console.WriteLine($"reference: wrote {pages.Count} files into {folder}");
        return 0;
    }

    /// <summary>
    /// Compares the folder with the pages, line endings aside (a Windows checkout may hold CRLF): every page present
    /// and equal, nothing else there.
    /// </summary>
    /// <param name="folder">docs/reference.</param>
    /// <param name="pages">The pages.</param>
    /// <returns>0 when they match; 1, each difference named on stderr, when not.</returns>
    public static int Check(string folder, IReadOnlyDictionary<string, string> pages)
    {
        var problems = new List<string>();
        foreach ((string name, string content) in pages)
        {
            string path = Path.Combine(folder, name);
            if (!File.Exists(path))
            {
                problems.Add($"{name}: missing");
            }
            else if (File.ReadAllText(path).Replace("\r\n", "\n") != content)
            {
                problems.Add($"{name}: differs from what the headers make");
            }
        }

        if (Directory.Exists(folder))
        {
            problems.AddRange(Directory.EnumerateFiles(folder).Select(Path.GetFileName).Where(n => n is not null && !pages.ContainsKey(n))
                .Select(n => $"{n}: not made from the headers (remove it)"));
        }

        foreach (string problem in problems)
        {
            Console.Error.WriteLine($"reference: {problem}");
        }

        Console.WriteLine(problems.Count == 0 ? $"reference: {pages.Count} files current" : "reference: run `dotnet run docs/reference.cs -- write`");
        return problems.Count == 0 ? 0 : 1;
    }
}
