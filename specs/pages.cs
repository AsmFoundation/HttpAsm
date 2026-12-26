// =============================================================================
// pages.cs - the knowledge base's registry pages (docs/proof/registry/): one page for each document
// specs/documents.json pins, every row of the requirement registry on it with its status, and an
// index of them all - written from the registry itself, so the pages say what the gate says. And the
// registry's counts in the two hand-written pages that state them: docs/proof/index.md's row on the
// registry, docs/proof/registry.md's table of the milestones; and, the same way, the coverage gate's in
// docs/proof/coverage.md: the marks no test runs, by the kind of their reasons and by what they mark.
//
// A row's status is the gate's: proven when a test names it ([Requirement("RFC9001-5.2-8")]);
// otherwise deferred when its document belongs to a milestone's gate (RegistryTests' M1Documents,
// M2Documents, M3Documents, M4Documents, M5Documents) and a rule of that gate's file (specs/deferred.tsv,
// deferred-m2.tsv, deferred-m3.tsv, deferred-m4.tsv, deferred-m5.tsv) matches it - the first rule that matches speaks for
// it, as in the gate; otherwise open (a document no gate has taken yet: HTTP caching's).
//
// Commands (a .NET 10 file-based app; run them from the repository root):
//   dotnet run specs/pages.cs -- write    write docs/proof/registry/ (index.md, toc.yml, a page a document),
//                                         and the counts into the three pages beside it
//   dotnet run specs/pages.cs -- check    exit 1 when a page differs from what write would make, or one
//                                         is missing or left over (for CI, as specs.cs extract --check)
//
// Inputs: specs/documents.json, specs/requirements.tsv, the four deferral files, tests/coverage/unreachable.tsv, the gates' document
// lists read out of tests/HttpAsm.Tests/RegistryTests.cs (a gate added or renamed there makes this tool
// fail rather than guess), and every tests/HttpAsm.Tests/*.cs for the [Requirement] names and the test
// method each belongs to. The pages name no other .md file (the knowledge base's rule): a deferral reason's pointer to
// one - "(docs/DESIGN.md section 1)" - is left out of the page, and a page that would still name one fails the tool.
//
// Exit status: 0 success; 1 a check failed or an input is missing or malformed; 2 wrong usage.
// =============================================================================
using System.Globalization;
using System.IO.Enumeration;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

if (args.Length != 1 || (args[0] != "write" && args[0] != "check"))
{
    Console.Error.WriteLine("usage: dotnet run specs/pages.cs -- write | check");
    return 2;
}

string root = Directory.GetCurrentDirectory();
if (!File.Exists(Path.Combine(root, "specs", "documents.json")))
{
    Console.Error.WriteLine("pages: run this from the repository root (specs/documents.json was not found)");
    return 2;
}

try
{
    Registry registry = Registry.Load(root);
    IReadOnlyDictionary<string, string> pages = Pages.Make(registry);
    string folder = Path.Combine(root, "docs", "proof", "registry");
    IReadOnlyDictionary<string, string> counted = Pages.Counted(registry, root);
    return args[0] == "write" ? Pages.Write(folder, pages, counted) : Pages.Check(folder, pages, counted);
}
catch (InvalidDataException e)
{
    Console.Error.WriteLine($"pages: {e.Message}");
    return 1;
}

/// <summary>A document specs/documents.json pins.</summary>
/// <param name="Id">Its id, the rows' prefix ("RFC9001", "X690", "UNICODE32-DATA").</param>
/// <param name="Title">Its title.</param>
/// <param name="Milestone">The milestone that took it ("M1" .. "M5"), or "open".</param>
/// <param name="Html">Where a reader finds it.</param>
/// <param name="Sha256">The pinned file's SHA-256, hex: the rows come from exactly that file.</param>
internal sealed record Document(string Id, string Title, string Milestone, string Html, string Sha256);

/// <summary>A row of specs/requirements.tsv: one BCP 14 keyword's sentence, or one grammar block.</summary>
/// <param name="Id">The row's id ("RFC9001-5.4.2-3").</param>
/// <param name="Document">Its document's id.</param>
/// <param name="Section">The section it sits in ("5.4.2").</param>
/// <param name="Title">That section's title.</param>
/// <param name="Keyword">MUST, SHOULD, MAY and the rest, or ABNF for a grammar block.</param>
/// <param name="Actor">Who the sentence binds, when the extraction found one (else empty).</param>
/// <param name="Url">The paragraph's address.</param>
/// <param name="Text">The sentence, or the grammar block on one line.</param>
internal sealed record Row(string Id, string Document, string Section, string Title, string Keyword, string Actor,
    string Url, string Text);

/// <summary>One deferral rule: the rows it matches are not proven in its gate's milestone, for its reason.</summary>
/// <param name="Match">An id, or a glob with * over ids.</param>
/// <param name="Actor">The actor the rows must have, or empty for any.</param>
/// <param name="Keyword">The keyword the rows must have, or empty for any.</param>
/// <param name="Kind">Where the work belongs (a milestone) or the kind of reason (option, design, spec, app).</param>
/// <param name="Reason">Why.</param>
internal sealed record Rule(string Match, string Actor, string Keyword, string Kind, string Reason)
{
    /// <summary>Whether the rule covers a row - the gate's own test (RegistryTests' Deferral.Matches).</summary>
    /// <param name="row">The row.</param>
    /// <returns>True when the id matches the glob and the actor and keyword (when given) are the row's.</returns>
    public bool Matches(Row row) =>
        FileSystemName.MatchesSimpleExpression(Match, row.Id, ignoreCase: false)
        && (Actor.Length == 0 || Actor == row.Actor)
        && (Keyword.Length == 0 || Keyword == row.Keyword);
}

/// <summary>A milestone's gate: the documents it accounts for, and its deferral rules in file order.</summary>
/// <param name="Milestone">"M1", "M2" or "M3".</param>
/// <param name="Documents">The documents' ids, as RegistryTests lists them.</param>
/// <param name="Rules">The rules of its file; the first that matches a row speaks for it.</param>
internal sealed record Gate(string Milestone, IReadOnlySet<string> Documents, IReadOnlyList<Rule> Rules);

/// <summary>Everything the pages are made of, loaded and checked.</summary>
internal sealed class Registry
{
    /// <summary>The pinned documents, in documents.json's order.</summary>
    public required IReadOnlyList<Document> Documents { get; init; }

    /// <summary>The rows, in requirements.tsv's order (each document's in its own order).</summary>
    public required IReadOnlyList<Row> Rows { get; init; }

    /// <summary>The gates, M1 first.</summary>
    public required IReadOnlyList<Gate> Gates { get; init; }

    /// <summary>Each row id the tests name, with the tests that name it ("Class.Method"), sorted.</summary>
    public required IReadOnlyDictionary<string, IReadOnlyList<string>> Named { get; init; }

    /// <summary>
    /// Loads every input from the repository at <paramref name="root"/>.
    /// </summary>
    /// <param name="root">The repository's root.</param>
    /// <returns>The registry.</returns>
    /// <exception cref="InvalidDataException">An input is missing or not in the shape this tool reads (a gate's
    /// document list not found in RegistryTests.cs, a rule without five columns, a row without nine).</exception>
    public static Registry Load(string root)
    {
        string specs = Path.Combine(root, "specs");
        string tests = Path.Combine(root, "tests", "HttpAsm.Tests");
        return new Registry
        {
            Documents = LoadDocuments(Path.Combine(specs, "documents.json")),
            Rows = LoadRows(Path.Combine(specs, "requirements.tsv")),
            Gates =
            [
                LoadGate(tests, specs, "M1", "M1Documents", "deferred.tsv"),
                LoadGate(tests, specs, "M2", "M2Documents", "deferred-m2.tsv"),
                LoadGate(tests, specs, "M3", "M3Documents", "deferred-m3.tsv"),
                LoadGate(tests, specs, "M4", "M4Documents", "deferred-m4.tsv"),
                LoadGate(tests, specs, "M5", "M5Documents", "deferred-m5.tsv"),
            ],
            Named = LoadNamed(tests),
        };
    }

    /// <summary>Reads documents.json's "documents" array (beside it, the file's "comment").</summary>
    /// <param name="path">The file.</param>
    /// <returns>The documents.</returns>
    /// <exception cref="InvalidDataException">The file is missing, has no "documents" array, or an entry lacks a
    /// field.</exception>
    private static List<Document> LoadDocuments(string path)
    {
        JsonArray items = JsonNode.Parse(Read(path))?["documents"] as JsonArray
            ?? throw new InvalidDataException($"{path}: no \"documents\" array");
        var documents = new List<Document>();
        foreach (JsonNode? item in items)
        {
            string Field(string name) => (string?)item?[name] ?? throw new InvalidDataException($"{path}: an entry has no {name}");
            documents.Add(new Document(Field("id"), Field("title"), Field("milestone"), Field("html"), Field("sha256")));
        }

        return documents;
    }

    /// <summary>Reads requirements.tsv (its header first: id, document, section, title, keyword, actor, milestone,
    /// url, text).</summary>
    /// <param name="path">The file.</param>
    /// <returns>The rows in file order.</returns>
    /// <exception cref="InvalidDataException">The file is missing or a line has not nine columns.</exception>
    private static List<Row> LoadRows(string path)
    {
        var rows = new List<Row>();
        foreach (string line in Lines(path).Skip(1))
        {
            if (line.Length == 0)
            {
                continue;   // the file's last line ends with a newline: an empty "line" follows it
            }

            string[] f = line.Split('\t');
            if (f.Length != 9)
            {
                throw new InvalidDataException($"{path}: a row has {f.Length} columns, not 9: {line[..Math.Min(80, line.Length)]}");
            }

            rows.Add(new Row(f[0], f[1], f[2], f[3], f[4], f[5], f[7], f[8]));
        }

        return rows;
    }

    /// <summary>
    /// A gate: its documents read out of RegistryTests.cs (the array named <paramref name="field"/>) and its rules
    /// from <paramref name="file"/>. Reading the test's own list rather than repeating it here keeps the pages and
    /// the gate from ever disagreeing about which documents a milestone accounts for.
    /// </summary>
    /// <param name="tests">The test project's folder.</param>
    /// <param name="specs">The specs folder.</param>
    /// <param name="milestone">The gate's milestone.</param>
    /// <param name="field">The array's name in RegistryTests.cs.</param>
    /// <param name="file">The deferral file's name.</param>
    /// <returns>The gate.</returns>
    /// <exception cref="InvalidDataException">The array is not found, or a rule is malformed.</exception>
    private static Gate LoadGate(string tests, string specs, string milestone, string field, string file)
    {
        string source = Read(Path.Combine(tests, "RegistryTests.cs"));
        Match list = Regex.Match(source, $@"\b{field}\s*=\s*\[(?<ids>[^\]]*)\]", RegexOptions.Singleline);
        if (!list.Success)
        {
            throw new InvalidDataException($"RegistryTests.cs has no {field} array: the gates changed shape - teach pages.cs");
        }

        HashSet<string> documents = Regex.Matches(list.Groups["ids"].Value, "\"([^\"]+)\"").Select(m => m.Groups[1].Value)
            .ToHashSet(StringComparer.Ordinal);
        var rules = new List<Rule>();
        string path = Path.Combine(specs, file);
        foreach (string line in Lines(path))
        {
            if (line.Length == 0 || line.StartsWith('#'))
            {
                continue;   // comments and blank lines, as the gate reads the file
            }

            string[] f = line.Split('\t');
            if (f.Length != 5 || f[4].Trim().Length == 0)
            {
                throw new InvalidDataException($"{path}: a rule needs match, actor, keyword, kind and a reason: {line}");
            }

            rules.Add(new Rule(f[0], f[1], f[2], f[3], f[4]));
        }

        return new Gate(milestone, documents, rules);
    }

    /// <summary>
    /// Every row id the tests name, each with the tests that name it. A [Requirement] attribute may list several
    /// ids and span lines; its test is the first method declared after it, in the class that encloses it: the
    /// class declared last before it whose declaration is indented less than the attribute (a partial class split
    /// across files names itself in each).
    /// </summary>
    /// <param name="tests">The test project's folder.</param>
    /// <returns>Id to "Class.Method" names, each list sorted and without repeats.</returns>
    /// <exception cref="InvalidDataException">An attribute is followed by a closing brace before any test method
    /// this reader can recognize, so the row would be credited to the wrong test.</exception>
    /// <remarks>
    /// Two ways the class was once misread, both found when DocFX first built the pages (2026-12-10):
    /// <list type="bullet">
    /// <item>The word "class" in prose. Doc comments say "at every length class it finds ...", and a pattern
    /// that matched <c>class\s+\w+</c> anywhere credited the tests below them to a class "it" or "the". Only a
    /// declaration line counts now: indentation, any attributes, modifiers, then <c>class</c>.</item>
    /// <item>A nested helper class. OcspValidationTests and RevocationTests declare <c>Hierarchy</c> inside them,
    /// above their tests, and "the class declared last" credited those tests to <c>Hierarchy</c>. A test's
    /// attribute sits one level inside its class, so its class is the last declaration indented less than the
    /// attribute; a nested class at the attribute's own depth is a sibling of the test, never its owner. This
    /// holds for file-scoped namespaces (classes at column 0) and block-scoped ones (column 4) alike.</item>
    /// </list>
    /// </remarks>
    private static Dictionary<string, IReadOnlyList<string>> LoadNamed(string tests)
    {
        var named = new Dictionary<string, SortedSet<string>>(StringComparer.Ordinal);
        var attribute = new Regex(@"\[Requirement\((?<ids>.*?)\)\]", RegexOptions.Singleline);
        // Modifiers in any order and number (public unsafe void, internal static async Task, ...): a test's return
        // type is void, Task or ValueTask.
        var method = new Regex(@"\b(?:(?:public|internal|private|protected|static|async|unsafe|override|virtual|sealed|new|extern)\s+)+(?:void|Task|ValueTask)\s+(?<name>\w+)\s*\(");
        // A class declaration: at the start of a line after its indentation (captured, to tell nesting), any
        // attributes on the same line, then modifiers in any order. Never the word in a comment or a string.
        var type = new Regex(@"^(?<indent>[ \t]*)(?:\[[^\]\r\n]*\]\s*)*(?:(?:public|internal|private|protected|static|sealed|abstract|partial|unsafe|file|new)\s+)*class\s+(?<name>\w+)", RegexOptions.Multiline);
        var blockEnd = new Regex(@"^\s*\}", RegexOptions.Multiline);
        foreach (string file in Directory.EnumerateFiles(tests, "*.cs", SearchOption.AllDirectories).Order(StringComparer.Ordinal))
        {
            if (file.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}", StringComparison.Ordinal)
                || file.Contains($"{Path.DirectorySeparatorChar}bin{Path.DirectorySeparatorChar}", StringComparison.Ordinal))
            {
                continue;   // build outputs hold copies, not tests
            }

            string source = Read(file);
            Match[] classes = type.Matches(source).ToArray();   // in source order, each with its indentation
            foreach (Match a in attribute.Matches(source))
            {
                Match m = method.Match(source, a.Index + a.Length);
                // The attribute's column: its class is the last declaration before it indented less than this,
                // so a helper class nested beside the tests (at the attribute's own depth) is passed over.
                int column = a.Index - (source.LastIndexOf('\n', a.Index) + 1);
                Match? c = classes.LastOrDefault(k => k.Index < a.Index && k.Groups["indent"].Length < column);
                if (!m.Success || c is null)
                {
                    continue;   // RequirementAttribute.cs's own documentation mentions the form: no test follows it
                }

                // Between an attribute and its method lie only other attributes: a block's closing brace there means
                // the search ran past a declaration it cannot read, and would credit the row to the wrong test.
                if (blockEnd.IsMatch(source[(a.Index + a.Length)..m.Index]))
                {
                    int line = source[..a.Index].Count(ch => ch == '\n') + 1;
                    throw new InvalidDataException($"{file}:{line}: no test method this tool can read follows the [Requirement]");
                }

                string test = $"{c.Groups["name"].Value}.{m.Groups["name"].Value}";
                foreach (Match id in Regex.Matches(a.Groups["ids"].Value, "\"([^\"]+)\""))
                {
                    if (!named.TryGetValue(id.Groups[1].Value, out SortedSet<string>? set))
                    {
                        named[id.Groups[1].Value] = set = new SortedSet<string>(StringComparer.Ordinal);
                    }

                    set.Add(test);
                }
            }
        }

        return named.ToDictionary(p => p.Key, p => (IReadOnlyList<string>)p.Value.ToList(), StringComparer.Ordinal);
    }

    /// <summary>A file's text.</summary>
    /// <param name="path">The file.</param>
    /// <returns>Its text.</returns>
    /// <exception cref="InvalidDataException">It does not exist.</exception>
    private static string Read(string path) =>
        File.Exists(path) ? File.ReadAllText(path) : throw new InvalidDataException($"{path} was not found");

    /// <summary>A file's lines, line endings of either kind.</summary>
    /// <param name="path">The file.</param>
    /// <returns>Its lines.</returns>
    /// <exception cref="InvalidDataException">It does not exist.</exception>
    private static string[] Lines(string path) => Read(path).Replace("\r\n", "\n").Split('\n');
}

/// <summary>What the gate says of one row.</summary>
/// <param name="Kind">Proven, Deferred or Open.</param>
/// <param name="Tests">The tests that name it (Proven).</param>
/// <param name="Rule">The rule that speaks for it (Deferred).</param>
internal sealed record Status(string Kind, IReadOnlyList<string> Tests, Rule? Rule);

/// <summary>The pages: made in memory, then written or compared.</summary>
internal static class Pages
{
    /// <summary>The milestones' names in the menu and the index, in order.</summary>
    private static readonly (string Milestone, string Name)[] Milestones =
    [
        ("M1", "Milestone 1: HTTP/1.1 and HTTP/2"),
        ("M2", "Milestone 2: TLS 1.3 and cryptography"),
        ("M3", "Milestone 3: TLS 1.2 and certificates"),
        ("M4", "Milestone 4: QUIC and HTTP/3"),
        ("M5", "Milestone 5: the .NET interfaces"),
        ("open", "Not taken by a milestone yet"),
    ];

    /// <summary>
    /// What proves the documents that give no rows: their text holds no BCP 14 keyword and no grammar block, so
    /// their proof is test data - their own, or the reference implementations'. Written by hand: nothing in the
    /// registry says it, and each sentence names where the proof runs.
    /// </summary>
    private static readonly Dictionary<string, string> ProvenByData = new(StringComparer.Ordinal)
    {
        ["RFC1950"] = "`ZlibTests`: every stream zlib 1.3 (the system's libz) writes at its levels, and .NET's ZLibStream "
            + "(zlib-ng), decompressed octet for octet, with Adler-32 checked; streams written by the tests' own encoder, "
            + "apart from the library, at the format's edges; the `zlib` fuzzer at every CPU tier.",
        ["RFC1951"] = "`ZlibTests`, as for RFC 1950 (DEFLATE is the stream inside every zlib one); the `zlib` fuzzer.",
        ["RFC7932"] = "`BrotliTests`: every stream .NET's Brotli (the reference library) writes, at every quality and window, "
            + "decompressed octet for octet, and every stream the library writes decompressed by it; streams built by hand "
            + "at the bit level; the static dictionary, context tables and transforms proven by the CRC-32 values the RFC "
            + "gives (`specs/brotli.cs --check`, in CI); the `brotli` fuzzer.",
        ["RFC8878"] = "`ZstdTests`: every frame the system's zstd writes (levels, windows, checksums, content sizes, "
            + "multi-block frames, frames back to back) decompressed octet for octet, XXH64 equal to the reference; the "
            + "`zstd` fuzzer.",
        ["RFC8448"] = "Its traces are read from the pinned text itself, so no octet is copied by hand, and held octet for "
            + "octet by `TlsScheduleTests`, `TlsRecordTests`, `TlsMessageTests`, `TlsServerTests` and "
            + "`TlsResumptionTests`: the key schedule, the records and the handshakes.",
        ["RFC7905"] = "`Tls12RecordTests` (each record's nonce, RFC 7905's IV xored with the sequence number) and "
            + "`Tls12ClientTests` (the suites a client offers), with the TLS 1.2 interop peers.",
        ["RFC9851"] = "It sets TLS 1.2 in feature freeze and binds no implementation: nothing to prove. The library adds "
            + "nothing to TLS 1.2 past the documents of milestone 3.",
        ["RFC2268"] = "`Rc2Tests`: the RFC's eight test vectors read from the pinned text, and a model of the RFC in C# held "
            + "to them and to .NET on random keys.",
        ["RFC1321"] = "`Md5Tests`: the RFC's own test suite (A.5), and .NET's MD5 on random messages of every length to 1,000 octets and on "
            + "messages cut at every place; its constants computed again from the RFC's formula by `specs/md5.cs`, in CI; the "
            + "`credentials` fuzzer.",
        ["RFC1952"] = "`ContentCodingTests` (what gzip and .NET's zlib-ng write, undone octet for octet however it is cut; every "
            + "combination of a member's optional fields; members back to back; each check broken), `Crc32Tests` (section 8's CRC held "
            + "to its definition) and the fuzzer `coding_deflate`, which holds the decoder to zlib's verdicts.",
        ["RFC3986"] = "`UriResolveTests`: every example of its section 5.4, normal and abnormal, read from the pinned text; the RFC's own "
            + "pseudocode in C# on every octet in every part and on 40,000 mutated references; and .NET's `Uri` on random ones, each place "
            + "where it reads otherwise written down. The `redirect` fuzzer holds the resolver to uriparser as well.",
        ["UNICODE32-DATA"] = "RFC 4518's tables are built from it by `specs/ldapprep.cs`, which CI runs with `--check`: the "
            + "inputs proven consistent, every code point read back, NFKC held to .NET's on 200,000 strings. `NameTests` "
            + "holds the library's preparation to an oracle written apart (`tests/oracles/ldapprep.py`) over Python's own "
            + "Unicode 3.2 data.",
        ["UNICODE32-EXCLUSIONS"] = "As UnicodeData.txt: read by `specs/ldapprep.cs` for NFKC's compositions, the tables "
            + "checked in CI and the preparation held to the Python oracle by `NameTests`.",
    };

    /// <summary>
    /// Makes every page: each document's, the index and the menu.
    /// </summary>
    /// <param name="registry">The registry.</param>
    /// <returns>File name to content, LF line endings.</returns>
    /// <exception cref="InvalidDataException">A row names a document documents.json does not pin, or a document
    /// with no rows has no sentence in <see cref="ProvenByData"/> (a new pin needs one).</exception>
    public static IReadOnlyDictionary<string, string> Make(Registry registry)
    {
        var byDocument = registry.Rows.GroupBy(r => r.Document).ToDictionary(g => g.Key, g => g.ToList(), StringComparer.Ordinal);
        string[] unknown = byDocument.Keys.Where(k => registry.Documents.All(d => d.Id != k)).ToArray();
        if (unknown.Length > 0)
        {
            throw new InvalidDataException("rows of documents documents.json does not pin: " + string.Join(", ", unknown));
        }

        var pages = new SortedDictionary<string, string>(StringComparer.Ordinal);
        foreach (Document document in registry.Documents)
        {
            List<Row> rows = byDocument.GetValueOrDefault(document.Id) ?? [];
            if (rows.Count == 0 && !ProvenByData.ContainsKey(document.Id))
            {
                throw new InvalidDataException($"{document.Id} gives no rows and has no sentence saying what proves it: add one to ProvenByData");
            }

            pages[FileOf(document)] = DocumentPage(document, rows, rows.Select(r => StatusOf(registry, r)).ToList());
        }

        pages["index.md"] = IndexPage(Summary(registry));
        pages["toc.yml"] = Menu(registry.Documents);

        // The knowledge base names no .md file but its own: any "name.md" a page holds must be one of these pages (the
        // index's links). Another - a deferral reason's pointer Reason did not recognize - fails the tool, so the rule
        // cannot be broken silently by a new deferral.
        foreach ((string name, string content) in pages)
        {
            foreach (Match m in Regex.Matches(content, @"[\w/-]+\.md\b"))
            {
                if (!pages.ContainsKey(m.Value))
                {
                    throw new InvalidDataException($"{name} would name \"{m.Value}\" (a reason's pointer to another .md file: extend Reason)");
                }
            }
        }

        return pages;
    }

    /// <summary>Every document's counts, in documents.json's order: what the index page tells and the hand-written pages
    /// repeat.</summary>
    /// <param name="registry">The registry.</param>
    /// <returns>A document's rows, and how many of them are proven, deferred and open.</returns>
    private static List<(Document Document, int Rows, int Proven, int Deferred, int Open)> Summary(Registry registry)
    {
        ILookup<string, string> kinds = registry.Rows.ToLookup(r => r.Document, r => StatusOf(registry, r).Kind, StringComparer.Ordinal);
        return registry.Documents.Select(d => (d, kinds[d.Id].Count(), kinds[d.Id].Count(k => k == "Proven"),
            kinds[d.Id].Count(k => k == "Deferred"), kinds[d.Id].Count(k => k == "Open"))).ToList();
    }

    /// <summary>
    /// The three hand-written pages that state the registry's counts and the coverage list's, with the counts as they are now
    /// and every other character - line endings too - as it was. A sentence or a table row this tool no longer finds stops it,
    /// rather than leave figures nobody keeps: on 2026-12-23 the overview's were 48 rows behind the registry, though it says that
    /// a figure without a date holds for the code as it stands, and the coverage page's 137 marks behind the list.
    /// </summary>
    /// <param name="registry">The registry.</param>
    /// <param name="root">The repository's root.</param>
    /// <returns>Each file's path and its text.</returns>
    /// <exception cref="InvalidDataException">A page or the list is missing, a page does not say its counts the way it did, once,
    /// or a listed mark's reason begins with no kind the coverage page explains.</exception>
    public static IReadOnlyDictionary<string, string> Counted(Registry registry, string root)
    {
        var summary = Summary(registry);
        string proof = Path.Combine(root, "docs", "proof");
        string index = Path.Combine(proof, "index.md"), table = Path.Combine(proof, "registry.md"), coverage = Path.Combine(proof, "coverage.md");

        // The marks no test runs: file, mark (taken, fall, block), function, branch, reason - "KIND: why", or "KIND (which of
        // several): why".
        string list = Path.Combine(root, "tests", "coverage", "unreachable.tsv");
        string[][] marks = Text(list).Replace("\r\n", "\n").Split('\n').Where(l => l.Length > 0 && l[0] != '#').Select(l => l.Split('\t')).ToArray();
        string covered = Text(coverage);
        string[] kinds = ["unreachable", "rare", "race", "kernel", "root"];
        foreach (string kind in kinds)
        {
            covered = Put(coverage, covered, $@"(?<=^\| `{kind}` \|[^|]*\| )[\d,]+(?= \|\r?$)", N(marks.Count(m => KindOf(m) == kind)));
        }

        if (marks.FirstOrDefault(m => m.Length != 5 || !kinds.Contains(KindOf(m))) is { } odd)
        {
            throw new InvalidDataException($"{list}: a mark whose reason begins with none of {string.Join(", ", kinds)}: {string.Join(' ', odd)}");
        }

        covered = Put(coverage, covered, @"^[\d,]+ marks are listed in all: [\d,]+ taken edges, [\d,]+ fall-through edges and [\d,]+ blocks",
            $"{N(marks.Length)} marks are listed in all: {N(marks.Count(m => m[1] == "taken"))} taken edges, "
            + $"{N(marks.Count(m => m[1] == "fall"))} fall-through edges and {N(marks.Count(m => m[1] == "block"))} blocks");
        string milestones = Text(table);
        foreach ((string milestone, string label) in new[] { ("M1", "1: "), ("M2", "2: "), ("M3", "3: "), ("M4", "4: "), ("M5", "5: "), ("open", "Not taken yet") })
        {
            var part = summary.Where(s => s.Document.Milestone == milestone).ToList();
            int rowless = part.Count(s => s.Rows == 0);
            milestones = Put(table, milestones, $@"(?<=^\| {label}[^|]*\| )[^|]*\|[^|]*\|[^|]*\|[^|]*\|[^|]*(?=\|\r?$)",
                $"{N(part.Count)}{(rowless > 0 ? $" ({N(rowless)} without rows)" : "")} | {N(part.Sum(s => s.Rows))} | {N(part.Sum(s => s.Proven))} | "
                + $"{N(part.Sum(s => s.Deferred))} | {N(part.Sum(s => s.Open))} ");
        }

        return new Dictionary<string, string>(StringComparer.Ordinal)
        {
            [index] = Put(index, Text(index),
                @"\b[\d,]+ documents pinned by SHA-256; [\d,]+ rows: [\d,]+ proven by tests that name them, [\d,]+ deferred each with its reason, [\d,]+ open",
                $"{N(summary.Count)} documents pinned by SHA-256; {N(summary.Sum(s => s.Rows))} rows: {N(summary.Sum(s => s.Proven))} proven by "
                + $"tests that name them, {N(summary.Sum(s => s.Deferred))} deferred each with its reason, {N(summary.Sum(s => s.Open))} open"),
            [table] = milestones,
            [coverage] = covered,
        };

        // A listed mark's kind: its reason's first word.
        static string KindOf(string[] mark) => Regex.Match(mark[^1], "^[a-z]+").Value;

        // A page's text, its line endings kept.
        static string Text(string path) => File.Exists(path) ? File.ReadAllText(path) : throw new InvalidDataException($"{path} was not found");

        // The one place the pattern matches, written anew.
        static string Put(string path, string text, string pattern, string counts)
        {
            int found = Regex.Matches(text, pattern, RegexOptions.Multiline).Count;
            return found == 1
                ? Regex.Replace(text, pattern, _ => counts, RegexOptions.Multiline)
                : throw new InvalidDataException($"{path}: its counts are told {found} times the way this tool knows ({pattern}): teach pages.cs the new way");
        }
    }

    /// <summary>
    /// Writes the pages into <paramref name="folder"/>, and removes the .md and .yml files there that the pages no
    /// longer include (a document unpinned): the folder holds what this tool makes and nothing else. The hand-written pages
    /// beside it are written only when a count in them changed.
    /// </summary>
    /// <param name="folder">docs/proof/registry.</param>
    /// <param name="pages">The pages.</param>
    /// <param name="counted">The hand-written pages with their counts (<see cref="Counted"/>).</param>
    /// <returns>0.</returns>
    public static int Write(string folder, IReadOnlyDictionary<string, string> pages, IReadOnlyDictionary<string, string> counted)
    {
        foreach ((string path, string content) in counted.Where(c => File.ReadAllText(c.Key) != c.Value))
        {
            File.WriteAllText(path, content, new UTF8Encoding(false));
            Console.WriteLine($"pages: wrote the counts into {path}");
        }

        Directory.CreateDirectory(folder);
        foreach (string stale in Directory.EnumerateFiles(folder).Where(f => !pages.ContainsKey(Path.GetFileName(f))))
        {
            File.Delete(stale);
        }

        foreach ((string name, string content) in pages)
        {
            File.WriteAllText(Path.Combine(folder, name), content, new UTF8Encoding(false));
        }

        Console.WriteLine($"pages: wrote {pages.Count} files into {folder}");
        return 0;
    }

    /// <summary>
    /// Compares the folder with the pages, line endings aside (a Windows checkout may hold CRLF): every page present
    /// and equal, nothing else there - and the hand-written pages' counts with the registry's and the coverage list's.
    /// </summary>
    /// <param name="folder">docs/proof/registry.</param>
    /// <param name="pages">The pages.</param>
    /// <param name="counted">The hand-written pages with their counts (<see cref="Counted"/>).</param>
    /// <returns>0 when they match; 1, each difference named on stderr, when not.</returns>
    public static int Check(string folder, IReadOnlyDictionary<string, string> pages, IReadOnlyDictionary<string, string> counted)
    {
        var problems = new List<string>();
        problems.AddRange(counted.Where(c => File.ReadAllText(c.Key) != c.Value)
            .Select(c => $"{Path.GetFileName(c.Key)}: its counts are not the registry's, or the coverage list's"));
        foreach ((string name, string content) in pages)
        {
            string path = Path.Combine(folder, name);
            if (!File.Exists(path))
            {
                problems.Add($"{name}: missing");
            }
            else if (File.ReadAllText(path).Replace("\r\n", "\n") != content)
            {
                problems.Add($"{name}: differs from what the registry makes");
            }
        }

        if (Directory.Exists(folder))
        {
            problems.AddRange(Directory.EnumerateFiles(folder).Select(Path.GetFileName).Where(n => n is not null && !pages.ContainsKey(n))
                .Select(n => $"{n}: not made from the registry (remove it)"));
        }

        foreach (string problem in problems)
        {
            Console.Error.WriteLine($"pages: {problem}");
        }

        Console.WriteLine(problems.Count == 0 ? $"pages: {pages.Count} files current" : "pages: run `dotnet run specs/pages.cs -- write`");
        return problems.Count == 0 ? 0 : 1;
    }

    /// <summary>
    /// The gate's verdict on a row: named by a test; else the first matching rule of its document's gate; else open.
    /// </summary>
    /// <param name="registry">The registry.</param>
    /// <param name="row">The row.</param>
    /// <returns>Its status.</returns>
    private static Status StatusOf(Registry registry, Row row)
    {
        if (registry.Named.TryGetValue(row.Id, out IReadOnlyList<string>? tests))
        {
            return new Status("Proven", tests, null);
        }

        Gate? gate = registry.Gates.FirstOrDefault(g => g.Documents.Contains(row.Document));
        Rule? rule = gate?.Rules.FirstOrDefault(r => r.Matches(row));
        return rule is null ? new Status("Open", [], null) : new Status("Deferred", [], rule);
    }

    /// <summary>One document's page: what pins it, its counts, and its rows by section.</summary>
    /// <param name="document">The document.</param>
    /// <param name="rows">Its rows, in its order.</param>
    /// <param name="statuses">Each row's status, in the same order.</param>
    /// <returns>The page.</returns>
    private static string DocumentPage(Document document, List<Row> rows, List<Status> statuses)
    {
        var page = new StringBuilder();
        page.Append($"# {Label(document, ": ")}\n\n");
        page.Append($"[{NameOf(document)}]({document.Html}) is pinned by its SHA-256, `{document.Sha256}`: the requirement "
            + "registry is extracted from exactly that file, and the extraction fails when the file differs.\n\n");
        if (rows.Count == 0)
        {
            page.Append("Its text holds no BCP 14 keyword and no grammar block, so it gives the registry no rows. What proves it:\n\n");
            page.Append(ProvenByData[document.Id]).Append('\n');
            return page.ToString();
        }

        int proven = statuses.Count(s => s.Kind == "Proven");
        int deferred = statuses.Count(s => s.Kind == "Deferred");
        int open = statuses.Count(s => s.Kind == "Open");
        page.Append("| | |\n|---|---|\n");
        page.Append($"| Rows | {N(rows.Count)}: {string.Join(", ", rows.GroupBy(r => r.Keyword).OrderBy(g => KeywordOrder(g.Key)).Select(g => $"{g.Key} {N(g.Count())}"))} |\n");
        page.Append($"| Proven by a test that names them | {N(proven)} |\n");
        page.Append($"| Deferred, each with its reason | {N(deferred)} |\n");
        page.Append($"| Open | {N(open)}{(open > 0 ? $": {OpenWhy(document)}" : string.Empty)} |\n\n");
        page.Append("A row is the sentence of one keyword (or one grammar block, ABNF), linked to its paragraph. Its status is "
            + "the registry gate's: the tests that name it, the rule that defers it, or open.\n");

        string section = "\u0000";   // no section is NUL: the first row starts one
        for (int i = 0; i < rows.Count; i++)
        {
            Row row = rows[i];
            if (row.Section != section)
            {
                section = row.Section;
                page.Append($"\n## {Cell(row.Section)} {Cell(row.Title)}\n\n");
                page.Append("| Row | Keyword | Requirement | Status |\n|---|---|---|---|\n");
            }

            page.Append($"| [{row.Id}]({row.Url}) | {row.Keyword} | {Requirement(row)} | {StatusCell(statuses[i], document)} |\n");
        }

        return page.ToString();
    }

    /// <summary>The index: every document's counts, by milestone, with the totals.</summary>
    /// <param name="summary">Each document's counts, in documents.json's order.</param>
    /// <returns>The page.</returns>
    private static string IndexPage(List<(Document Document, int Rows, int Proven, int Deferred, int Open)> summary)
    {
        var page = new StringBuilder();
        page.Append("# The registry, document by document\n\n");
        page.Append("Each document HttpAsm implements is pinned by its SHA-256, and every MUST, SHOULD and MAY in its text, "
            + "with each grammar block, is a row of the requirement registry. A row is proven by a test that names it, "
            + "deferred by a rule that gives its reason, or open. These pages are written by `specs/pages.cs` from the "
            + "registry, the tests' names and the deferral rules, and change only when those do.\n\n");
        page.Append($"**In all:** {N(summary.Count)} documents, {N(summary.Sum(s => s.Rows))} rows: {N(summary.Sum(s => s.Proven))} "
            + $"proven, {N(summary.Sum(s => s.Deferred))} deferred, {N(summary.Sum(s => s.Open))} open. "
            + $"{N(summary.Count(s => s.Rows == 0))} documents give no rows: test data proves them.\n");
        foreach ((string milestone, string name) in Milestones)
        {
            var part = summary.Where(s => s.Document.Milestone == milestone).ToList();
            if (part.Count == 0)
            {
                continue;
            }

            page.Append($"\n## {name}\n\n| Document | Title | Rows | Proven | Deferred | Open |\n|---|---|---:|---:|---:|---:|\n");
            foreach (var s in part)
            {
                page.Append($"| [{NameOf(s.Document)}]({FileOf(s.Document)}) | {Cell(s.Document.Title)} | {N(s.Rows)} | {N(s.Proven)} | "
                    + $"{N(s.Deferred)} | {N(s.Open)} |\n");
            }

            page.Append($"| **All** | | **{N(part.Sum(s => s.Rows))}** | **{N(part.Sum(s => s.Proven))}** | "
                + $"**{N(part.Sum(s => s.Deferred))}** | **{N(part.Sum(s => s.Open))}** |\n");
        }

        return page.ToString();
    }

    /// <summary>The folder's menu: the index, then the documents grouped by milestone.</summary>
    /// <param name="documents">The documents, in documents.json's order.</param>
    /// <returns>toc.yml's content.</returns>
    private static string Menu(IReadOnlyList<Document> documents)
    {
        var menu = new StringBuilder("# Written by specs/pages.cs from specs/documents.json: do not edit.\n");
        menu.Append("- name: \"Document by document\"\n  href: index.md\n");
        foreach ((string milestone, string name) in Milestones)
        {
            var part = documents.Where(d => d.Milestone == milestone).ToList();
            if (part.Count == 0)
            {
                continue;
            }

            menu.Append($"- name: \"{name}\"\n  items:\n");
            foreach (Document d in part)
            {
                menu.Append($"  - name: \"{Yaml(Label(d, ", "))}\"\n    href: {FileOf(d)}\n");
            }
        }

        return menu.ToString();
    }

    /// <summary>Why a document's rows are still open: its milestone's gate has not run over it yet.</summary>
    /// <param name="document">The document.</param>
    /// <returns>The reason, for the counts' table.</returns>
    private static string OpenWhy(Document document) => document.Milestone switch
    {
        "open" => "no milestone has taken this document yet",
        _ => $"its gate ({document.Milestone}) must account for these",
    };

    /// <summary>A status as a table cell: up to three tests and a count of the rest; a rule's kind and reason.</summary>
    /// <param name="status">The status.</param>
    /// <param name="document">The row's document (for an open row's reason).</param>
    /// <returns>The cell.</returns>
    private static string StatusCell(Status status, Document document)
    {
        if (status.Kind == "Proven")
        {
            string tests = string.Join(", ", status.Tests.Take(3).Select(t => $"`{t}`"));
            return status.Tests.Count > 3 ? $"Proven: {tests} and {status.Tests.Count - 3} more" : $"Proven: {tests}";
        }

        return status.Rule is { } rule ? $"Deferred ({Cell(rule.Kind)}): {Cell(Reason(rule.Reason))}" : $"Open: {OpenWhy(document)}";
    }

    /// <summary>
    /// A parenthesis in a deferral's reason that points the reader at another of the repository's .md files - "(docs/
    /// DESIGN.md section 1)", "(benchmarks/README.md)" - with the space before it: the knowledge base names no .md file
    /// but its own (the owner's rule), and the reason reads whole without the pointer.
    /// </summary>
    private static readonly Regex MdPointer = new(@"\s*\((?:docs|benchmarks)/[^()]*?\.md\b[^()]*\)", RegexOptions.Compiled);

    /// <summary>A deferral's reason as a page shows it: <see cref="MdPointer"/>'s parentheses left out.</summary>
    /// <param name="reason">The rule's reason, as the deferral file writes it.</param>
    /// <returns>The reason without them.</returns>
    private static string Reason(string reason) => MdPointer.Replace(reason, "");

    /// <summary>A row's requirement for its cell: a grammar block as code, a sentence escaped.</summary>
    /// <param name="row">The row.</param>
    /// <returns>The cell.</returns>
    private static string Requirement(Row row)
    {
        if (row.Keyword != "ABNF")
        {
            return Cell(row.Text);
        }

        // A code span keeps ABNF's brackets, quotes and asterisks literal. A pipe would end the table's cell, and the backslash that
        // keeps it from that is dropped by GitHub and shown by DocFX: such a rule is HTML's code element, whose marks are references.
        if (row.Text.Contains('|'))
        {
            return $"<code>{string.Concat(row.Text.Select(c => char.IsAsciiLetterOrDigit(c) || c == ' ' ? $"{c}" : $"&#{(int)c};"))}</code>";
        }

        // (a backtick in the grammar needs the longer fence)
        return row.Text.Contains('`') ? $"`` {row.Text} ``" : $"`{row.Text}`";
    }

    /// <summary>
    /// Text for a table cell: the characters markdown would read as a cell's end, emphasis, a link, code or HTML
    /// escaped, so the RFC's sentence shows as written.
    /// </summary>
    /// <param name="text">The text.</param>
    /// <returns>The escaped text.</returns>
    private static string Cell(string text) => text
        .Replace("\\", "\\\\").Replace("|", "\\|").Replace("*", "\\*").Replace("_", "\\_").Replace("`", "\\`")
        .Replace("[", "\\[").Replace("]", "\\]").Replace("<", "&lt;").Replace(">", "&gt;");

    /// <summary>A string inside a double-quoted YAML scalar.</summary>
    /// <param name="text">The text.</param>
    /// <returns>It with backslashes and quotes escaped.</returns>
    private static string Yaml(string text) => text.Replace("\\", "\\\\").Replace("\"", "\\\"");

    /// <summary>A document's name as people write it: "RFC 9001", "X.690", or the data file's own title.</summary>
    /// <param name="document">The document.</param>
    /// <returns>The name.</returns>
    private static string NameOf(Document document) => document.Id switch
    {
        "X690" => "X.690",
        "UNICODE32-DATA" => "UnicodeData.txt 3.2.0",
        "UNICODE32-EXCLUSIONS" => "CompositionExclusions.txt 3.2.0",
        string id when id.StartsWith("RFC", StringComparison.Ordinal) => "RFC " + id[3..],
        string id => id,
    };

    /// <summary>
    /// A document's name and title together, for its page's heading and its menu entry: "RFC 9001: Using TLS to
    /// Secure QUIC". A data file's title already names it ("The Unicode Character Database 3.2.0: UnicodeData.txt"),
    /// so it stands alone rather than repeating the name.
    /// </summary>
    /// <param name="document">The document.</param>
    /// <param name="separator">Between the name and the title (": " in a heading, ", " in the menu).</param>
    /// <returns>The label.</returns>
    private static string Label(Document document, string separator) =>
        document.Id.StartsWith("UNICODE", StringComparison.Ordinal) ? document.Title : NameOf(document) + separator + document.Title;

    /// <summary>A document's page's file name: its id in lower case.</summary>
    /// <param name="document">The document.</param>
    /// <returns>"rfc9001.md".</returns>
    private static string FileOf(Document document) => document.Id.ToLowerInvariant() + ".md";

    /// <summary>The order keywords are counted in: the requirements first, the grammar last.</summary>
    /// <param name="keyword">A keyword.</param>
    /// <returns>Its rank.</returns>
    private static int KeywordOrder(string keyword) =>
        Array.IndexOf(["MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED",
            "MAY", "OPTIONAL", "ABNF"], keyword) is int i and >= 0 ? i : 100;

    /// <summary>A count with thousands separators, as every page writes figures.</summary>
    /// <param name="n">The count.</param>
    /// <returns>"5,481".</returns>
    private static string N(int n) => n.ToString("N0", CultureInfo.InvariantCulture);
}
