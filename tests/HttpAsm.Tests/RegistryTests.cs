namespace HttpAsm.Tests;

/// <summary>
/// The tests' claims against the registry: every [Requirement] names a real row, and a report
/// shows how many rows of each document the tests prove so far.
/// </summary>
/// <param name="output">Receives the coverage report.</param>
public sealed class RegistryTests(ITestOutputHelper output)
{
    /// <summary>
    /// The documents specs/documents.json pins; the registry must hold rows of each. M2's are
    /// TLS 1.3 (RFC 9846, which obsoleted RFC 8446 in July 2026, and the extensions M2 builds),
    /// certificate compression with its codecs, and the cryptographic RFCs. The codecs' formats
    /// (RFC 1950, 1951, 7932, 8878) are written without BCP 14 keywords or grammar blocks, so
    /// they give no rows and are left out here: their proof is the formats' own test data, as
    /// NIST's standards' is their vectors (docs/DESIGN.md section 5). M2's step 3 adds the
    /// encoding rules (ITU-T X.690, whose rows are transcribed by hand in specs/x690.tsv), PEM
    /// (RFC 7468), the private key formats (RFC 5958, 5915, 8410) and the public keys' identifiers
    /// (RFC 5480, 4055), and RFC 5280, whose certificate structure step 3 reads (the rest is M3's).
    /// RFC 8448, TLS 1.3's example handshake traces (pinned for step 4), has no BCP 14 keyword
    /// either: its traces are the key schedule's and the record layer's test data. M3 step 9d
    /// added the TLS 1.2 documents; step 10a, the rest of M3's (<see cref="M3Documents"/>); M4
    /// step 12a, the rest of M4's (<see cref="M4Documents"/>).
    /// </summary>
    private static readonly string[] Documents =
        ["RFC9110", "RFC9111", "RFC9112", "RFC9113", "RFC7541", "RFC9846", "RFC10024", "RFC9963", "RFC8449", "RFC7301", "RFC6066",
         "RFC7919", "RFC9849", "RFC9180", "RFC9149", "RFC9850", "RFC9345", "RFC8879", "RFC7748", "RFC8032", "RFC8439", "RFC5869",
         "RFC8017", "X690", "RFC7468", "RFC5958", "RFC5915", "RFC5480", "RFC8410", "RFC4055", "RFC5280",
         "RFC9000", "RFC9001", "RFC9002", "RFC9114", "RFC9204",
         "RFC5246", "RFC7627", "RFC8422", "RFC5288", "RFC5289", "RFC5746", "RFC7685", "RFC9325", "RFC8996", "RFC9852", "RFC10015", "RFC9155",
         "RFC6818", "RFC9549", "RFC9598", "RFC9608", "RFC9618", "RFC9925", "RFC10007", "RFC4518", "RFC3454", "RFC9525", "RFC7292",
         "RFC8018", "RFC9879", "RFC6960", "RFC9654", "RFC9919", "RFC6962", "RFC9162",
         "RFC8999", "RFC9368", "RFC9369", "RFC9287", "RFC9221", "RFC8899", "RFC9438", "RFC9406", "RFC9959", "RFC7838", "RFC9931",
         "RFC5756", "RFC8813", "RFC9295"];

    /// <summary>A typo in a [Requirement] would claim a proof of nothing: every id must be a row.</summary>
    [Fact]
    public void EveryNamedRequirementExists()
    {
        string[] unknown = Registry.NamedByTests()
            .Where(n => !Registry.Rows.ContainsKey(n.Id))
            .Select(n => $"{n.Test.DeclaringType?.Name}.{n.Test.Name}: {n.Id}")
            .ToArray();
        Assert.True(unknown.Length == 0, "Not in specs/requirements.tsv:\n" + string.Join('\n', unknown));
    }

    /// <summary>
    /// How many rows of each document the tests name, by milestone. A report, not a gate yet:
    /// docs/DESIGN.md's M1 exit criteria turn it into one for the M1 documents.
    /// </summary>
    [Fact]
    public void CoverageReport()
    {
        HashSet<string> proven = Registry.NamedByTests().Select(n => n.Id).ToHashSet(StringComparer.Ordinal);
        Assert.All(Documents, d => Assert.Contains(Registry.Rows.Values, r => r.Document == d));

        output.WriteLine($"{"document",-9} {"milestone",-9} {"rows",6} {"proven",7}");
        foreach (var document in Registry.Rows.Values.GroupBy(r => r.Document))
        {
            int rows = document.Count();
            int named = document.Count(r => proven.Contains(r.Id));
            output.WriteLine($"{document.Key,-9} {document.First().Milestone,-9} {rows,6} {named,7}");
        }

        output.WriteLine($"{"total",-9} {"",-9} {Registry.Rows.Count,6} {proven.Count,7}");
    }

    /// <summary>The documents milestone 1 must account for, row by row (docs/DESIGN.md, M1's exit):
    /// the semantics, HTTP/1.1, HTTP/2, HPACK, and RFC 6585's status codes (the server sends its
    /// 431), every document specs/documents.json assigns to M1.</summary>
    private static readonly string[] M1Documents = ["RFC9110", "RFC9112", "RFC9113", "RFC7541", "RFC6585"];

    /// <summary>
    /// M1's gate: every row of RFC 9110, 9112, 9113 and 7541 is proven by a test that names it,
    /// or deferred in specs/deferred.tsv with a milestone and a reason. A row's reason is the
    /// first rule in the file that matches it, so a narrow rule placed before a broad one speaks
    /// for its rows. Two kinds of staleness fail the gate too, so the file cannot drift into
    /// claiming that done work is pending: an exact-id rule for a row a test proves, and a rule
    /// that is the first match of no unproven row at all (it defers nothing). The report gives,
    /// per document, the rows proven and the rows deferred, by milestone.
    /// </summary>
    [Fact]
    public void AccountsForEveryM1Row() => AccountFor(M1Documents, "deferred.tsv");

    /// <summary>
    /// The documents milestone 2 must account for, row by row (docs/DESIGN.md, M2 step 6): TLS
    /// 1.3 (RFC 9846) and the extensions M2 built (RFC 10024's hybrids, 9963's legacy PKCS#1,
    /// 8449's record size limit, 7301's ALPN, 6066's extensions, 7919's FFDHE groups, 9849's ECH,
    /// 9180's HPKE, 9149's ticket requests, 9850's key log, 9345's delegated credentials, 8879's
    /// certificate compression), the cryptographic RFCs the engine's primitives implement (7748,
    /// 8032, 8439, 5869, 8017, 6979), and the formats step 3 reads (X.690, RFC 7468, 5958, 5915,
    /// 5480, 8410, 4055). <see cref="AccountsForEveryM2Row"/> checks too that no M2 row lies
    /// outside them, so a document pinned for M2 later cannot slip past the gate.
    /// </summary>
    private static readonly string[] M2Documents =
        ["RFC9846", "RFC10024", "RFC9963", "RFC8449", "RFC7301", "RFC6066", "RFC7919", "RFC9849", "RFC9180", "RFC9149", "RFC9850",
         "RFC9345", "RFC8879", "RFC7748", "RFC8032", "RFC8439", "RFC5869", "RFC8017", "RFC6979", "X690", "RFC7468", "RFC5958", "RFC5915",
         "RFC5480", "RFC8410", "RFC4055"];

    /// <summary>
    /// M2's gate, as M1's: every row of M2's documents is proven by a test that names it, or
    /// deferred in specs/deferred-m2.tsv with a milestone (M3 for TLS 1.2, certificates'
    /// validation and revocation) or a kind (option, design, spec, app) and a reason, the same
    /// staleness rules holding; and every row the registry assigns to M2 belongs to one of the
    /// documents named here.
    /// </summary>
    [Fact]
    public void AccountsForEveryM2Row()
    {
        string[] outside = Registry.Rows.Values.Where(r => r.Milestone == "M2" && !M2Documents.Contains(r.Document))
            .Select(r => r.Document).Distinct().ToArray();
        Assert.True(outside.Length == 0, "M2 rows of documents the gate does not name: " + string.Join(", ", outside));
        AccountFor(M2Documents, "deferred-m2.tsv");
    }

    /// <summary>
    /// The documents milestone 3 must account for, row by row (docs/DESIGN.md, M3 steps 9d and 10a): the TLS 1.2
    /// documents - RFC 5246 with RFC 7627's extended master secret, RFC 8422's ECC, RFC 5288's and 5289's AES-GCM
    /// suites, RFC 5746's renegotiation_info, RFC 7685's padding, BCP 195 (RFC 9325, 8996), RFC 9852, RFC 10015 and
    /// RFC 9155 -; RFC 5280 with its updates (RFC 6818, 9549, 9598, 9608, 9618, 9925, 10007) and the LDAP StringPrep
    /// its names are compared by (RFC 4518, 3454); RFC 9525's service identity; PKCS #12 (RFC 7292) with PKCS #5 (RFC
    /// 8018) and RFC 9879's PBMAC1; OCSP (RFC 6960, 9654, 9919); Certificate Transparency (RFC 6962, 9162). M3's
    /// documents without a BCP 14 keyword give no rows and are left out - RFC 7905 (the ChaCha20-Poly1305 suites), RFC
    /// 9851, RFC 2268 (RC2) and the Unicode 3.2 data files: their proof is their own test data, as NIST's standards'
    /// is their vectors.
    /// </summary>
    private static readonly string[] M3Documents =
        ["RFC5246", "RFC7627", "RFC8422", "RFC5288", "RFC5289", "RFC5746", "RFC7685", "RFC9325", "RFC8996", "RFC9852", "RFC10015", "RFC9155",
         "RFC5280", "RFC6818", "RFC9549", "RFC9598", "RFC9608", "RFC9618", "RFC9925", "RFC10007", "RFC4518", "RFC3454", "RFC9525",
         "RFC7292", "RFC8018", "RFC9879", "RFC6960", "RFC9654", "RFC9919", "RFC6962", "RFC9162"];

    /// <summary>
    /// M3's gate (step 10a), as M2's: every row of <see cref="M3Documents"/> is proven by a test that names it, or
    /// deferred in specs/deferred-m3.tsv with a milestone (M5's full client, M6's certificate selection) or a kind
    /// (option, design, spec, app) and a reason, the same staleness rules holding - a rule naming a proven row, or
    /// deferring none, fails it; and every row the registry assigns to M3 belongs to one of the documents named here,
    /// so a document pinned for M3 later cannot slip past the gate. It replaced step 9d's gate of the TLS 1.2 documents
    /// alone, whose staleness check, reading the whole file, could not stand beside the rules of the others.
    /// </summary>
    [Fact]
    public void AccountsForEveryM3Row()
    {
        string[] outside = Registry.Rows.Values.Where(r => r.Milestone == "M3" && !M3Documents.Contains(r.Document))
            .Select(r => r.Document).Distinct().ToArray();
        Assert.True(outside.Length == 0, "M3 rows of documents the gate does not name: " + string.Join(", ", outside));
        AccountFor(M3Documents, "deferred-m3.tsv");
    }

    /// <summary>
    /// The documents milestone 4 must account for, row by row (docs/DESIGN.md, M4 step 12a): QUIC (RFC 9000), its TLS
    /// (RFC 9001), loss recovery and congestion control (RFC 9002), HTTP/3 (RFC 9114) and QPACK (RFC 9204); QUIC's
    /// invariants (RFC 8999), version negotiation and version 2 (RFC 9368, 9369), the greased QUIC bit (RFC 9287),
    /// DATAGRAM frames (RFC 9221), DPLPMTUD (RFC 8899), CUBIC (RFC 9438) and HyStart++ (RFC 9406), Careful Resume (RFC
    /// 9959), Alt-Svc (RFC 7838), early data in HTTP (RFC 8470, pinned on 2026-12-23, when M5's client came to send it by itself),
    /// HTTP's optimistic transitions (RFC 9931), and the certificate profile updates the QUIC stacks' certificates meet (RFC 5756, 8813,
    /// 9295) - every document specs/documents.json assigns to M4.
    /// </summary>
    private static readonly string[] M4Documents =
        ["RFC9000", "RFC9001", "RFC9002", "RFC9114", "RFC9204", "RFC8999", "RFC9368", "RFC9369", "RFC9287", "RFC9221", "RFC8899",
         "RFC9438", "RFC9406", "RFC9959", "RFC7838", "RFC8470", "RFC9931", "RFC5756", "RFC8813", "RFC9295"];

    /// <summary>
    /// M4's gate (step 12a), as M3's: every row of <see cref="M4Documents"/> is proven by a test that names it, or
    /// deferred in specs/deferred-m4.tsv with a milestone (M5's full client, M6's extensions) or a kind (option, design,
    /// spec, app) and a reason, the same staleness rules holding - a rule naming a proven row, or deferring none, fails
    /// it; and every row the registry assigns to M4 belongs to one of the documents named here, so a document pinned for
    /// M4 later cannot slip past the gate. Its rows were read in four parts, each departure they showed fixed and tested,
    /// and the last open one - RFC 9001 9.5-2, sending free of a side channel on the packet number's size - decided by
    /// measurement (every number in four octets).
    /// </summary>
    [Fact]
    public void AccountsForEveryM4Row()
    {
        string[] outside = Registry.Rows.Values.Where(r => r.Milestone == "M4" && !M4Documents.Contains(r.Document))
            .Select(r => r.Document).Distinct().ToArray();
        Assert.True(outside.Length == 0, "M4 rows of documents the gate does not name: " + string.Join(", ", outside));
        AccountFor(M4Documents, "deferred-m4.tsv");
    }

    /// <summary>
    /// The documents milestone 5 must account for, row by row (docs/DESIGN.md, "C5's plan"): cookies (RFC 6265), the Digest and Basic
    /// schemes (RFC 7616, 7617) and Negotiate's use in HTTP (RFC 4559), SOCKS 5 with its user names (RFC 1928, 1929), and the window a
    /// Zstandard content coding may ask for (RFC 9659). M5's documents without a BCP 14 keyword give no rows and are left out - RFC 1321
    /// (MD5), RFC 1952 (gzip) and RFC 3986 (URIs, whose reference resolution a redirect needs): their proof is their own examples and
    /// differential tests. HTTP's own rules for a client - redirects, credentials, content codings - are rows of RFC 9110 and 9112, which
    /// milestone 1's gate accounts for.
    /// </summary>
    private static readonly string[] M5Documents = ["RFC6265", "RFC7616", "RFC7617", "RFC4559", "RFC1928", "RFC1929", "RFC9659"];

    /// <summary>
    /// M5's gate, as M4's: every row of <see cref="M5Documents"/> is proven by a test that names it, or deferred in
    /// specs/deferred-m5.tsv with a milestone or a kind (option, design, spec, app) and a reason, the same staleness rules holding;
    /// and every row the registry assigns to M5 belongs to one of the documents named here. While C5 is being built, a rule
    /// marked C5 stands for each part's rows that no test proves yet: C5 is not finished while one is left.
    /// </summary>
    [Fact]
    public void AccountsForEveryM5Row()
    {
        string[] outside = Registry.Rows.Values.Where(r => r.Milestone == "M5" && !M5Documents.Contains(r.Document))
            .Select(r => r.Document).Distinct().ToArray();
        Assert.True(outside.Length == 0, "M5 rows of documents the gate does not name: " + string.Join(", ", outside));
        AccountFor(M5Documents, "deferred-m5.tsv");
    }

    /// <summary>
    /// A milestone's accounting: each row of the documents proven by a test or matched by a rule
    /// of the deferral file (the first that matches speaks for it); the per-document report to
    /// the test output; and the gate's three failures - rules naming an exact id a test proves,
    /// rules that defer no row, and rows neither proven nor deferred.
    /// </summary>
    /// <param name="documents">The milestone's documents.</param>
    /// <param name="file">The deferral file, under specs/ next to the tests.</param>
    private void AccountFor(IReadOnlyList<string> documents, string file)
    {
        HashSet<string> proven = Registry.NamedByTests().Select(n => n.Id).ToHashSet(StringComparer.Ordinal);
        IReadOnlyList<Deferral> deferrals = Deferral.Load(file);
        var used = new HashSet<Deferral>();
        var unaccounted = new List<string>();
        foreach (string document in documents)
        {
            var rows = Registry.Rows.Values.Where(r => r.Document == document).ToList();
            int byTest = rows.Count(r => proven.Contains(r.Id));
            var byMilestone = new SortedDictionary<string, int>(StringComparer.Ordinal);
            foreach (RegistryRow row in rows.Where(r => !proven.Contains(r.Id)))
            {
                Deferral? rule = deferrals.FirstOrDefault(d => d.Matches(row));
                if (rule is null)
                {
                    unaccounted.Add($"{row.Id} ({row.Keyword}, {row.Actor}): {row.Text[..Math.Min(100, row.Text.Length)]}");
                    continue;
                }

                used.Add(rule);
                byMilestone[rule.Milestone] = byMilestone.GetValueOrDefault(rule.Milestone) + 1;
            }

            output.WriteLine($"{document}: {rows.Count} rows, {byTest} proven by tests, {byMilestone.Values.Sum()} deferred ("
                + string.Join(", ", byMilestone.Select(m => $"{m.Key} {m.Value}")) + ")");
        }

        string[] stale = deferrals.Where(d => !d.Match.Contains('*') && proven.Contains(d.Match)).Select(d => d.Match).ToArray();
        Assert.True(stale.Length == 0, "Deferred but proven (remove the deferral):\n" + string.Join('\n', stale));
        string[] idle = deferrals.Where(d => !used.Contains(d)).Select(d => $"{d.Match} {d.Actor} {d.Keyword}".TrimEnd()).ToArray();
        Assert.True(idle.Length == 0, "Rules that defer no row (remove them, or move them before the rule that takes their rows):\n" + string.Join('\n', idle));
        Assert.True(unaccounted.Count == 0, $"{unaccounted.Count} rows neither proven nor deferred:\n" + string.Join('\n', unaccounted));
    }
}

/// <summary>
/// One rule of specs/deferred.tsv (M1), specs/deferred-m2.tsv (M2), deferred-m3.tsv (M3), deferred-m4.tsv (M4) or deferred-m5.tsv (M5): rows it matches are
/// not proven in that milestone, for the reason it gives. Columns: match (an id, or a glob with *
/// over ids), actor (empty: any), keyword (empty: any), milestone (where the work belongs, or
/// the kind of reason: option, design, spec, app), reason.
/// </summary>
/// <param name="Match">The id or glob.</param>
/// <param name="Actor">The actor the rows must have, or empty.</param>
/// <param name="Keyword">The keyword the rows must have, or empty.</param>
/// <param name="Milestone">Where the work belongs.</param>
/// <param name="Reason">Why it is not the milestone's, or why no test proves it.</param>
internal sealed record Deferral(string Match, string Actor, string Keyword, string Milestone, string Reason)
{
    /// <summary>Whether the rule covers a row.</summary>
    /// <param name="row">The row.</param>
    /// <returns>True when it matches.</returns>
    public bool Matches(RegistryRow row) =>
        System.IO.Enumeration.FileSystemName.MatchesSimpleExpression(Match, row.Id, ignoreCase: false)
        && (Actor.Length == 0 || Actor == row.Actor)
        && (Keyword.Length == 0 || Keyword == row.Keyword);

    /// <summary>Reads a deferral file of specs/ (copied next to the tests: deferred.tsv for M1,
    /// deferred-m2.tsv for M2, deferred-m3.tsv for M3, deferred-m4.tsv for M4); lines starting with # are comments.</summary>
    /// <param name="file">The file's name.</param>
    /// <returns>The rules.</returns>
    /// <exception cref="InvalidDataException">A rule does not have five columns, or has an empty reason.</exception>
    /// <exception cref="FileNotFoundException">The file was not copied next to the tests.</exception>
    public static IReadOnlyList<Deferral> Load(string file = "deferred.tsv")
    {
        string path = Path.Combine(AppContext.BaseDirectory, "specs", file);
        var rules = new List<Deferral>();
        foreach (string line in File.ReadLines(path))
        {
            if (line.Length == 0 || line.StartsWith('#'))
            {
                continue;
            }

            string[] f = line.Split('\t');
            if (f.Length != 5 || f[4].Trim().Length == 0)
            {
                throw new InvalidDataException($"{path}: a rule needs match, actor, keyword, milestone and a reason: {line}");
            }

            rules.Add(new Deferral(f[0], f[1], f[2], f[3], f[4]));
        }

        return rules;
    }
}
