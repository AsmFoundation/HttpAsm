// =============================================================================
// report.cs - what the tests ran of libhttpasm.so, block by block and branch edge by branch
// edge, and the coverage gate (docs/DESIGN.md section 2: every block runs under the tests, or
// is listed with the reason it cannot).
//
// Reads:
//   - the maps tests/coverage/instrument.cs wrote beside each object of the Coverage build
//     (*.covmap under the projects' obj/Coverage folders): every marker's kind, origin and text;
//   - the dumps tests/coverage/coverage_rt.asm wrote at each process's exit (cov-*.bin in the
//     run's directory): one octet per marker, nonzero when it ran. Every process of the run (the
//     suite at every tier and backend, the native programs natively and under SDE) adds its own,
//     and a marker counts as covered when any of them ran it;
//   - tests/coverage/unreachable.tsv: the markers that cannot run, each with its reason.
// Writes a summary per source file, then every marker that did not run, to stdout (Markdown).
//
// The gate fails (exit 1) on a marker that did not run and is not listed, and on a listed one
// that did run (the list must not go stale: it says of each marker that did how many processes ran it, and the command
// line of one); --report-only prints without failing. Two kinds of
// entry are exempt from the second rule, and may run or not in any one run (they must still
// match markers of the build):
//   - "race:" names a branch only a race takes, between threads (two answers claiming one
//     exchange at once, a push meeting another) or between the worker and the kernel's
//     completions: no test can force it, and none can rule it out;
//   - "kernel:" names a branch whose reach depends on the kernel the tests run on (a
//     behavior a kernel release changed: io_uring reporting POLLRDHUP to a poll for room
//     before 2026-10-29). The gate runs on WSL's 5.15 here and on CI's runner kernel there,
//     and an entry that is right for one must not fail the other.
// (M4 step 11c) A third kind is exempt or not by the run: "root:" names a marker only the
// privileged tests reach (tests/native/xdp.sh, as root, where the kernel has AF_XDP: AF_XDP's
// datapath). A run in which any "root:" marker ran is one in which those tests ran, and there
// every "root:" entry is set aside - each of its markers must run, as an unlisted one must; a
// run in which none ran (WSL2's kernel has no AF_XDP; a machine whose sudo asks a password skips
// them) exempts them all, as "kernel:" entries are. So CI, which runs them, holds the datapath
// to the whole rule, and a run that cannot does not fail for it.
// A key's markers alike are one multiset entry, so all of a key's lines must be exempt, or none.
// A key may hold root: lines beside plain ones (three "js .failed" of one function: one taken
// unprivileged, one only as root, one never): its plain lines' count is what must stay unrun in
// every run, and its root: lines' count may stay unrun beside it only where the privileged
// tests did not run.
// The gate also fails on a source the build assembled without markers when its object holds
// instructions (instrument.cs records how many octets): that code would be invisible to every
// rule above. A source of tables only is listed and passes.
// --write-unreachable FILE writes the markers that did not run as a list to start from, each
// reason "TODO", for a person to replace or the tests to remove.
//
// Usage: dotnet run --file tests/coverage/report.cs -- --repo <root> --dumps <dir>
//          [--report-only] [--write-unreachable <file>]
// Exit status: 0, 1 when the gate fails, 2 for a usage error or unreadable input.
// =============================================================================
using System.Text;
using System.Text.RegularExpressions;

return Coverage.Run(args);

/// <summary>The coverage report and gate: see this file's header.</summary>
internal static partial class Coverage
{
    /// <summary>The magic at the start of every object's region of markers.</summary>
    private static readonly byte[] Magic = "HACOV001"u8.ToArray();

    /// <summary>
    /// Sources the Coverage build assembled without markers. One whose <see cref="Unmarked.Code"/>
    /// is above zero fails the gate: its instructions ran or not without anyone seeing.
    /// </summary>
    private static readonly List<Unmarked> Uninstrumented = [];

    /// <summary>A source assembled without markers (instrument.cs could not preprocess it alone).</summary>
    /// <param name="File">The source, relative to the repository.</param>
    /// <param name="Code">The octets of instructions its object holds: 0 for tables only.</param>
    /// <param name="Reason">The preprocessor's first complaint.</param>
    private sealed record Unmarked(string File, long Code, string Reason);

    /// <summary>One marker of one object.</summary>
    /// <param name="Id">Its index in the object's region.</param>
    /// <param name="Kind">block, taken, fall or dead (instrument.cs).</param>
    /// <param name="File">Its origin's file, relative to the repository.</param>
    /// <param name="Line">Its origin's line.</param>
    /// <param name="Scope">The label scope it is in (the function, usually).</param>
    /// <param name="Text">The labels or the jump it stands for.</param>
    private sealed record Marker(int Id, string Kind, string File, int Line, string Scope, string Text)
    {
        /// <summary>
        /// The identity unreachable.tsv lists a marker by: its file, kind, scope and text, but
        /// neither its id nor its line. With the line in it, every edit that moved code down a
        /// file staled every entry below it, and a gate in CI would have failed on edits that
        /// changed nothing it guards. For the same reason a macro-local label's number goes
        /// ("jz ..@221.skip" is keyed "jz ..@.skip"): NASM numbers every expansion of the file
        /// in order, so one macro call added near the top renumbers every expansion below it.
        /// Markers alike in all four (two "jz .out" of one function, one macro expanded twice
        /// there) are a multiset: listed once per marker.
        /// </summary>
        public string Key => $"{File}\t{Kind}\t{Scope}\t{MacroLocal().Replace(Text, "..@.")}";
    }

    /// <summary>
    /// A NASM macro-local label's prefix with its expansion number ("..@221."), which
    /// <see cref="Marker.Key"/> drops.
    /// </summary>
    /// <returns>The pattern.</returns>
    [GeneratedRegex(@"\.\.@\d+\.")]
    private static partial Regex MacroLocal();

    /// <summary>One object's map, and which of its markers ran.</summary>
    /// <param name="Source">The source it came from.</param>
    /// <param name="Markers">Its markers, by id.</param>
    /// <param name="Ran">One flag per marker.</param>
    private sealed record ObjectMap(string Source, List<Marker> Markers, bool[] Ran);

    /// <summary>Runs the report: see this file's header.</summary>
    /// <param name="args">The command line.</param>
    /// <returns>0, 1 when the gate fails, 2 for a usage error or unreadable input.</returns>
    public static int Run(string[] args)
    {
        string? repo = null, dumps = null, writeUnreachable = null;
        bool reportOnly = false;
        for (int i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--repo" when i + 1 < args.Length: repo = args[++i]; break;
                case "--dumps" when i + 1 < args.Length: dumps = args[++i]; break;
                case "--write-unreachable" when i + 1 < args.Length: writeUnreachable = args[++i]; break;
                case "--report-only": reportOnly = true; break;
                default:
                    Console.Error.WriteLine($"report.cs: unknown argument {args[i]}");
                    return 2;
            }
        }

        if (repo is null || dumps is null)
        {
            Console.Error.WriteLine("report.cs: usage: --repo <root> --dumps <dir> [--report-only] [--write-unreachable <file>]");
            return 2;
        }

        repo = Path.GetFullPath(repo).Replace('\\', '/').TrimEnd('/') + "/";
        Dictionary<ulong, ObjectMap> maps;
        try
        {
            maps = ReadMaps(repo);
            int dumped = ReadDumps(dumps, maps);
            if (dumped == 0)
            {
                Console.Error.WriteLine($"report.cs: no cov-*.bin in {dumps}: did any process of the run load the Coverage build?");
                return 2;
            }

            Console.WriteLine($"Coverage of libhttpasm.so: {maps.Count} objects, {maps.Values.Sum(m => m.Markers.Count)} markers, {dumped} process dumps.");
            Console.WriteLine();
        }
        catch (InvalidDataException e)
        {
            Console.Error.WriteLine($"report.cs: {e.Message}");
            return 2;
        }

        var notRun = maps.Values.SelectMany(m => m.Markers.Where(k => !m.Ran[k.Id])).ToList();
        PrintSummary(maps.Values);
        if (Uninstrumented.Count > 0)
        {
            Console.WriteLine();
            Console.WriteLine($"Not instrumented ({Uninstrumented.Count}; these have no markers, so the gate cannot see their code, and one with code fails it):");
            foreach (Unmarked u in Uninstrumented.OrderBy(u => u.File, StringComparer.Ordinal))
            {
                Console.WriteLine(u.Code > 0
                    ? $"- {u.File}: {u.Code} octets of instructions unmarked: {u.Reason}"
                    : $"- {u.File}: tables only: {u.Reason}");
            }
        }

        PrintNotRun(notRun);

        if (writeUnreachable is not null)
        {
            WriteList(writeUnreachable, notRun);
        }

        string listPath = Path.Combine(repo, "tests/coverage/unreachable.tsv");
        Dictionary<string, int> listed;
        HashSet<string> races;
        Dictionary<string, int> root;
        try
        {
            (listed, races, root) = ReadList(listPath);
        }
        catch (InvalidDataException e)
        {
            Console.Error.WriteLine($"report.cs: {e.Message}");
            return 2;
        }
        var notRunKeys = notRun.GroupBy(m => m.Key).ToDictionary(g => g.Key, g => g.Count());
        // (M4 step 11c) The privileged tests ran when any "root:" marker ran: fewer of a root key's
        // markers unrun than its lines list (were it a plain line's marker that ran instead, the
        // gate fails on it as stale all the same). A key may hold plain lines and root: lines (one
        // "js .failed" of a function never taken, another only as root): its plain lines' count
        // is what must stay unrun in every run; its root: lines' count may stay unrun only where
        // the privileged tests did not run (the header says why).
        bool privileged = root.Any(p => notRunKeys.GetValueOrDefault(p.Key) < listed[p.Key]);
        int Allowed(string key) => listed.GetValueOrDefault(key) - (privileged ? root.GetValueOrDefault(key) : 0);
        int Plain(string key) => listed.GetValueOrDefault(key) - root.GetValueOrDefault(key);
        Console.WriteLine();
        Console.WriteLine(root.Count == 0
            ? "The privileged tests: no root: entries."
            : privileged
                ? $"The privileged tests ran: the root: entries' {root.Values.Sum()} markers ({root.Count} keys) are required to run."
                : $"The privileged tests did not run: the root: entries' {root.Values.Sum()} markers ({root.Count} keys) are exempt.");
        var unlisted = notRunKeys.Where(p => p.Value > Allowed(p.Key)).ToList();
        // An exempt entry (race:, kernel:) may have run this time (it is not stale for that), but
        // it must still name markers the build has: one that no longer exists is stale like any.
        // A root: line is stale only when its markers no longer exist (where the privileged tests
        // ran its markers must run; where they did not, it may run or not); a plain line is stale
        // when its key's markers ran past what the root: lines beside it allow.
        var allKeys = maps.Values.SelectMany(m => m.Markers).GroupBy(m => m.Key).ToDictionary(g => g.Key, g => g.Count());
        var stale = listed.Where(p => races.Contains(p.Key)
            ? p.Value > allKeys.GetValueOrDefault(p.Key)
            : root.ContainsKey(p.Key)
                ? p.Value > allKeys.GetValueOrDefault(p.Key) || Plain(p.Key) > notRunKeys.GetValueOrDefault(p.Key)
                : p.Value > notRunKeys.GetValueOrDefault(p.Key)).ToList();
        // Code assembled without markers is outside every rule above, so it fails the gate on
        // its own: the fix is to make the source preprocess alone (an assembly-time check in
        // place of an %if over equ symbols, as client.asm's), not to list anything.
        int hidden = Uninstrumented.Count(u => u.Code > 0);
        Console.WriteLine();
        Console.WriteLine($"Gate: {notRun.Count} markers did not run; {unlisted.Sum(p => p.Value - Allowed(p.Key))} of them are not in tests/coverage/unreachable.tsv; {stale.Count} listed entries ran or no longer exist; {hidden} sources with code are not instrumented.");
        // Each failing key by name, under the gate's line: the end of a CI log is all a failure
        // shows, and the "Not run" list above mixes the listed markers with the rest. (M4 step
        // 12c) With the lines of every marker of the key that did not run: one key's text is
        // often shared by several instructions of a function (a "jc .done" after each frame's
        // room check), so the count alone sent the reader of a CI log - which shows only these
        // lines, the "Not run" list having scrolled past its end - to the source to guess which;
        // the new one is among those lines, and the listed ones are the rest.
        foreach (var (key, count) in unlisted)
        {
            string lines = string.Join(", ", notRun.Where(m => m.Key == key).Select(m => m.Line).Order());
            Console.WriteLine($"- unlisted: {key.Replace('\t', ' ')} ({count - Allowed(key)} more than listed; not run at lines {lines})");
        }

        // A stale key names its listed count and the lines of its markers that still did not run (none:
        // the key's markers all ran, or no longer exist): which listed entry ran is the rest - the
        // reason to read again, or the entry to drop - which the key's text alone does not say when
        // several instructions share it.
        foreach (var (key, count) in stale)
        {
            string lines = string.Join(", ", notRun.Where(m => m.Key == key).Select(m => m.Line).Order());
            Console.WriteLine($"- stale: {key.Replace('\t', ' ')} (listed {count}; not run at lines {(lines.Length == 0 ? "none" : lines)})");
        }

        PrintWho(dumps, maps, [.. stale.Select(s => s.Key)]);

        return reportOnly || (unlisted.Count == 0 && stale.Count == 0 && hidden == 0) ? 0 : 1;
    }

    /// <summary>
    /// Reads every .covmap under the projects' obj/Coverage folders, keyed by the region hash
    /// their header names.
    /// </summary>
    /// <param name="repo">The repository root, with a trailing slash.</param>
    /// <returns>The maps.</returns>
    /// <exception cref="InvalidDataException">A map without its header, or with a malformed line.</exception>
    private static Dictionary<ulong, ObjectMap> ReadMaps(string repo)
    {
        var maps = new Dictionary<ulong, ObjectMap>();
        foreach (string project in new[] { "src/HttpAsm.Core", "src/HttpAsm" })
        {
            string obj = Path.Combine(repo, project, "obj", "Coverage");
            if (!Directory.Exists(obj))
            {
                throw new InvalidDataException($"{obj} is missing: build the Coverage configuration first (tests/coverage/run.sh)");
            }

            foreach (string path in Directory.EnumerateFiles(obj, "*.covmap", SearchOption.AllDirectories))
            {
                string[] lines = File.ReadAllLines(path);
                // "# source", path, "hash", hex, "count", n (instrument.cs writes it so).
                string[] header = lines.Length > 0 ? lines[0].Split('\t') : [];
                if (header.Length != 6 || header[0] != "# source" || header[2] != "hash" || header[4] != "count")
                {
                    throw new InvalidDataException($"{path}: no '# source' header");
                }

                ulong hash = Convert.ToUInt64(header[3], 16);
                int count = int.Parse(header[5]);
                var markers = new List<Marker>(count);
                foreach (string line in lines.Skip(1))
                {
                    if (line.StartsWith("# uninstrumented", StringComparison.Ordinal))
                    {
                        // instrument.cs could not preprocess the source alone (an %if over
                        // equ symbols) and assembled it as it is: shown, never silently
                        // dropped, and failing the gate when the object holds instructions.
                        // "# uninstrumented", the octets of instructions, the reason; a map
                        // without the count is from an instrument.cs before it (rebuild).
                        string[] u = line.Split('\t', 3);
                        if (u.Length != 3 || !long.TryParse(u[1], out long code) || code < 0)
                        {
                            throw new InvalidDataException($"{path}: malformed line (rebuild the Coverage configuration): {line}");
                        }

                        Uninstrumented.Add(new Unmarked(Relative(repo, header[1]), code, u[2].Trim()));
                        continue;
                    }

                    string[] f = line.Split('\t');
                    if (f.Length != 6)
                    {
                        throw new InvalidDataException($"{path}: malformed line: {line}");
                    }

                    markers.Add(new Marker(int.Parse(f[0]), f[1], Relative(repo, f[2]), int.Parse(f[3]), f[4], f[5]));
                }

                if (markers.Count != count)
                {
                    throw new InvalidDataException($"{path}: {markers.Count} markers, the header says {count}");
                }

                maps[hash] = new ObjectMap(Relative(repo, header[1]), markers, new bool[count]);
            }
        }

        return maps;
    }

    /// <summary>
    /// ORs every dump of the run into the maps: each dump is the whole "ha_cov" section, one
    /// region per object (magic, hash, count, the marker octets), each starting at a multiple of 8.
    /// </summary>
    /// <param name="dumps">The run's directory.</param>
    /// <param name="maps">The maps, by hash.</param>
    /// <returns>How many dumps were read.</returns>
    /// <exception cref="InvalidDataException">A region whose object has no map, or whose count
    /// differs from its map's (a dump from another build).</exception>
    private static int ReadDumps(string dumps, Dictionary<ulong, ObjectMap> maps)
    {
        int read = 0;
        foreach (string path in Directory.Exists(dumps) ? Directory.EnumerateFiles(dumps, "cov-*.bin") : [])
        {
            byte[] data = File.ReadAllBytes(path);
            int at = 0;
            while (at + 24 <= data.Length)
            {
                if (!data.AsSpan(at, 8).SequenceEqual(Magic))
                {
                    at += 8;                    // the linker's padding between regions
                    continue;
                }

                ulong hash = BitConverter.ToUInt64(data, at + 8);
                long count = BitConverter.ToInt64(data, at + 16);
                if (!maps.TryGetValue(hash, out ObjectMap? map) || map.Markers.Count != count || at + 24 + count > data.Length)
                {
                    throw new InvalidDataException($"{path}: a region (hash {hash:X16}, {count} markers) this build has no map for");
                }

                for (int i = 0; i < count; i++)
                {
                    map.Ran[i] |= data[at + 24 + i] != 0;
                }

                at += 24 + (int)count;
                at = (at + 7) & ~7;
            }

            read++;
        }

        return read;
    }

    /// <summary>Prints who ran the markers of stale keys: for each, how many of the run's processes, and the command line of one. A marker that
    /// one process in thousands ran is the one listed, and that program is where to look. Reads every dump again, so only a gate that fails
    /// pays for it.</summary>
    /// <param name="dumps">The dumps' directory.</param>
    /// <param name="maps">Every object's map, by its hash.</param>
    /// <param name="keys">The stale keys (none: nothing is read or printed).</param>
    private static void PrintWho(string dumps, Dictionary<ulong, ObjectMap> maps, HashSet<string> keys)
    {
        if (keys.Count == 0)
        {
            return;
        }

        var ran = maps.Values.SelectMany(m => m.Markers).Where(m => keys.Contains(m.Key)).ToDictionary(m => m, _ => (Processes: 0, Command: "?"));
        int all = 0;
        foreach (string path in Directory.EnumerateFiles(dumps, "cov-*.bin"))
        {
            byte[] data = File.ReadAllBytes(path);
            int mark = data.AsSpan().LastIndexOf("HACMD001"u8);
            string command = mark < 0 ? "?" : Encoding.UTF8.GetString(data, mark + 8, data.Length - mark - 8).Replace('\0', ' ').Trim();
            all++;
            for (int at = 0; at + 24 <= data.Length;)
            {
                if (!data.AsSpan(at, 8).SequenceEqual(Magic))
                {
                    at += 8;
                    continue;
                }

                ObjectMap map = maps[BitConverter.ToUInt64(data, at + 8)];    // (ReadDumps refused a region without one)
                foreach (Marker marker in map.Markers.Where(m => keys.Contains(m.Key) && data[at + 24 + m.Id] != 0))
                {
                    ran[marker] = (ran[marker].Processes + 1, command);
                }

                at = (at + 24 + map.Markers.Count + 7) & ~7;
            }
        }

        foreach (var (marker, who) in ran.OrderBy(r => r.Value.Processes))
        {
            Console.WriteLine($"  - {marker.File}:{marker.Line} {marker.Kind} ran in {who.Processes} of {all} processes{(who.Processes == 0 ? "" : $", one of them: {who.Command}")}");
        }
    }

    /// <summary>Prints, per source file, how many blocks and branch edges ran.</summary>
    /// <param name="maps">Every object's map.</param>
    private static void PrintSummary(IEnumerable<ObjectMap> maps)
    {
        Console.WriteLine("| File | Blocks run | Branch edges run | Dead code |");
        Console.WriteLine("|---|---:|---:|---:|");
        var all = maps.SelectMany(m => m.Markers.Select(k => (Marker: k, Ran: m.Ran[k.Id]))).ToList();
        foreach (var file in all.GroupBy(x => x.Marker.File).OrderBy(g => g.Key, StringComparer.Ordinal))
        {
            Console.WriteLine($"| {file.Key} | {Ratio(file, "block")} | {Ratio(file, "taken", "fall")} | {file.Count(x => x.Marker.Kind == "dead")} |");
        }

        Console.WriteLine($"| **all** | {Ratio(all, "block")} | {Ratio(all, "taken", "fall")} | {all.Count(x => x.Marker.Kind == "dead")} |");

        static string Ratio(IEnumerable<(Marker Marker, bool Ran)> set, params string[] kinds)
        {
            var of = set.Where(x => kinds.Contains(x.Marker.Kind)).ToList();
            int ran = of.Count(x => x.Ran);
            return of.Count == 0 ? "-" : $"{ran}/{of.Count} ({100.0 * ran / of.Count:0.0}%)";
        }
    }

    /// <summary>Prints every marker that did not run, by file and line.</summary>
    /// <param name="notRun">The markers.</param>
    private static void PrintNotRun(List<Marker> notRun)
    {
        Console.WriteLine();
        Console.WriteLine($"Not run ({notRun.Count}):");
        foreach (var m in notRun.OrderBy(m => m.File, StringComparer.Ordinal).ThenBy(m => m.Line))
        {
            Console.WriteLine($"- {m.File}:{m.Line} {m.Kind} in {m.Scope}: {m.Text}");
        }
    }

    /// <summary>Writes markers as an unreachable.tsv to start from, each reason "TODO".</summary>
    /// <param name="path">The file.</param>
    /// <param name="markers">The markers.</param>
    private static void WriteList(string path, List<Marker> markers)
    {
        var text = new StringBuilder("# file\tkind\tscope\ttext\treason\n");
        foreach (var m in markers.OrderBy(m => m.File, StringComparer.Ordinal).ThenBy(m => m.Line))
        {
            text.Append(m.Key).Append("\tTODO\n");
        }

        File.WriteAllText(path, text.ToString());
    }

    /// <summary>
    /// Reads unreachable.tsv as a multiset of marker keys (a missing file is empty), the keys
    /// whose reason makes them exempt from staying unrun - a race ("race: ...") or a kernel's
    /// behavior ("kernel: ..."), which may run or not in a given run - and (M4 step 11c) the keys
    /// only the privileged tests reach ("root: ..."), whose exemption the run decides (the
    /// header).
    /// </summary>
    /// <param name="path">The file.</param>
    /// <returns>Each key and how many markers it covers; the exempt keys; each key with root:
    /// lines and how many (the key's other lines are plain).</returns>
    /// <exception cref="InvalidDataException">A line without its five fields, a reason left
    /// "TODO", or one key listed both as exempt and not.</exception>
    private static (Dictionary<string, int> Listed, HashSet<string> Races, Dictionary<string, int> Root) ReadList(string path)
    {
        var listed = new Dictionary<string, int>(StringComparer.Ordinal);
        var races = new HashSet<string>(StringComparer.Ordinal);
        var root = new Dictionary<string, int>(StringComparer.Ordinal);
        var plain = new HashSet<string>(StringComparer.Ordinal);
        if (!File.Exists(path))
        {
            return (listed, races, root);
        }

        foreach (string line in File.ReadAllLines(path))
        {
            if (line.Length == 0 || line.StartsWith('#'))
            {
                continue;
            }

            string[] f = line.Split('\t');
            if (f.Length != 5 || f[4].Length == 0 || f[4] == "TODO")
            {
                throw new InvalidDataException($"{path}: every entry needs file, kind, scope, text and a real reason: {line}");
            }

            string key = string.Join('\t', f[..4]);
            listed[key] = listed.GetValueOrDefault(key) + 1;
            bool exempt = f[4].StartsWith("race:", StringComparison.Ordinal) || f[4].StartsWith("kernel:", StringComparison.Ordinal);
            if (exempt)
            {
                races.Add(key);
            }
            else if (f[4].StartsWith("root:", StringComparison.Ordinal))
            {
                root[key] = root.GetValueOrDefault(key) + 1;   // counted: a key may hold plain lines too
            }
            else
            {
                plain.Add(key);
            }
        }

        // Markers alike in their key are one multiset entry: an exemption covers all of them,
        // so the same key may not also be listed as plainly unreachable (or rare), nor as root:.
        // A root: line and a plain one may share a key: the gate counts each kind (the header).
        string? both = races.FirstOrDefault(k => plain.Contains(k) || root.ContainsKey(k));
        if (both is not null)
        {
            throw new InvalidDataException($"{path}: listed both as exempt (race:, kernel:) and not: {both.Replace('\t', ' ')}");
        }

        return (listed, races, root);
    }

    /// <summary>A path relative to the repository, with forward slashes.</summary>
    /// <param name="repo">The repository root, with a trailing slash.</param>
    /// <param name="path">An absolute or relative path.</param>
    /// <returns>The relative path, or the path itself when outside the repository.</returns>
    private static string Relative(string repo, string path)
    {
        string full = path.Replace('\\', '/');
        return full.StartsWith(repo, StringComparison.OrdinalIgnoreCase) ? full[repo.Length..] : full;
    }
}
