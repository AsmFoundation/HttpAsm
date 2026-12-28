// llms.cs - writes HttpAsm's documentation site's files for AI tools, after DocFX has built the site.
//
//   <site>/llms.txt          the llms.txt index (https://llmstxt.org): what HttpAsm is, then every
//                            page in the navigation's order, each linked as Markdown with a summary
//   <site>/llms-full.txt     every page's Markdown in one file, its links made absolute
//   <site>/<page>.html.md    each page's Markdown next to its HTML page, the llms.txt convention
//
// AI assistants and crawlers read Markdown far more reliably than a DocFX page's HTML, which
// wraps every page in navigation, search and theme markup. The pages and their order come from
// the same toc.yml files that build the site's navigation, so nothing here lists pages by hand
// and a new page is picked up by the next build.
//
// The same files as AsmSdk's site writes (AsmSdk's docs/llms.cs), with two differences HttpAsm's
// site needs:
//   - Its navigation nests. A section's toc.yml may group pages under a name ("items:"), and an
//     entry may name another toc.yml whose pages it takes in as a group (the Proof section's
//     registry, which specs/pages.cs writes). llms.txt gives every group a heading of its own.
//   - HttpAsm has prereleases alone, so llms.txt says so, and refuses to run once the landing page
//     stops saying it: 0.1.0 must rewrite that sentence rather than leave it stale.
//
// Usage (a .NET 10 file-based app; the docs workflow runs it after "docfx build"):
//   dotnet run docs/llms.cs -- <docs folder> <site folder> <base URL>
//   dotnet run docs/llms.cs -- docs docs/_site https://asmfoundation.github.io/HttpAsm/
// Exit status: 0 written; 1 a toc entry, a page or a link target is missing, a toc.yml has a shape
// this reader does not know, or the landing page no longer says HttpAsm is a prerelease (nothing is
// written then); 2 wrong arguments.
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

if (args.Length != 3)
{
    Console.Error.WriteLine("usage: dotnet run docs/llms.cs -- <docs folder> <site folder> <base URL>");
    return 2;
}

try
{
    Llms.Write(Path.GetFullPath(args[0]), Path.GetFullPath(args[1]), args[2].EndsWith('/') ? args[2] : args[2] + "/");
    return 0;
}
catch (InvalidDataException ex)
{
    // A broken toc entry or link, or a stale release sentence: say which, and leave the site
    // without half-written files.
    Console.Error.WriteLine($"llms: {ex.Message}");
    return 1;
}

/// <summary>One page of the site, in navigation order.</summary>
/// <param name="Section">The top navigation entry it belongs to (Docs, Examples, ...).</param>
/// <param name="Group">The names of the groups it sits in within its section, joined with " › ", or
/// empty for a page at the section's top level.</param>
/// <param name="Source">Its Markdown file, relative to the docs folder, with forward slashes.</param>
/// <param name="Title">Its first heading, or the navigation name when it has none.</param>
/// <param name="Summary">The first sentences of its first paragraph, as plain text.</param>
/// <param name="Markdown">Its Markdown, front matter removed and includes inlined.</param>
internal sealed record Page(string Section, string Group, string Source, string Title, string Summary, string Markdown);

/// <summary>One entry of a toc.yml: a page, another toc.yml, or a named group of entries.</summary>
/// <param name="Name">The name the navigation shows.</param>
/// <param name="Line">The entry's line in its file, for messages.</param>
internal sealed record TocEntry(string Name, int Line)
{
    /// <summary>The entry's target (a page, a folder, another toc.yml or a URL), or null for a group
    /// without a page of its own.</summary>
    public string? Href { get; set; }

    /// <summary>True once the entry's "items:" key was read: its children follow, two spaces deeper.</summary>
    public bool HasItems { get; set; }

    /// <summary>The group's children, in file order (empty unless <see cref="HasItems"/>).</summary>
    public List<TocEntry> Items { get; } = [];
}

/// <summary>Builds and writes llms.txt, llms-full.txt and the per-page Markdown copies.</summary>
internal static partial class Llms
{
    /// <summary>Joins the names of nested groups in a page's <see cref="Page.Group"/>. Not "/":
    /// navigation names hold slashes of their own ("HTTP/1.1", "Milestone 1: HTTP/1.1 and HTTP/2").</summary>
    private const string GroupSeparator = " › ";

    /// <summary>The landing page's note while HttpAsm has prereleases alone. <see cref="Index"/> says the same,
    /// so this tool refuses to run once the landing page drops it.</summary>
    private const string PrereleaseNote = "**A prerelease.**";

    /// <summary>A Markdown link or image target: [text](target) or ![alt](target), without a title part.</summary>
    [GeneratedRegex(@"(!?\[[^\]]*\]\()([^)\s]+)(\))")]
    private static partial Regex LinkTarget();

    /// <summary>A DocFX include line: [!include[name](path)].</summary>
    [GeneratedRegex(@"^\[!include\[[^\]]*\]\(([^)]+)\)\]\s*$", RegexOptions.Multiline)]
    private static partial Regex Include();

    /// <summary>A top-level list item, "- text", "* text" or "1. text"; group 1 is the text.</summary>
    [GeneratedRegex(@"^(?:[-*]|\d+\.)\s+(.*)$")]
    private static partial Regex ListItem();

    /// <summary>An ordered-list item: "1. text".</summary>
    [GeneratedRegex(@"^\d+\.\s")]
    private static partial Regex OrderedItem();

    /// <summary>Writes the three kinds of file into the built site.</summary>
    /// <param name="docs">The docs folder (holds docfx.json, toc.yml and the landing page index.md).</param>
    /// <param name="site">DocFX's output folder (docs/_site).</param>
    /// <param name="baseUrl">The site's public URL, ending in "/".</param>
    /// <exception cref="InvalidDataException">The site folder is missing; a toc entry names a missing
    /// file or has a shape this reader does not know; a page links to a missing page; docfx.json has
    /// no description; or the landing page no longer says HttpAsm is a prerelease.</exception>
    /// <remarks>
    /// Everything is read and checked before the first file is written, so a failure leaves the
    /// site as DocFX built it.
    /// </remarks>
    public static void Write(string docs, string site, string baseUrl)
    {
        if (!Directory.Exists(site))
        {
            throw new InvalidDataException($"{site} does not exist: run docfx build first");
        }

        List<Page> pages = ReadPages(docs);
        var sources = pages.Select(p => p.Source).ToHashSet(StringComparer.Ordinal);
        var copies = pages.ToDictionary(p => p.Source, p => RewriteLinks(p, sources, baseUrl, absolute: false));
        var full = new StringBuilder();
        foreach (Page page in pages)
        {
            full.Append("<!-- ").Append(baseUrl).Append(HtmlPath(page.Source)).Append(" -->\n\n")
                .Append(RewriteLinks(page, sources, baseUrl, absolute: true).TrimEnd()).Append("\n\n");
        }

        string index = Index(docs, pages, baseUrl);
        foreach ((string source, string markdown) in copies)
        {
            WriteText(Path.Combine(site, HtmlPath(source) + ".md"), markdown);
        }

        WriteText(Path.Combine(site, "llms-full.txt"), full.ToString());
        WriteText(Path.Combine(site, "llms.txt"), index);
        Console.WriteLine($"llms: {pages.Count} pages; wrote llms.txt, llms-full.txt ({full.Length / 1024} KiB) and {copies.Count} .html.md copies to {site}");
    }

    /// <summary>The pages of every section, in the order of the top toc.yml and then each section's toc.yml.</summary>
    /// <param name="docs">The docs folder.</param>
    /// <returns>The pages.</returns>
    /// <exception cref="InvalidDataException">An entry names a file or folder that does not exist, a toc.yml
    /// has a shape this reader does not know, or a page is listed twice.</exception>
    private static List<Page> ReadPages(string docs)
    {
        var pages = new List<Page>();
        foreach (TocEntry section in ReadToc(Path.Combine(docs, "toc.yml")))
        {
            // The top bar: a folder entry ("guide/") opens that folder's own toc.yml; a page entry is a
            // section of one page. Groups belong in the sections' files, not the bar.
            if (section.Href is null || section.HasItems)
            {
                throw new InvalidDataException($"toc.yml line {section.Line}: the top bar's entry \"{section.Name}\" must name a folder or a page");
            }

            if (section.Href.EndsWith('/'))
            {
                Collect(docs, section.Href, ReadToc(Path.Combine(docs, section.Href, "toc.yml")), section.Name, "", pages);
            }
            else
            {
                AddPage(docs, section.Href, section.Name, section.Name, "", pages);
            }
        }

        // A page listed twice would be written twice into llms-full.txt and twice into the index;
        // DocFX allows it, so it is refused here rather than silently doubled.
        string? twice = pages.GroupBy(p => p.Source).FirstOrDefault(g => g.Count() > 1)?.Key;
        if (twice is not null)
        {
            throw new InvalidDataException($"{twice} is listed twice in the navigation");
        }

        // Within a section, the pages outside any group come first, then the groups in navigation order.
        // Markdown can open a heading but not close one, so a top-level page listed after a group (the
        // Proof section's pages after its registry) would otherwise read as part of that group. The sort
        // is stable: within each part, the navigation's order stands.
        var sectionOrder = new Dictionary<string, int>(StringComparer.Ordinal);
        foreach (Page page in pages)
        {
            sectionOrder.TryAdd(page.Section, sectionOrder.Count);
        }

        return [.. pages.OrderBy(p => sectionOrder[p.Section]).ThenBy(p => p.Group.Length == 0 ? 0 : 1)];
    }

    /// <summary>Adds the pages a list of toc entries names, descending into groups and included toc files.</summary>
    /// <param name="docs">The docs folder.</param>
    /// <param name="folder">The folder of the toc.yml the entries come from, relative to the docs folder,
    /// ending in "/" (an entry's href is relative to it).</param>
    /// <param name="entries">The entries.</param>
    /// <param name="section">The top bar's entry the pages belong to.</param>
    /// <param name="group">The group the entries sit in ("" at the section's top level).</param>
    /// <param name="pages">The list the pages are added to, in navigation order.</param>
    /// <exception cref="InvalidDataException">An entry names a missing file, has neither a target nor
    /// items, or names a target of a kind this reader does not know.</exception>
    private static void Collect(string docs, string folder, List<TocEntry> entries, string section, string group, List<Page> pages)
    {
        foreach (TocEntry entry in entries)
        {
            string inner = group.Length == 0 ? entry.Name : group + GroupSeparator + entry.Name;
            if (entry.Href is null && !entry.HasItems)
            {
                throw new InvalidDataException($"{folder}toc.yml line {entry.Line}: \"{entry.Name}\" has neither href nor items");
            }

            if (entry.Href is { } href)
            {
                if (href.Contains("://", StringComparison.Ordinal))
                {
                    // A link out of the site (none today): the navigation shows it, but it is not a page here.
                }
                else if (href.EndsWith("toc.yml", StringComparison.Ordinal))
                {
                    // Another toc.yml: DocFX shows its entries as this entry's children, so its pages are a
                    // group named by this entry, their hrefs relative to that file's own folder.
                    string sub = Resolve(folder, href);
                    string subFolder = sub.Contains('/') ? sub[..(sub.LastIndexOf('/') + 1)] : "";
                    Collect(docs, subFolder, ReadToc(Path.Combine(docs, sub)), section, inner, pages);
                }
                else if (href.EndsWith(".md", StringComparison.Ordinal))
                {
                    // A group's own page (href beside items) is listed in the group it opens, as the
                    // navigation shows it; a plain page sits in the entries' group.
                    AddPage(docs, Resolve(folder, href), entry.Name, section, entry.HasItems ? inner : group, pages);
                }
                else
                {
                    throw new InvalidDataException($"{folder}toc.yml line {entry.Line}: \"{entry.Name}\" names {href}, which is neither a page nor a toc.yml");
                }
            }

            if (entry.HasItems)
            {
                Collect(docs, folder, entry.Items, section, inner, pages);
            }
        }
    }

    /// <summary>Reads one page and adds it to the list.</summary>
    /// <param name="docs">The docs folder.</param>
    /// <param name="source">The page, relative to the docs folder.</param>
    /// <param name="name">Its navigation name, used as its title when it has no heading.</param>
    /// <param name="section">Its section.</param>
    /// <param name="group">Its group within the section.</param>
    /// <param name="pages">The list it is added to.</param>
    /// <exception cref="InvalidDataException">The page, or a file it includes, does not exist.</exception>
    private static void AddPage(string docs, string source, string name, string section, string group, List<Page> pages)
    {
        string path = Path.Combine(docs, source);
        if (!File.Exists(path))
        {
            throw new InvalidDataException($"toc entry \"{name}\" names {source}, which does not exist");
        }

        string markdown = Inline(path, StripFrontMatter(File.ReadAllText(path)));
        (string? heading, string summary) = HeadingAndSummary(markdown);
        pages.Add(new Page(section, group, source, heading ?? name, summary, markdown));
    }

    /// <summary>
    /// The entries of a toc.yml, as a tree. Only the shape the site's files use is accepted, and
    /// anything else fails loudly instead of being skipped: comments and blank lines; entries
    /// "- name: X" whose keys ("href: Y", "items:") sit two spaces deeper than the dash; and an
    /// entry's items, two spaces deeper than the entry's own dash.
    /// </summary>
    /// <param name="path">The toc.yml file.</param>
    /// <returns>The top-level entries, in file order, each with its items.</returns>
    /// <exception cref="InvalidDataException">The file is missing, or a line is not one of those shapes, is
    /// indented where no entry can take it, or repeats a key.</exception>
    private static List<TocEntry> ReadToc(string path)
    {
        if (!File.Exists(path))
        {
            throw new InvalidDataException($"{path} does not exist");
        }

        var top = new List<TocEntry>();
        // The open entries, outermost first, each with the column of its dash: a deeper line belongs to
        // the innermost entry whose dash it is indented past.
        var open = new List<(int Dash, TocEntry Entry)>();
        int number = 0;
        foreach (string raw in File.ReadLines(path))
        {
            number++;
            string line = raw.TrimEnd();
            string body = line.TrimStart();
            if (body.Length == 0 || body.StartsWith('#'))
            {
                continue;
            }

            int column = line.Length - body.Length;
            if (body.StartsWith("- name:", StringComparison.Ordinal))
            {
                // Close every entry at this column or deeper: this one is their sibling or an ancestor's.
                while (open.Count > 0 && open[^1].Dash >= column)
                {
                    open.RemoveAt(open.Count - 1);
                }

                var entry = new TocEntry(Unquote(body["- name:".Length..]), number);
                if (open.Count == 0)
                {
                    if (column != 0)
                    {
                        throw new InvalidDataException($"{path} line {number}: a top-level entry must start at column 0");
                    }

                    top.Add(entry);
                }
                else
                {
                    (int dash, TocEntry parent) = open[^1];
                    if (!parent.HasItems || column != dash + 2)
                    {
                        throw new InvalidDataException($"{path} line {number}: \"{entry.Name}\" is indented under \"{parent.Name}\", which has no items: key two spaces above it");
                    }

                    parent.Items.Add(entry);
                }

                open.Add((column, entry));
                continue;
            }

            // A key: it belongs to the entry whose dash is two columns to its left.
            while (open.Count > 0 && open[^1].Dash > column - 2)
            {
                open.RemoveAt(open.Count - 1);
            }

            if (open.Count == 0 || open[^1].Dash != column - 2)
            {
                throw new InvalidDataException($"{path} line {number}: \"{body}\" belongs to no entry (keys sit two spaces past their entry's dash)");
            }

            TocEntry owner = open[^1].Entry;
            if (body.StartsWith("href:", StringComparison.Ordinal) && owner.Href is null)
            {
                owner.Href = Unquote(body["href:".Length..]);
            }
            else if (body == "items:" && !owner.HasItems)
            {
                owner.HasItems = true;
            }
            else
            {
                throw new InvalidDataException($"{path} line {number}: unexpected \"{body}\" (only name, href and items are supported, each once)");
            }
        }

        return top;
    }

    /// <summary>A YAML scalar without its surrounding quotes: a double-quoted one with its \" and \\
    /// escapes undone, a single-quoted one with its '' undone, a plain one trimmed.</summary>
    /// <param name="value">The scalar as written.</param>
    /// <returns>The value.</returns>
    private static string Unquote(string value)
    {
        value = value.Trim();
        if (value.Length >= 2 && value[0] == '"' && value[^1] == '"')
        {
            return value[1..^1].Replace("\\\"", "\"").Replace("\\\\", "\\");
        }

        return value.Length >= 2 && value[0] == '\'' && value[^1] == '\'' ? value[1..^1].Replace("''", "'") : value;
    }

    /// <summary>Removes a leading YAML front matter block (DocFX page metadata).</summary>
    /// <param name="markdown">The file's text.</param>
    /// <returns>The text after the block, or the text unchanged when it has none.</returns>
    private static string StripFrontMatter(string markdown)
    {
        markdown = markdown.Replace("\r\n", "\n");
        if (!markdown.StartsWith("---\n", StringComparison.Ordinal))
        {
            return markdown;
        }

        int end = markdown.IndexOf("\n---\n", 4, StringComparison.Ordinal);
        return end < 0 ? markdown : markdown[(end + 5)..].TrimStart('\n');
    }

    /// <summary>Replaces each DocFX include line with the included file's text.</summary>
    /// <param name="page">The page's path (includes are relative to it).</param>
    /// <param name="markdown">The page's text.</param>
    /// <returns>The text with every include inlined.</returns>
    /// <exception cref="InvalidDataException">An included file does not exist.</exception>
    private static string Inline(string page, string markdown) => Include().Replace(markdown, match =>
    {
        string path = Path.GetFullPath(Path.Combine(Path.GetDirectoryName(page)!, match.Groups[1].Value));
        return File.Exists(path)
            ? StripFrontMatter(File.ReadAllText(path)).TrimEnd()
            : throw new InvalidDataException($"{page} includes {match.Groups[1].Value}, which does not exist");
    });

    /// <summary>True for a line that opens or closes a fenced code block, indented or not (a fence
    /// inside a list item is indented with the item).</summary>
    /// <param name="line">The line.</param>
    /// <returns>Whether it is a fence.</returns>
    private static bool IsFence(string line) => line.TrimStart().StartsWith("```", StringComparison.Ordinal);

    /// <summary>The page's first heading, and the first sentences of its first plain paragraph.</summary>
    /// <param name="markdown">The page's Markdown.</param>
    /// <returns>The heading (null when the page has none) and the summary (empty when it has no paragraph).</returns>
    /// <remarks>
    /// A plain paragraph is one that is not a heading, list, table, quote, code block or HTML. A
    /// paragraph that ends in a colon introduces a list ("This page builds three things:"), so the
    /// list's items are added to it, joined with semicolons. The summary keeps whole sentences up
    /// to about 300 characters, so an index line stays readable.
    /// </remarks>
    private static (string? Heading, string Summary) HeadingAndSummary(string markdown)
    {
        string? heading = null;
        var paragraph = new List<string>();
        var items = new List<string>();
        bool fenced = false;
        bool listing = false;
        foreach (string line in markdown.Split('\n'))
        {
            if (listing)
            {
                // Top-level items only; an indented line continues the item above it.
                Match item = ListItem().Match(line);
                if (item.Success)
                {
                    items.Add(item.Groups[1].Value.Trim());
                }
                else if (line.StartsWith("  ", StringComparison.Ordinal) && items.Count > 0)
                {
                    items[^1] += " " + line.Trim();
                }
                else if (line.Trim().Length != 0 || items.Count > 0)
                {
                    break;
                }

                continue;
            }

            if (IsFence(line))
            {
                fenced = !fenced;
                if (paragraph.Count > 0)
                {
                    break;
                }

                continue;
            }

            if (fenced)
            {
                continue;
            }

            if (heading is null && line.StartsWith("# ", StringComparison.Ordinal))
            {
                heading = line[2..].Trim();
                continue;
            }

            if (line.Trim().Length == 0)
            {
                if (paragraph.Count > 0)
                {
                    if (!paragraph[^1].EndsWith(':'))
                    {
                        break;
                    }

                    listing = true;
                }

                continue;
            }

            // Not a paragraph: headings, lists ("- ", "* ", "1. "), tables, quotes and HTML. A
            // paragraph may still start with "**bold**", which is not a list.
            if (paragraph.Count == 0 && (line.StartsWith('#') || line.StartsWith("- ", StringComparison.Ordinal)
                                         || line.StartsWith("* ", StringComparison.Ordinal) || line.StartsWith('|')
                                         || line.StartsWith('>') || line.StartsWith('<') || OrderedItem().IsMatch(line)))
            {
                continue;
            }

            paragraph.Add(line.Trim());
        }

        string text = PlainText(string.Join(' ', paragraph));
        if (items.Count > 0)
        {
            // "builds three things:" + "a; b; c." - each item without its own final period.
            text += " " + string.Join("; ", items.Select(i => PlainText(i).TrimEnd('.', ';'))) + ".";
        }

        const int Limit = 300;
        if (text.Length <= Limit)
        {
            return (heading, text);
        }

        // Cut after the last sentence that ends within the limit; without one, at a word.
        int cut = text.LastIndexOf(". ", Limit, StringComparison.Ordinal);
        if (cut > 40)
        {
            return (heading, text[..(cut + 1)]);
        }

        int space = text.LastIndexOf(' ', Limit);
        return (heading, text[..(space > 0 ? space : Limit)] + "…");
    }

    /// <summary>Markdown inline syntax reduced to its text: links to their words, no emphasis or code marks.</summary>
    /// <param name="markdown">A paragraph.</param>
    /// <returns>Plain text.</returns>
    private static string PlainText(string markdown)
    {
        string text = Regex.Replace(markdown, @"!?\[([^\]]*)\]\([^)]*\)", "$1");
        text = text.Replace("**", "").Replace("`", "");
        text = Regex.Replace(text, @"(?<!\w)\*([^*\s][^*]*)\*(?!\w)", "$1");   // *emphasis*
        return Regex.Replace(text, @"\s+", " ").Trim();
    }

    /// <summary>
    /// The page's Markdown with its relative links rewritten. For the .html.md copies, a link to
    /// another page becomes a link to that page's copy; for llms-full.txt, every relative link
    /// becomes an absolute URL of the site (pages as .html). Links in code blocks are left alone.
    /// </summary>
    /// <param name="page">The page.</param>
    /// <param name="sources">Every page's source, to tell links to pages from links to other files.</param>
    /// <param name="baseUrl">The site's URL.</param>
    /// <param name="absolute">True for llms-full.txt (absolute URLs); false for the copies.</param>
    /// <returns>The rewritten Markdown.</returns>
    /// <exception cref="InvalidDataException">A relative link names a Markdown page that is not one of the
    /// site's (the landing page excepted, which no toc lists).</exception>
    private static string RewriteLinks(Page page, HashSet<string> sources, string baseUrl, bool absolute)
    {
        string folder = page.Source.Contains('/') ? page.Source[..(page.Source.LastIndexOf('/') + 1)] : "";
        var lines = page.Markdown.Split('\n');
        bool fenced = false;
        for (int i = 0; i < lines.Length; i++)
        {
            if (IsFence(lines[i]))
            {
                fenced = !fenced;
                continue;
            }

            if (fenced)
            {
                continue;
            }

            lines[i] = LinkTarget().Replace(lines[i], match =>
            {
                string target = match.Groups[2].Value;
                if (target.StartsWith('#') || target.Contains("://", StringComparison.Ordinal)
                    || target.StartsWith("mailto:", StringComparison.Ordinal) || target.StartsWith('/'))
                {
                    return match.Value;     // an anchor on the same page, or already absolute
                }

                string path = target, anchor = "";
                int hash = target.IndexOf('#');
                if (hash >= 0)
                {
                    path = target[..hash];
                    anchor = target[hash..];
                }

                string resolved = Resolve(folder, path);
                bool isPage = resolved.EndsWith(".md", StringComparison.Ordinal);
                if (isPage && !sources.Contains(resolved))
                {
                    // A page outside the navigation (the landing page): link its HTML, which exists.
                    if (resolved != "index.md")
                    {
                        throw new InvalidDataException($"{page.Source} links to {target}, which is not a page of the site");
                    }

                    return match.Groups[1].Value + baseUrl + anchor + match.Groups[3].Value;
                }

                string rewritten = absolute
                    ? baseUrl + (isPage ? HtmlPath(resolved) : resolved) + anchor
                    : isPage ? path[..^3] + ".html.md" + anchor : target;
                return match.Groups[1].Value + rewritten + match.Groups[3].Value;
            });
        }

        return string.Join('\n', lines);
    }

    /// <summary>Resolves a relative path against a folder of the site ("guide/" + "../proof/memory.md").</summary>
    /// <param name="folder">The page's folder, relative to the docs folder, ending in "/" (or empty).</param>
    /// <param name="path">The relative path from the link.</param>
    /// <returns>The path relative to the docs folder, with forward slashes.</returns>
    private static string Resolve(string folder, string path)
    {
        var parts = new List<string>(folder.Split('/', StringSplitOptions.RemoveEmptyEntries));
        foreach (string part in path.Split('/'))
        {
            if (part == "..")
            {
                if (parts.Count > 0)
                {
                    parts.RemoveAt(parts.Count - 1);
                }
            }
            else if (part.Length > 0 && part != ".")
            {
                parts.Add(part);
            }
        }

        return string.Join('/', parts);
    }

    /// <summary>The HTML page DocFX builds from a Markdown source: guide/https.md → guide/https.html.</summary>
    /// <param name="source">The source, relative to the docs folder.</param>
    /// <returns>The page's path in the site.</returns>
    private static string HtmlPath(string source) => source[..^3] + ".html";

    /// <summary>The llms.txt text: the project, its state and how to build it, then the pages by section
    /// and group.</summary>
    /// <param name="docs">The docs folder (docfx.json's description; the landing page index.md).</param>
    /// <param name="pages">The pages, in order.</param>
    /// <param name="baseUrl">The site's URL.</param>
    /// <returns>The file's text.</returns>
    /// <exception cref="InvalidDataException">docfx.json has no _description, or the landing page no longer
    /// says HttpAsm is a prerelease.</exception>
    /// <remarks>
    /// The state sentence is written here, not read from the pages, so it is guarded instead: while the
    /// landing page carries its "A prerelease" note this text says the same, and the day it drops
    /// the note (0.1.0) this tool fails until the sentence below is rewritten to match.
    /// </remarks>
    private static string Index(string docs, List<Page> pages, string baseUrl)
    {
        using JsonDocument docfx = JsonDocument.Parse(File.ReadAllText(Path.Combine(docs, "docfx.json")));
        string description = docfx.RootElement.GetProperty("build").GetProperty("globalMetadata").TryGetProperty("_description", out JsonElement d)
            ? d.GetString()!
            : throw new InvalidDataException("docfx.json has no build.globalMetadata._description");
        if (!File.ReadAllText(Path.Combine(docs, "index.md")).Contains(PrereleaseNote, StringComparison.Ordinal))
        {
            throw new InvalidDataException($"the landing page (index.md) no longer says {PrereleaseNote} - rewrite the state sentence in docs/llms.cs's Index to match it");
        }

        var text = new StringBuilder();
        text.Append("# HttpAsm\n\n")
            .Append("> ").Append(description).Append("\n\n")
            .Append("HttpAsm is a prerelease, on nuget.org: any version may still change its C ABI and its .NET API. A .NET\n")
            .Append("application takes `HttpAsm.Net.Http` (an `HttpClient` handler), `HttpAsm.Extensions.Http` (the same under\n")
            .Append("`IHttpClientFactory`) or `HttpAsm.AspNetCore.Kestrel` (an ASP.NET Core server, in its first phase), each with\n")
            .Append("`dotnet add package <name> --prerelease`. A C or NASM program takes the package `HttpAsm`: it links\n")
            .Append("`libhttpasm.so`, a Linux x64 shared library, and calls it through one C ABI, `httpasm.h`, or from NASM through\n")
            .Append("`httpasm.inc`. It builds from a clone of\n")
            .Append("https://github.com/AsmFoundation/HttpAsm with the .NET 10 SDK on Windows, Linux or macOS -\n")
            .Append("`dotnet build HttpAsm.slnx -c Release` - since AsmSdk brings its own NASM and lld from NuGet.\n\n")
            .Append("Every page below is linked as Markdown. [llms-full.txt](").Append(baseUrl)
            .Append("llms-full.txt) holds all of them in one file, in this order.\n");

        foreach (IGrouping<string, Page> section in pages.GroupBy(p => p.Section))
        {
            text.Append("\n## ").Append(section.Key).Append("\n\n");
            string group = "";
            foreach (Page page in section)
            {
                // A group's pages follow each other in navigation order, so a heading opens at each change.
                if (page.Group != group)
                {
                    group = page.Group;
                    if (group.Length > 0)
                    {
                        text.Append("\n### ").Append(group).Append("\n\n");
                    }
                }

                text.Append("- [").Append(page.Title).Append("](").Append(baseUrl).Append(HtmlPath(page.Source)).Append(".md)");
                if (page.Summary.Length > 0)
                {
                    text.Append(": ").Append(page.Summary);
                }

                text.Append('\n');
            }
        }

        return text.ToString();
    }

    /// <summary>Writes UTF-8 text without a byte-order mark, with LF line ends, creating the folder.</summary>
    /// <param name="path">The file.</param>
    /// <param name="text">Its text.</param>
    private static void WriteText(string path, string text)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllText(path, text.Replace("\r\n", "\n"), new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
    }
}
