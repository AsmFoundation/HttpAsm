// =============================================================================
// sites.cs - HttpAsmHandler against other people's servers on the Internet, beside .NET's SocketsHttpHandler (docs/DESIGN.md, M5's client, C5): the whole handler at once, as a program has it -
// redirects, cookies, credentials, content codings, connections kept and shared, HTTP/1.1, HTTP/2 and HTTP/3 with its race -, against servers and content networks that nobody here wrote or set up.
//
// Every address of a list is fetched seven ways: over HTTP/1.1 by .NET's handler, by ours over its workers and by ours over the blocking client; over HTTP/2 and over HTTP/3, each "or lower", by .NET's
// and by ours over its workers. Each way is one handler for the whole list. What a program sees is compared with .NET's handler's over the same version: the status, where the redirects led, the media
// type and the charset, a coding that was not undone, how the text begins, and for an address whose content never changes (sites.txt marks those with "=") a hash of every octet. Where the two differ, both
// are asked twice more: a page that is another one each time, or a server that was busy, is told apart from a difference that stays. And one that stays is asked for as new visitors would, and over the other's
// version of HTTP: some servers give each new visitor one of two pages, by lot, and know them again by a cookie, and some answer one version otherwise than another (ServersOwnAsync).
//
// The list (tests/interop/sites.txt, or the file named): one address a line, "=" before one with fixed content, "!" before a server that our TLS refuses by its rules whatever .NET's makes of it (it must be refused, and only then
// all is well), " | user:password" behind one that asks for credentials, "#" before a comment.
//
// It needs the Internet, and its verdict is other people's to change: so it is run by hand, when the handler changed much, and no gate depends on it. It sends ordinary GETs, some 7 for each address, with
// a User-Agent that names no product, six addresses at a time.
//
// Usage: dotnet run -c Release tests/interop/sites.cs [-- [LIST] [only TEXT] [verbose]]     (only: the addresses that contain TEXT; verbose: what every way saw, not the differences alone)
// Exit status: 0 where no difference stayed, 1 where one did, 2 for a usage error.
// =============================================================================
#:project ../../src/HttpAsm.Net.Http/HttpAsm.Net.Http.csproj
#:property PublishAot=false
#:property TargetFramework=net10.0
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text;
using HttpAsm.Net.Http;

return await Sites.RunAsync(args);

/// <summary>One address of the list.</summary>
/// <param name="Url">The address, as the list has it: what a program would pass to its client.</param>
/// <param name="Fixed">Its content is the same each time, so its octets are compared and not only its looks.</param>
/// <param name="Refused">Its TLS is one that ours takes from nobody (docs/architecture/tls/tls12.md): not .NET's answer is what ours must give there, but a refusal.</param>
/// <param name="Credential">Who asks, where the place wants to know; else null.</param>
internal sealed record Site(string Url, bool Fixed, bool Refused, NetworkCredential? Credential);

/// <summary>One way to fetch an address: a handler, kept for the whole list, and the version its requests ask for.</summary>
/// <param name="Name">What the report calls it: whose handler, and the version.</param>
/// <param name="New">Makes a client over a handler of its own, which nobody has seen yet: the caller's to dispose.</param>
/// <param name="Version">The requests' version; a lower one is allowed.</param>
/// <param name="Beside">The way it is compared with, .NET's over the same version; null for that one itself.</param>
internal sealed record Way(string Name, Func<HttpClient> New, Version Version, Way? Beside)
{
    /// <summary>The client for the whole list, with the cookies and the connections that it gathers on the way; it lives as long as the program.</summary>
    internal HttpClient Client { get; } = New();
}

/// <summary>What a program saw of an answer, as far as two handlers can be compared by it.</summary>
/// <param name="What">Status, last address, media type, charset and a coding that was left; or the failure.</param>
/// <param name="Start">The first letters of the content, as it was handed over: they show at once whether a coding was undone.</param>
/// <param name="Length">The octets read, up to <see cref="Sites.Most"/>.</param>
/// <param name="Hash">Of these octets.</param>
/// <param name="Milliseconds">From the call to the content's end.</param>
/// <param name="Version">The version of the answer.</param>
internal sealed record Seen(string What, string Start, long Length, string Hash, double Milliseconds, string Version);

/// <summary>The program: reads the list, fetches, compares, reports.</summary>
internal static class Sites
{
    /// <summary>As much of a content is read: enough to undo a coding over several windows, and little of what is a distribution's image. The answer is disposed there, which has to end it in every version.</summary>
    internal const int Most = 6 << 20;

    /// <summary>Addresses fetched at a time.</summary>
    private const int AtOnce = 6;

    /// <summary>New visitors sent to a server for each of two handlers, at the most, before a difference counts as the handlers'. Between two pages given by lot, five of each miss each other once in 512 times.</summary>
    private const int Visitors = 5;

    /// <summary>A fetch may take this long, content included. Far more than any needs: what ends here hangs.</summary>
    private static readonly TimeSpan s_patience = TimeSpan.FromSeconds(40);

    /// <summary>The program.</summary>
    /// <param name="args">The file's header says them.</param>
    /// <returns>The exit status.</returns>
    internal static async Task<int> RunAsync(string[] args)
    {
        string list = Path.Combine(Path.GetDirectoryName(Here())!, "sites.txt");
        string only = "";
        bool verbose = false;
        for (int i = 0; i < args.Length; i++)
        {
            if (args[i] == "verbose")
            {
                verbose = true;
            }
            else if (args[i] == "only" && i + 1 < args.Length)
            {
                only = args[++i];
            }
            else if (File.Exists(args[i]))
            {
                list = args[i];
            }
            else
            {
                Console.Error.WriteLine($"sites: no such list, and no word of its own: {args[i]}");
                return 2;
            }
        }

        List<Site> sites = [.. File.ReadLines(list).Select(l => l.Trim()).Where(l => l.Length > 0 && l[0] != '#').Select(Parse).Where(s => s.Url.Contains(only, StringComparison.OrdinalIgnoreCase))];
        List<Way> ways = Ways(sites);
        Console.WriteLine($"{sites.Count} addresses, {ways.Count} ways each: {string.Join(", ", ways.Select(w => w.Name))}");

        var stayed = new ConcurrentBag<string>();
        var servers = new ConcurrentBag<string>();
        var passing = new ConcurrentBag<string>();
        var times = new ConcurrentBag<(Way Way, double Ratio)>();
        var versions = new ConcurrentDictionary<string, int>();
        int turn = 0;
        var clock = Stopwatch.StartNew();
        await Parallel.ForEachAsync(sites, new ParallelOptions { MaxDegreeOfParallelism = AtOnce }, async (site, _) =>
        {
            // Another way first each time: whoever is first finds the names unresolved, and the content networks without a copy.
            int first = Interlocked.Increment(ref turn);
            var seen = new Dictionary<Way, Seen>();
            for (int i = 0; i < ways.Count; i++)
            {
                Way way = ways[(first + i) % ways.Count];
                seen[way] = await FetchAsync(way, site);
                versions.AddOrUpdate($"{way.Name} was answered in {seen[way].Version}", 1, (_, n) => n + 1);
            }

            var lines = new StringBuilder();
            foreach (Way way in ways)
            {
                if (verbose)
                {
                    lines.AppendLine(CultureInfo.InvariantCulture, $"    {way.Name,-15} {Text(seen[way])}");
                }

                if (way.Beside is not { } beside)
                {
                    continue;
                }

                if (seen[way].Version != "none" && seen[beside].Version != "none")
                {
                    times.Add((way, seen[beside].Milliseconds / seen[way].Milliseconds));
                }

                if (Differ(site, seen[beside], seen[way]) is not { } difference)
                {
                    continue;
                }

                // Twice more: a difference that stays is one of the handlers', another page each time is the server's.
                int times2 = 1;
                (Seen theirs, Seen ours) last = (seen[beside], seen[way]);
                for (int again = 0; again < 2; again++)
                {
                    await Task.Delay(1500, CancellationToken.None);
                    last = (await FetchAsync(beside, site), await FetchAsync(way, site));
                    if (Differ(site, last.theirs, last.ours) is { } still)
                    {
                        times2++;
                        difference = still;
                    }
                }

                string line = $"{site.Url}\n    {way.Name}: {difference}, {times2} of 3 times\n      {beside.Name,-15} {Text(last.theirs)}\n      {way.Name,-15} {Text(last.ours)}";
                if (times2 < 3)
                {
                    passing.Add(line);
                }
                else if (await ServersOwnAsync(way, beside, site, last.theirs, last.ours) is { } why)
                {
                    servers.Add($"{line}\n      {why}");
                }
                else
                {
                    stayed.Add(line);
                }
            }

            if (verbose)
            {
                Console.Write($"{site.Url}\n{lines}");
            }
        });

        Console.WriteLine($"\n== differences that came and went ({passing.Count})\n{string.Join('\n', passing.Order())}");
        Console.WriteLine($"\n== differences that the server makes ({servers.Count})\n{string.Join('\n', servers.Order())}");
        Console.WriteLine($"\n== differences that stayed ({stayed.Count})\n{string.Join('\n', stayed.Order())}\n");
        foreach (KeyValuePair<string, int> version in versions.OrderBy(v => v.Key))
        {
            Console.WriteLine($"{version.Key}: {version.Value}");
        }

        foreach (IGrouping<Way, (Way Way, double Ratio)> way in times.GroupBy(t => t.Way).OrderBy(g => g.Key.Name))
        {
            double[] ratios = [.. way.Select(t => t.Ratio).Order()];
            Console.WriteLine($"{way.Key.Name}: {way.Key.Beside!.Name}'s time over its own, {ratios.Length} addresses: geometric mean {Math.Exp(ratios.Average(Math.Log)):F2}, median {ratios[ratios.Length / 2]:F2}");
        }

        Console.WriteLine($"{clock.Elapsed.TotalSeconds:F0} s");
        return stayed.IsEmpty ? 0 : 1;
    }

    /// <summary>
    /// Whether a difference that stayed is the server's own doing, and neither handler's. Two kinds are known: an answer that goes by the version of HTTP, where ours came by HTTP/3 and .NET's could not; and a page
    /// that every new visitor is given by lot, and then keeps, for a cookie says which it was: a handler that keeps cookies sees the same one each time.
    /// </summary>
    /// <param name="way">Our way.</param>
    /// <param name="beside">.NET's.</param>
    /// <param name="site">The address.</param>
    /// <param name="theirs">What .NET's handler was given last.</param>
    /// <param name="ours">What ours was given last.</param>
    /// <returns>Why the difference is the server's, as a line of the report; null where nothing says so.</returns>
    /// <remarks>
    /// A visitor asks twice, and it is what both answers were that has to be the same for some visitor of each handler: a handler that lost its cookies, or did not send them again, would be a new visitor the second time
    /// too, and be given the first page where .NET's is given the next. A failure explains nothing: one that comes now and then is a fault all the same.
    /// </remarks>
    private static async Task<string?> ServersOwnAsync(Way way, Way beside, Site site, Seen theirs, Seen ours)
    {
        if (site.Refused || theirs.Version == "none" || ours.Version == "none")
        {
            return null;
        }

        if (theirs.Version != ours.Version)
        {
            Seen lower = await FetchAsync(way with { Version = Version.Parse(theirs.Version) }, site, way.Client);
            if (lower.Version == theirs.Version && Differ(site, theirs, lower) is null)
            {
                return $"the server answers so over HTTP/{theirs.Version}: ours, asked over it, is given the same";
            }
        }

        var visitors = (Theirs: new List<Seen[]>(), Ours: new List<Seen[]>());
        for (int visitor = 0; visitor < Visitors; visitor++)
        {
            visitors.Theirs.Add(await VisitAsync(beside, site));
            visitors.Ours.Add(await VisitAsync(way, site));
            if (visitors.Theirs[^1].Concat(visitors.Ours[^1]).Any(s => s.Version == "none"))
            {
                return null;
            }

            if (visitors.Theirs.Any(t => visitors.Ours.Any(o => t.Zip(o).All(both => Differ(site, both.First, both.Second) is null))))
            {
                return $"the server gives each new visitor one of its pages: of {visitor + 1} new ones for each handler, one was given what the other's was";
            }
        }

        return null;
    }

    /// <summary>A new visitor, who comes back once.</summary>
    /// <param name="way">How they ask.</param>
    /// <param name="site">The address.</param>
    /// <returns>What they saw, both times.</returns>
    private static async Task<Seen[]> VisitAsync(Way way, Site site)
    {
        using HttpClient visitor = way.New();
        return [await FetchAsync(way, site, visitor), await FetchAsync(way, site, visitor)];
    }

    /// <summary>This file, as the compiler saw it: the list lies beside it.</summary>
    /// <param name="path">The compiler's.</param>
    /// <returns>Its path.</returns>
    private static string Here([CallerFilePath] string path = "") => path;

    /// <summary>Reads a line of the list.</summary>
    /// <param name="line">The line, neither empty nor a comment.</param>
    /// <returns>The address.</returns>
    /// <exception cref="FormatException">Credentials without a colon.</exception>
    private static Site Parse(string line)
    {
        bool isFixed = line[0] == '=', refused = line[0] == '!';
        string[] parts = line.TrimStart('=', '!', ' ').Split(" | ", 2);
        NetworkCredential? credential = null;
        if (parts.Length == 2)
        {
            int colon = parts[1].IndexOf(':', StringComparison.Ordinal);
            if (colon < 0)
            {
                throw new FormatException($"no user:password behind \" | \": {line}");
            }

            credential = new NetworkCredential(parts[1][..colon].Trim(), parts[1][(colon + 1)..].Trim());
        }

        return new Site(parts[0].Trim(), isFixed, refused, credential);
    }

    /// <summary>The seven ways, each .NET's before those that are compared with it.</summary>
    /// <param name="sites">The list, for the credentials: each user for the server that asks, and for no other.</param>
    /// <returns>The ways.</returns>
    private static List<Way> Ways(List<Site> sites)
    {
        Way Net(Version version) =>
            new($".NET {version}", () => Client(new SocketsHttpHandler { AutomaticDecompression = DecompressionMethods.All, Credentials = Cache(sites) }), version, null);

        // (Whatever a program gets that sets nothing, but for the users.)
        Way Ours(Version version, HttpAsmClientEngine engine, Way beside) =>
            new($"{(engine == HttpAsmClientEngine.Workers ? "workers" : "blocking")} {version}", () => Client(new HttpAsmHandler(new HttpAsmClientOptions { Engine = engine, Credentials = Cache(sites) })), version, beside);

        Way one = Net(HttpVersion.Version11), two = Net(HttpVersion.Version20), three = Net(HttpVersion.Version30);
        return
        [
            one, Ours(HttpVersion.Version11, HttpAsmClientEngine.Workers, one), Ours(HttpVersion.Version11, HttpAsmClientEngine.Blocking, one),
            two, Ours(HttpVersion.Version20, HttpAsmClientEngine.Workers, two),
            three, Ours(HttpVersion.Version30, HttpAsmClientEngine.Workers, three),
        ];
    }

    /// <summary>A client whose requests say the same whoever sends them.</summary>
    /// <param name="handler">The handler, the client's from now on.</param>
    /// <returns>The client, without a limit of time: each fetch has its own.</returns>
    private static HttpClient Client(HttpMessageHandler handler)
    {
        var client = new HttpClient(handler) { Timeout = Timeout.InfiniteTimeSpan };
        client.DefaultRequestHeaders.UserAgent.ParseAdd("Mozilla/5.0 (compatible; sites-check/1.0)");
        client.DefaultRequestHeaders.Accept.ParseAdd("text/html, application/json;q=0.9, */*;q=0.8");
        client.DefaultRequestHeaders.AcceptLanguage.Add(new StringWithQualityHeaderValue("en"));
        return client;
    }

    /// <summary>The list's users, each for its server and for both schemes that a password answers.</summary>
    /// <param name="sites">The list.</param>
    /// <returns>The credentials.</returns>
    private static CredentialCache Cache(List<Site> sites)
    {
        var cache = new CredentialCache();
        foreach (Site site in sites)
        {
            if (site.Credential is null)
            {
                continue;
            }

            var place = new Uri(site.Url);
            foreach (string scheme in new[] { "Basic", "Digest" })
            {
                // (the same place twice in a list is one entry; the cache refuses a second)
                if (cache.GetCredential(place, scheme) is null)
                {
                    cache.Add(new Uri(place, "."), scheme, site.Credential);
                }
            }
        }

        return cache;
    }

    /// <summary>Fetches an address one way.</summary>
    /// <param name="way">The way.</param>
    /// <param name="site">The address.</param>
    /// <param name="client">Whose request it is; null for the way's own client.</param>
    /// <returns>What a program saw; a failure is something seen too.</returns>
    private static async Task<Seen> FetchAsync(Way way, Site site, HttpClient? client = null)
    {
        var clock = Stopwatch.StartNew();
        using var stop = new CancellationTokenSource(s_patience);
        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, site.Url) { Version = way.Version, VersionPolicy = HttpVersionPolicy.RequestVersionOrLower };
            using HttpResponseMessage response = await (client ?? way.Client).SendAsync(request, HttpCompletionOption.ResponseHeadersRead, stop.Token);
            await using Stream content = await response.Content.ReadAsStreamAsync(stop.Token);
            using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            byte[] buffer = new byte[64 << 10];
            byte[] start = new byte[24];
            long length = 0;
            int read;
            while (length < Most && (read = await content.ReadAsync(buffer.AsMemory(0, (int)Math.Min(buffer.Length, Most - length)), stop.Token)) > 0)
            {
                if (length < start.Length)
                {
                    buffer.AsSpan(0, (int)Math.Min(read, start.Length - length)).CopyTo(start.AsSpan((int)length));
                }

                hash.AppendData(buffer, 0, read);
                length += read;
            }

            clock.Stop();
            MediaTypeHeaderValue? type = response.Content.Headers.ContentType;
            string coding = string.Join(',', response.Content.Headers.ContentEncoding);
            // (without its query, where many a server puts a number of its own each time)
            string address = response.RequestMessage!.RequestUri!.GetLeftPart(UriPartial.Path);
            string what = $"{(int)response.StatusCode} {address} {type?.MediaType}{(type?.CharSet is { } set ? $"; {set.Trim('"').ToLowerInvariant()}" : "")}{(coding.Length > 0 ? $" STILL {coding}" : "")}";
            return new Seen(what, Printed(start.AsSpan(0, (int)Math.Min(length, start.Length))), length, Convert.ToHexString(hash.GetHashAndReset())[..16], clock.Elapsed.TotalMilliseconds,
                response.Version.ToString());
        }
        catch (Exception e) when (e is HttpRequestException or OperationCanceledException or IOException or NotSupportedException or InvalidOperationException)
        {
            clock.Stop();
            Exception inner = e;
            while (inner.InnerException is { } next)
            {
                inner = next;
            }

            string kind = e is HttpRequestException { HttpRequestError: var error } ? $" ({error})" : stop.IsCancellationRequested ? $" after {s_patience.TotalSeconds:F0} s" : "";
            return new Seen($"{e.GetType().Name}{kind}", inner.Message.ReplaceLineEndings(" "), 0, "", clock.Elapsed.TotalMilliseconds, "none");
        }
    }

    /// <summary>The start of a content as one line of a report can show it.</summary>
    /// <param name="octets">Its first octets.</param>
    /// <returns>Letters where they are ASCII's, dots for the rest; in small letters, for "&lt;!DOCTYPE" is written both ways.</returns>
    private static string Printed(ReadOnlySpan<byte> octets)
    {
        var text = new StringBuilder(octets.Length);
        foreach (byte octet in octets)
        {
            text.Append(octet is >= 0x20 and < 0x7F ? char.ToLowerInvariant((char)octet) : '.');
        }

        return text.ToString();
    }

    /// <summary>How two fetches of an address differ as far as the handler can have made the difference.</summary>
    /// <param name="site">The address.</param>
    /// <param name="theirs">What .NET's handler gave.</param>
    /// <param name="ours">What ours gave.</param>
    /// <returns>What differs, or null: nothing a program would notice.</returns>
    private static string? Differ(Site site, Seen theirs, Seen ours)
    {
        if (site.Refused)
        {
            return ours.What.Contains(nameof(HttpRequestError.SecureConnectionError), StringComparison.Ordinal) ? null : "no refusal";
        }

        if (theirs.What != ours.What)
        {
            return "another answer";
        }

        if (theirs.Version == "none")
        {
            return null;                                                        // (the same failure: its words are each handler's own)
        }

        if (site.Fixed && theirs.Hash != ours.Hash)
        {
            return "other octets";
        }

        if (theirs.Start.Length > 0 != ours.Start.Length > 0 || !string.Equals(theirs.Start[..Math.Min(8, theirs.Start.Length)], ours.Start[..Math.Min(8, ours.Start.Length)], StringComparison.Ordinal))
        {
            return "a content that begins otherwise";
        }

        // (a page made for each visitor is never twice the same: only what is out of all proportion says something)
        return Math.Max(theirs.Length, ours.Length) > 4000 && (theirs.Length > 3 * ours.Length || ours.Length > 3 * theirs.Length) ? "a content of quite another length" : null;
    }

    /// <summary>What was seen, as a line of the report.</summary>
    /// <param name="seen">It.</param>
    /// <returns>The line.</returns>
    private static string Text(Seen seen) => seen.Version == "none"
        ? $"{seen.What}: {seen.Start} [{seen.Milliseconds:F0} ms]"
        : $"{seen.What} \"{seen.Start}\" {seen.Length} octets {seen.Hash} [HTTP/{seen.Version}, {seen.Milliseconds:F0} ms]";
}
