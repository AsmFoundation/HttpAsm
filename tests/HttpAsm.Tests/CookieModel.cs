using System.Text.RegularExpressions;

namespace HttpAsm.Tests;

/// <summary>
/// RFC 6265's section 5 in C#, step by step as its text has it, for the assembly to be compared with: the grammar as regular expressions, the
/// attribute list as a list, the store as a list that is searched and sorted. Whatever httpasm.h adds to the RFC (the names' prefixes, the
/// rules for what comes over http, the limits) is written out at the step it belongs to. Slow, and short enough to be read beside the RFC.
/// </summary>
internal static partial class CookieModel
{
    /// <summary>delimiter (5.1.1), one or more.</summary>
    [GeneratedRegex("[\\x09\\x20-\\x2F\\x3B-\\x40\\x5B-\\x60\\x7B-\\x7E]+")]
    private static partial Regex Delimiters();

    /// <summary>time (5.1.1): three fields of one or two digits, and no digit right behind them (erratum 4148: or nothing).</summary>
    [GeneratedRegex("\\A([0-9]{1,2}):([0-9]{1,2}):([0-9]{1,2})(?:[^0-9].*)?\\z", RegexOptions.Singleline)]
    private static partial Regex Time();

    /// <summary>day-of-month.</summary>
    [GeneratedRegex("\\A([0-9]{1,2})(?:[^0-9].*)?\\z", RegexOptions.Singleline)]
    private static partial Regex DayOfMonth();

    /// <summary>month.</summary>
    [GeneratedRegex("\\A(jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Month();

    /// <summary>year.</summary>
    [GeneratedRegex("\\A([0-9]{2,4})(?:[^0-9].*)?\\z", RegexOptions.Singleline)]
    private static partial Regex Year();

    /// <summary>The names of the months, in order.</summary>
    private static readonly string[] Months = ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"];

    /// <summary>5.1.1: a cookie-date.</summary>
    /// <param name="text">The text, Latin-1.</param>
    /// <returns>ms since 1970, or null: the algorithm fails.</returns>
    public static long? Date(string text)
    {
        int? hour = null, minute = null, second = null, day = null, month = null, year = null;
        foreach (string token in Delimiters().Split(text))
        {
            Match m;
            if (token.Length == 0)
            {
                continue;                   // (what Split leaves before a delimiter at the start, or behind one at the end)
            }

            if (hour is null && (m = Time().Match(token)).Success)
            {
                (hour, minute, second) = (int.Parse(m.Groups[1].Value), int.Parse(m.Groups[2].Value), int.Parse(m.Groups[3].Value));
            }
            else if (day is null && (m = DayOfMonth().Match(token)).Success)
            {
                day = int.Parse(m.Groups[1].Value);
            }
            else if (month is null && (m = Month().Match(token)).Success)
            {
                month = Array.IndexOf(Months, m.Value.ToLowerInvariant()) + 1;
            }
            else if (year is null && (m = Year().Match(token)).Success)
            {
                year = int.Parse(m.Groups[1].Value);
            }
        }

        if (year is >= 70 and <= 99)
        {
            year += 1900;
        }

        if (year is >= 0 and <= 69)
        {
            year += 2000;
        }

        if (hour is null || day is null || month is null || year is null || day is < 1 or > 31 || year < 1601 || hour > 23 || minute > 59 || second > 59
            || day > DateTime.DaysInMonth(year.Value, month.Value))
        {
            return null;
        }

        return (long)(new DateTime(year.Value, month.Value, day.Value, hour.Value, minute!.Value, second!.Value, DateTimeKind.Utc) - DateTime.UnixEpoch).TotalMilliseconds;
    }

    /// <summary>Whether a host is an IP address: 5.1.3 takes "a host name (i.e., not an IP address)" for granted, and leaves open what else than four
    /// decimal numbers is one. Here: an IP-literal, and whatever ends in a number - what a resolver would read as an address.</summary>
    /// <param name="host">The host.</param>
    /// <returns>Whether it is.</returns>
    public static bool IsAddress(string host) => Regex.IsMatch(host, "\\A\\[|(?:\\A|\\.)(?:[0-9]+|0[xX][0-9a-fA-F]*)\\.?\\z");

    /// <summary>5.1.3: domain-match.</summary>
    /// <param name="host">The string.</param>
    /// <param name="domain">The domain string.</param>
    /// <returns>Whether it does; false for an empty domain, which no step asks about.</returns>
    public static bool DomainMatch(string host, string domain)
    {
        (host, domain) = (Lower(host), Lower(domain));
        return domain.Length > 0 && (host == domain || (host.EndsWith("." + domain, StringComparison.Ordinal) && !IsAddress(host)));
    }

    /// <summary>ASCII's capitals in lower case, every other octet as it is.</summary>
    /// <param name="text">The text.</param>
    /// <returns>The text so.</returns>
    public static string Lower(string text) => string.Concat(text.Select(c => c is >= 'A' and <= 'Z' ? (char)(c + 32) : c));

    /// <summary>A target's path: 5.1.4's uri-path.</summary>
    /// <param name="target">The target.</param>
    /// <returns>What comes before its "?".</returns>
    public static string PathOf(string target) => target.Split('?')[0];

    /// <summary>5.1.4: the default-path.</summary>
    /// <param name="target">The request's target.</param>
    /// <returns>The path.</returns>
    public static string DefaultPath(string target)
    {
        string path = PathOf(target);
        if (path.Length == 0 || path[0] != '/')
        {
            return "/";
        }

        return path.Count(c => c == '/') == 1 ? "/" : path[..path.LastIndexOf('/')];
    }

    /// <summary>5.1.4: path-match.</summary>
    /// <param name="path">The request's path.</param>
    /// <param name="cookiePath">The cookie's.</param>
    /// <returns>Whether it does.</returns>
    public static bool PathMatch(string path, string cookiePath) =>
        path == cookiePath
        || (path.StartsWith(cookiePath, StringComparison.Ordinal) && cookiePath.EndsWith('/'))
        || (path.StartsWith(cookiePath, StringComparison.Ordinal) && path[cookiePath.Length] == '/');

    /// <summary>A set-cookie-string's parts (5.2), its attributes in 5.3's reading: the last of a name counts.</summary>
    /// <param name="Name">cookie-name.</param>
    /// <param name="Value">cookie-value.</param>
    /// <param name="Attributes">The cookie-attribute-list.</param>
    public sealed record Parts(string Name, string Value, List<(string Name, object Value)> Attributes)
    {
        /// <summary>The last attribute of a name.</summary>
        /// <param name="name">The name, as 5.2 appends it.</param>
        /// <returns>Its value, or null: there is none.</returns>
        public object? Last(string name) => Attributes.FindLast(a => a.Name == name).Value;

        /// <summary>5.3's step 3: its lifetime.</summary>
        /// <returns>The persistent-flag and the expiry-time.</returns>
        public (bool Persistent, long Expires) Lifetime() => (Last("Max-Age") ?? Last("Expires")) is long time ? (true, time) : (false, NativeCookie.Never);

        /// <summary>What its attributes say of it.</summary>
        /// <returns>The flags, but for <see cref="CookieFlags.HostOnly"/>, which depends on the host.</returns>
        public CookieFlags Flags() => (Lifetime().Persistent ? CookieFlags.Persistent : 0) | (Last("Secure") is null ? 0 : CookieFlags.Secure) | (Last("HttpOnly") is null ? 0 : CookieFlags.HttpOnly)
            | (CookieFlags)(Last("SameSite") ?? CookieFlags.None);
    }

    /// <summary>5.2: a set-cookie-string read.</summary>
    /// <param name="value">The value, Latin-1.</param>
    /// <param name="now">ms since 1970.</param>
    /// <param name="parts">Its parts, for <see cref="SetCookieAnswer.Kept"/>.</param>
    /// <returns><see cref="SetCookieAnswer.Kept"/>, <see cref="SetCookieAnswer.Malformed"/> or <see cref="SetCookieAnswer.Control"/> (the draft's 5.6, step 1).</returns>
    public static SetCookieAnswer Read(string value, long now, out Parts parts)
    {
        parts = new Parts("", "", []);
        if (value.Any(c => (c < 0x20 && c != '\t') || c == 0x7F))
        {
            return SetCookieAnswer.Control;
        }

        // 1. the name-value-pair is up to the first ";", the unparsed-attributes the rest, the ";" included
        int semicolon = value.IndexOf(';');
        string pair = semicolon < 0 ? value : value[..semicolon], unparsed = semicolon < 0 ? "" : value[semicolon..];
        // 2. without a "=" it is ignored entirely; 3. to 5. the two sides, trimmed, and a name that is empty too
        int equals = pair.IndexOf('=');
        if (equals < 0 || pair[..equals].Trim(' ', '\t').Length == 0)
        {
            return SetCookieAnswer.Malformed;
        }

        parts = new Parts(pair[..equals].Trim(' ', '\t'), pair[(equals + 1)..].Trim(' ', '\t'), []);
        while (unparsed.Length > 0)
        {
            unparsed = unparsed[1..];
            int next = unparsed.IndexOf(';');
            string av = next < 0 ? unparsed : unparsed[..next];
            unparsed = next < 0 ? "" : unparsed[next..];
            int split = av.IndexOf('=');
            string name = (split < 0 ? av : av[..split]).Trim(' ', '\t'), attribute = split < 0 ? "" : av[(split + 1)..].Trim(' ', '\t');
            switch (Lower(name))
            {
                case "expires" when Date(attribute) is long date:                               // 5.2.1
                    parts.Attributes.Add(("Expires", date));
                    break;
                case "max-age" when Regex.IsMatch(attribute, "\\A-?[0-9]+\\z"):                 // 5.2.2 ("-" alone is none: the draft)
                    // delta-seconds, the sum no later than the last date there is; zero and less: the earliest
                    var delta = System.Numerics.BigInteger.Parse(attribute, System.Globalization.CultureInfo.InvariantCulture);
                    parts.Attributes.Add(("Max-Age", delta <= 0 || attribute[0] == '-' ? long.MinValue : (long)System.Numerics.BigInteger.Min((delta * 1000) + now, NativeCookie.Never)));
                    break;
                case "domain" when attribute.Length > 0:                                        // 5.2.3
                    parts.Attributes.Add(("Domain", Lower(attribute[0] == '.' ? attribute[1..] : attribute)));
                    break;
                case "path":                                                                    // 5.2.4: "" for the default-path
                    parts.Attributes.Add(("Path", attribute.StartsWith('/') ? attribute : ""));
                    break;
                case "secure":                                                                  // 5.2.5
                    parts.Attributes.Add(("Secure", ""));
                    break;
                case "httponly":                                                                // 5.2.6
                    parts.Attributes.Add(("HttpOnly", ""));
                    break;
                case "samesite":                                                                // the draft's 5.6.7: anything else is as if there were none
                    parts.Attributes.Add(("SameSite", Lower(attribute) switch { "none" => CookieFlags.AnySite, "strict" => CookieFlags.Strict, "lax" => CookieFlags.Lax, _ => CookieFlags.None }));
                    break;
                default:
                    break;
            }
        }

        return SetCookieAnswer.Kept;
    }

    /// <summary>5.3's cookie store and 5.4's Cookie header over a list.</summary>
    /// <param name="maxCookies">As many are kept.</param>
    /// <param name="maxPerDomain">As many of one domain.</param>
    /// <param name="maxOctets">A name and its value together have no more octets, nor has a path.</param>
    /// <param name="isSuffix">Whether a domain of several labels is a public suffix.</param>
    public sealed class Store(int maxCookies = 3000, int maxPerDomain = 180, int maxOctets = 4096, Func<string, bool>? isSuffix = null)
    {
        /// <summary>The cookies, each with the number of its creation: of two created in one ms, the lower was first.</summary>
        private readonly List<(KeptCookie Cookie, int Order)> kept = [];

        /// <summary>The next number.</summary>
        private int order;

        /// <summary>How many it keeps.</summary>
        public int Count => kept.Count;

        /// <summary>A URI's parts, as cookies see them.</summary>
        /// <param name="uri">"http://host/target" or "https://...".</param>
        /// <returns>Whether it is https, its host in lower case, its target.</returns>
        private static (bool Secure, string Host, string Target) Split(string uri)
        {
            bool secure = uri.StartsWith("https://", StringComparison.Ordinal);
            string rest = uri[(secure ? 8 : 7)..];
            int end = rest.IndexOfAny(['/', '*']);
            return end < 0 ? (secure, Lower(rest), "") : (secure, Lower(rest[..end]), rest[end..]);
        }

        /// <summary>ms, the milliseconds of a second dropped: what a last access is kept as.</summary>
        /// <param name="time">The time.</param>
        /// <returns>The time so.</returns>
        private static long Second(long time) => time / 1000 * 1000;

        /// <summary>"The user agent MUST evict all expired cookies from the cookie store if, at any time, an expired cookie exists" (5.3).</summary>
        /// <param name="now">The time.</param>
        private void EvictExpired(long now) => kept.RemoveAll(k => k.Cookie.Flags.HasFlag(CookieFlags.Persistent) && k.Cookie.Expires <= now);

        /// <summary>5.3 from its step 11 on, and what is added to it.</summary>
        /// <param name="cookie">The cookie.</param>
        /// <param name="now">The time.</param>
        /// <param name="secure">Whether it came over https, or from the program.</param>
        /// <returns>What became of it.</returns>
        private SetCookieAnswer Insert(KeptCookie cookie, long now, bool secure)
        {
            EvictExpired(now);
            // the draft's 5.7, step 16
            if (!secure && kept.Any(k => k.Cookie.Flags.HasFlag(CookieFlags.Secure) && k.Cookie.Name == cookie.Name
                && (DomainMatch(k.Cookie.Domain, cookie.Domain) || DomainMatch(cookie.Domain, k.Cookie.Domain)) && PathMatch(cookie.Path, k.Cookie.Path)))
            {
                return SetCookieAnswer.Shadows;
            }

            int old = kept.FindIndex(k => (k.Cookie.Name, k.Cookie.Domain, k.Cookie.Path) == (cookie.Name, cookie.Domain, cookie.Path));
            if (cookie.Flags.HasFlag(CookieFlags.Persistent) && cookie.Expires <= now)
            {
                if (old >= 0)
                {
                    kept.RemoveAt(old);
                }

                return SetCookieAnswer.Expired;
            }

            if (old >= 0)
            {
                // 11.3: its creation-time is the old one's
                kept[old] = (cookie with { Created = kept[old].Cookie.Created }, kept[old].Order);
                return SetCookieAnswer.Kept;
            }

            // "remove excess cookies": of a domain that has too many, else of all, the one with the earliest last access
            IEnumerable<(KeptCookie Cookie, int Order)> excess =
                kept.Count(k => k.Cookie.Domain == cookie.Domain) >= maxPerDomain ? kept.Where(k => k.Cookie.Domain == cookie.Domain) : kept.Count >= maxCookies ? kept : [];
            if (excess.OrderBy(k => k.Cookie.Accessed).ThenBy(k => k.Cookie.Created).ThenBy(k => k.Order).Select(k => ((KeptCookie Cookie, int Order)?)k).FirstOrDefault() is { } victim)
            {
                if (victim.Cookie.Flags.HasFlag(CookieFlags.Secure) && !secure)
                {
                    return SetCookieAnswer.Full;
                }

                kept.Remove(victim);
            }

            kept.Add((cookie, order++));
            return SetCookieAnswer.Kept;
        }

        /// <summary>5.3: "receives a cookie".</summary>
        /// <param name="uri">The request-uri.</param>
        /// <param name="value">The Set-Cookie value.</param>
        /// <param name="now">The time.</param>
        /// <returns>What became of it.</returns>
        public SetCookieAnswer Receive(string uri, string value, long now = 0)
        {
            (bool secure, string host, string target) = Split(uri);
            SetCookieAnswer read = Read(value, now, out Parts parts);
            if (read != SetCookieAnswer.Kept)
            {
                return read;
            }

            // 7. the path; what is longer than the store keeps, before anything else is asked of it
            string named = (string?)parts.Last("Path") ?? "", path = named.Length > 0 ? named : DefaultPath(target);
            if (parts.Name.Length + parts.Value.Length > maxOctets || path.Length > maxOctets)
            {
                return SetCookieAnswer.TooLong;
            }

            // 4. to 6. the domain
            string domain = (string?)parts.Last("Domain") ?? "";
            if (domain.Length > 255)
            {
                return SetCookieAnswer.Domain;
            }

            if (domain.Length > 0)
            {
                bool oneLabel = !domain[..^1].Contains('.');
                if (!oneLabel && !DomainMatch(host, domain))
                {
                    return SetCookieAnswer.Domain;
                }

                // (no list of suffixes writes an absolute name's trailing ".")
                if (oneLabel || (isSuffix is not null && !IsAddress(host) && isSuffix(domain.EndsWith('.') ? domain[..^1] : domain)))
                {
                    if (domain != host)
                    {
                        return SetCookieAnswer.PublicSuffix;
                    }

                    domain = "";
                }
            }

            CookieFlags flags = parts.Flags() | (domain.Length == 0 ? CookieFlags.HostOnly : 0);
            // the draft's 5.7, steps 13, 20 and 21
            if (flags.HasFlag(CookieFlags.Secure) && !secure)
            {
                return SetCookieAnswer.Insecure;
            }

            if ((Lower(parts.Name).StartsWith("__secure-", StringComparison.Ordinal) && !flags.HasFlag(CookieFlags.Secure))
                || (Lower(parts.Name).StartsWith("__host-", StringComparison.Ordinal) && (!flags.HasFlag(CookieFlags.Secure | CookieFlags.HostOnly) || named != "/")))
            {
                return SetCookieAnswer.Prefix;
            }

            return Insert(new KeptCookie(parts.Name, parts.Value, domain.Length == 0 ? host : domain, path, flags, parts.Lifetime().Expires, now, Second(now)), now, secure);
        }

        /// <summary>5.4's steps 1 and 2: the cookies of a request, in the order they are sent in.</summary>
        /// <param name="uri">The request-uri.</param>
        /// <returns>Their places in <see cref="kept"/>.</returns>
        private List<int> For(string uri)
        {
            (bool secure, string host, string target) = Split(uri);
            string path = target.StartsWith('/') ? PathOf(target) : "/";
            return [.. Enumerable.Range(0, kept.Count)
                .Where(i => (kept[i].Cookie.Flags.HasFlag(CookieFlags.HostOnly) ? kept[i].Cookie.Domain == host : DomainMatch(host, kept[i].Cookie.Domain))
                    && PathMatch(path, kept[i].Cookie.Path) && (secure || !kept[i].Cookie.Flags.HasFlag(CookieFlags.Secure)))
                .OrderByDescending(i => kept[i].Cookie.Path.Length).ThenBy(i => kept[i].Cookie.Created).ThenBy(i => kept[i].Order)];
        }

        /// <summary>5.4: the cookie-string.</summary>
        /// <param name="uri">The request-uri.</param>
        /// <param name="now">The time.</param>
        /// <returns>The string; empty: there is none.</returns>
        public string Write(string uri, long now = 0)
        {
            EvictExpired(now);
            List<int> sent = For(uri);
            foreach (int i in sent)
            {
                kept[i] = (kept[i].Cookie with { Accessed = Second(now) }, kept[i].Order);      // step 3
            }

            return string.Join("; ", sent.Select(i => $"{kept[i].Cookie.Name}={kept[i].Cookie.Value}"));
        }

        /// <summary>What is kept, as httpasm_cookies_list has it.</summary>
        /// <param name="uri">The request whose cookies are asked for; null: all of them, the oldest first.</param>
        /// <param name="now">The time.</param>
        /// <returns>The cookies.</returns>
        public List<KeptCookie> List(string? uri = null, long now = 0)
        {
            EvictExpired(now);
            return uri is null ? [.. kept.OrderBy(k => k.Cookie.Created).ThenBy(k => k.Order).Select(k => k.Cookie)] : [.. For(uri).Select(i => kept[i].Cookie)];
        }

        /// <summary>httpasm_cookies_set for a cookie it takes: what a program gives is put into the store's form, and in.</summary>
        /// <param name="cookie">The cookie.</param>
        /// <param name="now">The time.</param>
        /// <returns>What became of it.</returns>
        public SetCookieAnswer Set(KeptCookie cookie, long now = 0)
        {
            string domain = Lower(cookie.Domain.StartsWith('.') ? cookie.Domain[1..] : cookie.Domain), path = cookie.Path.Length == 0 ? "/" : cookie.Path;
            if (cookie.Name.Length + cookie.Value.Length > maxOctets || path.Length > maxOctets)
            {
                return SetCookieAnswer.TooLong;
            }

            return Insert(cookie with
            {
                Domain = domain,
                Path = path,
                Flags = cookie.Flags | (domain[..^1].Contains('.') ? 0 : CookieFlags.HostOnly),
                Expires = cookie.Flags.HasFlag(CookieFlags.Persistent) ? cookie.Expires : NativeCookie.Never,
                Created = cookie.Created == 0 ? now : cookie.Created,
                Accessed = Second(cookie.Accessed == 0 ? now : cookie.Accessed),
            }, now, true);
        }

        /// <summary>httpasm_cookies_remove.</summary>
        /// <param name="name">The name.</param>
        /// <param name="domain">The domain.</param>
        /// <param name="path">The path; empty: "/".</param>
        /// <returns>Whether there was one.</returns>
        public bool Remove(string name, string domain, string path = "") =>
            kept.RemoveAll(k => (k.Cookie.Name, k.Cookie.Domain, k.Cookie.Path) == (name, Lower(domain.StartsWith('.') ? domain[1..] : domain), path.Length == 0 ? "/" : path)) > 0;

        /// <summary>httpasm_cookies_clear.</summary>
        /// <param name="flags">0 all, 1 those without a lifetime.</param>
        /// <returns>How many went.</returns>
        public int Clear(uint flags = 0) => kept.RemoveAll(k => flags == 0 || !k.Cookie.Flags.HasFlag(CookieFlags.Persistent));
    }
}
