using System.Buffers;
using System.Collections;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;
using HttpAsm.Net.Http.Interop;
using HttpAsm.Net.Http.Stages;

namespace HttpAsm.Net.Http;

/// <summary>
/// The cookies a handler keeps, by RFC 6265, in HttpAsm's own store: what <see cref="HttpAsmClientOptions.Cookies"/> holds. The handler puts there
/// what every answer sets, a redirect's and a 401's too, and sends with each request what is for it. A program that keeps a reference reads a session's cookie there, sets one of
/// its own, clears them, saves and loads them - at any moment and from any thread, whatever the handler does meanwhile. One store may serve several handlers at once.
/// </summary>
/// <example>
/// <code>
/// var cookies = new HttpAsmCookies();
/// using var client = new HttpClient(new HttpAsmHandler(new HttpAsmClientOptions { Cookies = cookies }));
///
/// string? session = cookies["https://shop.example/", "sid"];                                   // what a request there would send
/// cookies.Add(new HttpAsmCookie("lang", "en", "shop.example") { Secure = true });              // one of the program's own
///
/// string saved = JsonSerializer.Serialize(cookies);                                            // sessions in the clear: keep it as you keep a password
/// HttpAsmCookies loaded = [.. JsonSerializer.Deserialize&lt;HttpAsmCookie[]&gt;(saved)!];
/// </code>
/// </example>
/// <remarks>
/// <para>
/// Footgun: whoever has a store's cookies is whoever they log in. What a program saves holds them in the clear, so it belongs where its passwords are; and one store sends one set of cookies whoever
/// asks, so a server that works for many users needs a store for each, or none.
/// </para>
/// <para>
/// Everything told is a copy: a list, an enumeration and a <see cref="HttpAsmCookie"/> stay as they were while the store goes on changing. That is also why this is no
/// <see cref="ICollection{T}"/>, though it has its members: whoever takes one asks for its count and then for its elements, between which another thread may have added some.
/// </para>
/// <para>
/// There is nothing to dispose: a store holds memory of the library's, some 8 KiB and its cookies, from its first cookie until neither a program nor a handler holds it.
/// </para>
/// <para>
/// .NET's <see cref="System.Net.CookieContainer"/> is not taken in its place: on .NET 10 it kept 20 of 50 cookies one site set, where RFC 6265 6.1
/// asks for 50 or more, and let an answer over http replace a Secure cookie.
/// </para>
/// </remarks>
[DebuggerDisplay("Count = {Count}")]
public sealed class HttpAsmCookies : IEnumerable<HttpAsmCookie>
{
    /// <summary>The longest host a store takes, in octets: no name in DNS is longer, so nobody has cookies for one that is.</summary>
    private const int HostMost = 255;

    /// <summary>The library's own bound of <see cref="MaxCookieSize"/> (httpasm_cookies_options.max_octets).</summary>
    private const int SizeMost = 65_536;

    /// <summary>EINVAL and ENOMEM, as the library answers them.</summary>
    private const int Einval = -22, Enomem = -12;

    /// <summary>What no part of a cookie may hold: control characters, which no field takes.</summary>
    private static readonly char[] s_controls = [.. Enumerable.Range(0, 0x20).Where(c => c != '\t').Select(c => (char)c), '\x7F'];

    /// <summary>What no path may hold. It may hold a ";": a request's can ("/app;v=1/login"), and a cookie that came without a Path is for what lies beside that request.</summary>
    private static readonly SearchValues<char> s_neverInAPath = SearchValues.Create(s_controls);

    /// <summary>What no name and no value may hold: it would end the cookie, or the field.</summary>
    private static readonly SearchValues<char> s_never = SearchValues.Create([.. s_controls, ';']);

    /// <summary>The library's store; null until the first cookie, and never null again.</summary>
    private Store? _store;

    /// <summary>An empty store with these limits (<c>new HttpAsmCookies { Capacity = 10_000 }</c>). Nothing of the library is touched until a first cookie comes, so one is made on any
    /// platform.</summary>
    public HttpAsmCookies()
    {
    }

    /// <summary>As many cookies are kept in all; past it the one goes that was not used for longest. 3,000 by default, the least RFC 6265 6.1 asks of a client.</summary>
    /// <exception cref="ArgumentOutOfRangeException">Set below 1.</exception>
    public int Capacity
    {
        get => _capacity;
        init => _capacity = value >= 1 ? value : throw new ArgumentOutOfRangeException(nameof(value), value, "at least 1; a handler without cookies has HttpAsmClientOptions.Cookies = null");
    }

    /// <summary>3,000: RFC 6265 6.1's own number.</summary>
    private readonly int _capacity = 3000;

    /// <summary>As many are kept of those that name one <see cref="HttpAsmCookie.Domain"/>; past it the one of them goes that was not used for longest. 180 by default, the browsers' number.</summary>
    /// <remarks>Without it one server's cookies could push out every other's. Footgun: browsers count a whole site's, by a list of public suffixes. Here a domain and each name below it are counted apart, so a server with many names,
    /// <c>a.b.c.example</c> and the domains above it, still can, as with .NET's CookieContainer. A program that keeps sessions and asks strangers' servers too uses two stores.</remarks>
    /// <exception cref="ArgumentOutOfRangeException">Set below 1.</exception>
    public int PerDomainCapacity
    {
        get => _perDomainCapacity;
        init => _perDomainCapacity = value >= 1 ? value : throw new ArgumentOutOfRangeException(nameof(value), value, "at least 1");
    }

    /// <summary>180: what browsers keep (RFC 6265 6.1 asks for 50 at least).</summary>
    private readonly int _perDomainCapacity = 180;

    /// <summary>A cookie's name and value may have as many octets together, and its path as many; a longer one is not kept. 4,096 by default, RFC 6265 6.1's number; 65,536 at most.</summary>
    /// <remarks>Footgun of a larger one: the cookies go out in one field, and most servers refuse a request whose fields pass 8 or 16 KiB.</remarks>
    /// <exception cref="ArgumentOutOfRangeException">Set below 1 or past 65,536.</exception>
    public int MaxCookieSize
    {
        get => _maxCookieSize;
        init => _maxCookieSize = value is >= 1 and <= SizeMost ? value : throw new ArgumentOutOfRangeException(nameof(value), value, "1 to 65,536 octets");
    }

    /// <summary>4,096: RFC 6265 6.1's own number.</summary>
    private readonly int _maxCookieSize = 4096;

    /// <summary>
    /// Whether everybody can register names under a domain ("co.uk"), so that a cookie for all of it would reach strangers: true refuses the cookie. Null, the default, holds only domains of one
    /// label ("com") for such.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Footgun of the default: a server at a.co.uk can set a cookie that b.co.uk is sent. No list of these suffixes comes with HttpAsm, for it would be old before the program is (the one that
    /// browsers use is at publicsuffix.org); .NET's CookieContainer asks nobody either.
    /// </para>
    /// <para>
    /// Asked about a Set-Cookie's Domain that covers its server's host and has two labels or more: in lower case, an IDN as its A-labels, an absolute name ("co.uk.") without its trailing ".". It is asked on the thread that reads the answer,
    /// which other requests wait for: answer from memory. Where it throws, the cookie is not kept; <see cref="SetCookie(Uri, string)"/> throws the exception on, a handler has nobody to tell.
    /// </para>
    /// </remarks>
    public Func<string, bool>? IsPublicSuffix { get; init; }

    /// <summary>How many cookies are kept now, those that have expired left out.</summary>
    /// <remarks>It is counted at each call, with writers held up meanwhile: nothing to ask in a loop.</remarks>
    public int Count => Volatile.Read(ref _store)?.Count() ?? 0;

    /// <summary>The value of the cookie with this name that a request to a URI would carry; null when it would carry none.</summary>
    /// <param name="uri">The URI of such a request. Its scheme and its path count: a Secure cookie is not told for http, nor one for "/account" at "/".</param>
    /// <param name="name">The cookie's name, its case included.</param>
    /// <returns>The value; of two cookies with this name the first that would go out, the one with the longer path.</returns>
    /// <remarks>Reading alone: two ways to set would be one too many, and this one could not say for which hosts and paths. <see cref="Add"/> sets one.</remarks>
    /// <exception cref="ArgumentNullException">An argument is null.</exception>
    /// <exception cref="ArgumentException"><paramref name="uri"/> is no absolute http, https, ws or wss URI.</exception>
    public string? this[Uri uri, string name]
    {
        get
        {
            ArgumentNullException.ThrowIfNull(name);
            foreach (HttpAsmCookie cookie in GetCookies(uri))
            {
                if (cookie.Name == name)
                {
                    return cookie.Value;
                }
            }

            return null;
        }
    }

    /// <inheritdoc cref="this[Uri, string]"/>
    /// <exception cref="UriFormatException"><paramref name="uri"/> is no absolute URI.</exception>
    public string? this[string uri, string name] => this[Parsed(uri), name];

    /// <summary>The cookies a request to a URI would carry, in the order it would send them: longer paths first, then older ones.</summary>
    /// <param name="uri">The URI of such a request; its scheme and its path count.</param>
    /// <returns>Copies; empty when there are none. None of them counts as used by this.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="uri"/> is null.</exception>
    /// <exception cref="ArgumentException"><paramref name="uri"/> is no absolute http, https, ws or wss URI.</exception>
    public IReadOnlyList<HttpAsmCookie> GetCookies(Uri uri)
    {
        Judge(uri);
        return Volatile.Read(ref _store)?.List(uri) ?? [];
    }

    /// <inheritdoc cref="GetCookies(Uri)"/>
    /// <exception cref="UriFormatException"><paramref name="uri"/> is no absolute URI.</exception>
    public IReadOnlyList<HttpAsmCookie> GetCookies(string uri) => GetCookies(Parsed(uri));

    /// <summary>The Cookie field that a request to a URI would carry, for a client that is not this library's: a WebSocket's, a tool's.</summary>
    /// <param name="uri">The request's URI.</param>
    /// <returns>"sid=abc; lang=en"; empty when it would carry none, and then it has no Cookie field at all.</returns>
    /// <remarks>Unlike <see cref="GetCookies(Uri)"/> it counts as sending them, so a store that is full keeps them longer than those nobody asked for.</remarks>
    /// <exception cref="ArgumentNullException"><paramref name="uri"/> is null.</exception>
    /// <exception cref="ArgumentException"><paramref name="uri"/> is no absolute http, https, ws or wss URI.</exception>
    public string GetCookieHeader(Uri uri)
    {
        Judge(uri);
        if (IsEmpty)
        {
            return "";
        }

        byte[] target = Encoding.Latin1.GetBytes(uri.PathAndQuery);
        int size = 1024;
        while (true)
        {
            byte[] room = ArrayPool<byte>.Shared.Rent(size);
            try
            {
                int length = Write(uri, target, room);
                if (length <= room.Length)
                {
                    return Encoding.Latin1.GetString(room, 0, length);
                }

                size = length;                                          // (or more by now: another thread may add one)
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(room, clearArray: true);  // a session's secret is not for the pool's next user
            }
        }
    }

    /// <inheritdoc cref="GetCookieHeader(Uri)"/>
    /// <exception cref="UriFormatException"><paramref name="uri"/> is no absolute URI.</exception>
    public string GetCookieHeader(string uri) => GetCookieHeader(Parsed(uri));

    /// <summary>
    /// Keeps a cookie of the program's own. It takes the place of the one with its name, its domain and its path - and that one's place in the order they go out in -, or a place of its own;
    /// a full store lets the one go that was not used for longest.
    /// </summary>
    /// <param name="cookie">The cookie; copied. One whose <see cref="HttpAsmCookie.Expires"/> has passed is not kept, and the one with its name, domain and path goes: so a file saved long
    /// ago loads without a word about what is over meanwhile.</param>
    /// <remarks>The rules for servers do not speak of it: it may be Secure, for any domain, and have a "__Host-" name. What it must be is a cookie that goes out in a field and comes back the
    /// same.</remarks>
    /// <exception cref="ArgumentNullException"><paramref name="cookie"/> is null.</exception>
    /// <exception cref="CookieException">It cannot be kept, and nothing was changed. The message names the property, the rule and what to do; never the value.</exception>
    /// <exception cref="PlatformNotSupportedException">Not Linux x64.</exception>
    /// <exception cref="InvalidOperationException">The loaded libhttpasm.so is not the one this assembly was built for.</exception>
    /// <exception cref="OutOfMemoryException">There is no memory for it.</exception>
    public void Add(HttpAsmCookie cookie)
    {
        ArgumentNullException.ThrowIfNull(cookie);
        string domain = HostText(cookie) ?? throw new CookieException(WhyNoDomain(cookie.Domain));
        if (WhyNoOctets(cookie) is { } why)
        {
            throw new CookieException(why);
        }

        switch (Made().Set(cookie, domain))
        {
            case SetCookieAnswer.Kept:
            case SetCookieAnswer.Expired:
                return;

            case SetCookieAnswer.TooLong:
                throw new CookieException(TooLong(cookie.Name));

            case (SetCookieAnswer)Enomem:
                throw new OutOfMemoryException($"There is no memory for cookie '{cookie.Name}'.");

            default:
                // The library judged it (httpasm_cookies_set); which rule it was is looked up here, where somebody waits for a sentence.
                throw new CookieException(WhyInvalid(cookie));
        }
    }

    /// <summary>
    /// Takes a Set-Cookie value as if a server's answer had brought it, by all the rules for servers: for an answer that came some other way than through a handler, and to learn why a server's cookie is not
    /// kept.
    /// </summary>
    /// <param name="uri">The URI of the request that was answered: whose cookie it is, and whether it came over https.</param>
    /// <param name="setCookie">One field's value: "sid=abc; Path=/; Secure". One cookie, however many commas are in it.</param>
    /// <remarks>One that has expired is no error: it takes the one with its name, domain and path away, which is how a server deletes a cookie. (A handler, which has nobody to tell, passes over what this
    /// throws for.)</remarks>
    /// <exception cref="ArgumentNullException">An argument is null.</exception>
    /// <exception cref="ArgumentException"><paramref name="uri"/> is no absolute http, https, ws or wss URI.</exception>
    /// <exception cref="CookieException">The cookie is refused, and nothing was changed. The message names the rule and what to do; never the value.</exception>
    /// <exception cref="PlatformNotSupportedException">Not Linux x64.</exception>
    /// <exception cref="InvalidOperationException">The loaded libhttpasm.so is not the one this assembly was built for.</exception>
    /// <exception cref="OutOfMemoryException">There is no memory for it.</exception>
    public void SetCookie(Uri uri, string setCookie)
    {
        Judge(uri);
        ArgumentNullException.ThrowIfNull(setCookie);
        if (Past(setCookie) is { } past)
        {
            throw new CookieException($"The Set-Cookie value holds {past}: a header field's character is one octet. {Encode}");
        }

        SetCookieAnswer answer = Made().Receive(uri, setCookie, out Exception? asked);
        if (asked is not null)
        {
            // The program's own function failed on the program's own call: its exception, from where it was thrown.
            System.Runtime.ExceptionServices.ExceptionDispatchInfo.Throw(asked);
        }

        if (answer is SetCookieAnswer.Kept or SetCookieAnswer.Expired)
        {
            return;
        }

        // (named without its value; a name with a control character in it is not shown either: a line of a log would end there)
        int end = setCookie.AsSpan().IndexOfAny('=', ';');
        string name = end > 0 ? setCookie[..end].Trim() : "";
        string host = HttpConnectionHandler.HostOf(uri);
        throw answer switch
        {
            SetCookieAnswer.Malformed => new CookieException("The Set-Cookie value begins with no name=value: a cookie needs a name and a \"=\" before the first \";\"."),
            SetCookieAnswer.Control => new CookieException($"The Set-Cookie value holds a control character, which no Cookie field can carry back. {Encode}"),
            SetCookieAnswer.TooLong => new CookieException(TooLong(name)),
            SetCookieAnswer.Domain => new CookieException($"The Domain of cookie '{name}' does not cover '{host}': a server sets cookies for its own host and for the domains above it, an address for itself alone."),
            SetCookieAnswer.PublicSuffix => new CookieException($"The Domain of cookie '{name}' is one that everybody can register names under{(IsPublicSuffix is null ? ": a single label" : " (a single label, or IsPublicSuffix said so)")}; without a Domain it is for '{host}' alone."),
            SetCookieAnswer.Insecure => new CookieException($"Cookie '{name}' is Secure, and '{uri.Scheme}' is not: anybody on the way could have set it. Take it from https, or put a cookie of the program's own there with Add."),
            SetCookieAnswer.Prefix => new CookieException($"Cookie '{name}' is not what its name promises: \"__Secure-\" is for a Secure cookie, \"__Host-\" for a Secure one with Path=/ and no Domain."),
            SetCookieAnswer.Shadows => new CookieException($"Cookie '{name}' came over '{uri.Scheme}', and a Secure one of that name is kept, whose place it would take: take it from https, or remove that one first."),
            SetCookieAnswer.Full => new CookieException($"Cookie '{name}' came over '{uri.Scheme}', and only a Secure one could make room for it: raise PerDomainCapacity ({_perDomainCapacity}) or Capacity ({_capacity})."),
            (SetCookieAnswer)Einval => new CookieException($"'{host}' is longer than any host name ({HostMost} octets): nobody has cookies for it."),
            _ => new OutOfMemoryException($"There is no memory for cookie '{name}'."),
        };
    }

    /// <inheritdoc cref="SetCookie(Uri, string)"/>
    /// <exception cref="UriFormatException"><paramref name="uri"/> is no absolute URI.</exception>
    public void SetCookie(string uri, string setCookie) => SetCookie(Parsed(uri), setCookie);

    /// <summary>Takes the cookie with this one's name, domain and path away: <c>foreach (var c in cookies.GetCookies(uri)) cookies.Remove(c);</c> logs out of a site.</summary>
    /// <param name="cookie">What names it; its value and all the rest are not looked at.</param>
    /// <returns>Whether there was one.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="cookie"/> is null.</exception>
    public bool Remove(HttpAsmCookie cookie)
    {
        ArgumentNullException.ThrowIfNull(cookie);
        HttpAsmCookie named = cookie with { Value = "" };               // (whatever it is, it keeps nothing here)
        // (and what no cookie can be named is not there)
        return Volatile.Read(ref _store) is { } store && HostText(named) is { } domain && WhyNoOctets(named) is null && store.Remove(named, domain);
    }

    /// <summary>Takes every cookie away: whoever was logged in anywhere is not any more. A request on its way has its cookies already, and its answer may bring new ones.</summary>
    public void Clear() => Volatile.Read(ref _store)?.Clear(0);

    /// <summary>Takes the cookies without an <see cref="HttpAsmCookie.Expires"/> away, as a browser does that closes: a program says itself when its session ends, for a store cannot know.</summary>
    public void ClearSession() => Volatile.Read(ref _store)?.Clear(Native.CookiesSession);

    /// <summary>All cookies as they are now, the oldest first: a copy, so the store may change while it is walked, by the loop itself too.</summary>
    /// <returns>The copy's enumerator.</returns>
    public IEnumerator<HttpAsmCookie> GetEnumerator() => ((IEnumerable<HttpAsmCookie>)(Volatile.Read(ref _store)?.List(null) ?? [])).GetEnumerator();

    /// <inheritdoc cref="GetEnumerator"/>
    IEnumerator IEnumerable.GetEnumerator() => GetEnumerator();

    /// <summary>Whether no request can have cookies from here: one load, so what a request pays that needs none. (False while the only ones left have expired.)</summary>
    internal bool IsEmpty => Volatile.Read(ref _store) is not { } store || store.HasNone;

    /// <summary>The Cookie value of a request, straight into the buffer that its head is built in.</summary>
    /// <param name="uri">The request's URI: never its own Host header, as in .NET's handler.</param>
    /// <param name="target">Its target's octets, which the caller has already.</param>
    /// <param name="room">Receives the value.</param>
    /// <returns>Its octets; 0: no cookie is for it. More than <paramref name="room"/> holds: nothing in it means anything, and it is asked again with so much room.</returns>
    internal int Write(Uri uri, ReadOnlySpan<byte> target, Span<byte> room) => Volatile.Read(ref _store)?.Write(uri, target, room) ?? 0;

    /// <summary>
    /// Takes the Set-Cookie fields of an answer, before anybody sees it: the program's next request, or the redirect's next hop, needs what they say.
    /// </summary>
    /// <param name="uri">The URI of the request that was answered.</param>
    /// <param name="fields">The answer's fields, the engine's own octets.</param>
    /// <param name="count">How many they are.</param>
    /// <remarks>Never throws, for it runs on the engine's thread with a connection in its hand: what is refused, what there is no memory for and what <see cref="IsPublicSuffix"/> threw at is a
    /// cookie that is not kept.</remarks>
    internal unsafe void Receive(Uri uri, HttpAsmField* fields, int count)
    {
        if ((Volatile.Read(ref _store) ?? Make(out _)) is not { } store)
        {
            return;
        }

        string host = HttpConnectionHandler.HostOf(uri);
        byte[] target = Encoding.Latin1.GetBytes(uri.PathAndQuery);
        long now = Now;
        for (int i = 0; i < count; i++)
        {
            if (fields[i].Id == Native.FieldSetCookie)
            {
                store.Receive(host, target, IsSecure(uri), now, fields[i].Value, fields[i].ValueLength, out _);
            }
        }
    }

    /// <summary>The clock of every call: milliseconds since 1970.</summary>
    private static long Now => DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();

    /// <summary>What to do with a character that a cookie cannot have, as the end of a sentence about it.</summary>
    private const string Encode = "Encode it, for example with Uri.EscapeDataString.";

    /// <summary>Whether a request to a URI goes over TLS.</summary>
    /// <param name="uri">The URI, judged.</param>
    /// <returns>True for https and wss.</returns>
    private static bool IsSecure(Uri uri) => uri.Scheme == Uri.UriSchemeHttps || uri.Scheme == Uri.UriSchemeWss;

    /// <summary>A caller's text as a URI.</summary>
    /// <param name="uri">The text.</param>
    /// <returns>The URI, absolute.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="uri"/> is null.</exception>
    /// <exception cref="UriFormatException">It is no absolute URI.</exception>
    private static Uri Parsed(string uri)
    {
        ArgumentNullException.ThrowIfNull(uri);
        return new Uri(uri);
    }

    /// <summary>Refuses a URI that no request with cookies can have.</summary>
    /// <param name="uri">The URI.</param>
    /// <exception cref="ArgumentNullException"><paramref name="uri"/> is null.</exception>
    /// <exception cref="ArgumentException">It is relative, or of another scheme than http, https, ws and wss.</exception>
    private static void Judge(Uri uri)
    {
        ArgumentNullException.ThrowIfNull(uri);
        if (!uri.IsAbsoluteUri || !(uri.Scheme == Uri.UriSchemeHttp || uri.Scheme == Uri.UriSchemeWs || IsSecure(uri)))
        {
            throw new ArgumentException($"'{uri}' is no absolute http, https, ws or wss URI: cookies are for a host, and a scheme says whether Secure ones go there.", nameof(uri));
        }
    }

    /// <summary>A cookie's Domain in the form that a request's host has (<see cref="HttpConnectionHandler.HostOf"/>), which is what the store compares: an IDN as its A-labels, an IPv6 address in its
    /// brackets, an IPv4 one as four numbers. (The letters' case is the store's to pass over.) One that no request's host can be would be kept and never sent, without a word to whoever gave it.</summary>
    /// <param name="cookie">The cookie.</param>
    /// <returns>The host; null when no request's host can be it (<see cref="WhyNoDomain"/>).</returns>
    private static string? HostText(HttpAsmCookie cookie)
    {
        string domain = cookie.Domain;
        if (domain is null or "" or { Length: > HostMost } || domain[0] == '.')
        {
            return null;
        }

        // Which hosts a request can have Uri says, so it is asked about every Domain, a plain name too: "127.1" and "0x7F000001" are 127.0.0.1 to it, and so to every request; "a..b" and "a.b._c" are none. But it reads
        // more than a host: a port, a path, a user. (Of the five characters below it refuses the backslash by itself, today.)
        string literal = domain.Contains(':', StringComparison.Ordinal) && domain[0] != '[' ? $"[{domain}]" : domain;
        return !literal.AsSpan().ContainsAny("/\\?#@") && (literal[0] != '[' || literal[^1] == ']') && Uri.TryCreate($"http://{literal}/", UriKind.Absolute, out Uri? uri)
               && HttpConnectionHandler.HostOrNull(uri) is { Length: <= HostMost } host
            ? host
            : null;
    }

    /// <summary>The sentence for a Domain that <see cref="HostText"/> refused.</summary>
    /// <param name="domain">The Domain.</param>
    /// <returns>The rule and what to do.</returns>
    private static string WhyNoDomain(string? domain) => domain switch
    {
        null or "" => "The cookie has no Domain: give the host it is for (\"shop.example\").",
        ['.', ..] => "The cookie's Domain begins with a \".\": leave it out. What makes a cookie go to the hosts below its Domain too is HostOnly = false.",
        { Length: > HostMost } => $"The cookie's Domain is longer than any host name ({HostMost} octets): nobody has cookies for it.",
        _ => "The cookie's Domain is no host: give a name or an address alone (\"shop.example\", \"::1\"), without scheme, port or path. Cookies are for a host whatever its port; Path says for which paths, Secure that it is https alone.",
    };

    /// <summary>Why the texts of a cookie are none of a header field's: a part is missing, or holds a character that is no octet.</summary>
    /// <param name="cookie">The cookie.</param>
    /// <returns>The sentence; null when they are.</returns>
    private static string? WhyNoOctets(HttpAsmCookie cookie)
    {
        foreach ((string what, string? text) in ((string, string?)[])[("Name", cookie.Name), ("Value", cookie.Value), ("Path", cookie.Path)])
        {
            if (text is null)
            {
                return $"The cookie's {what} is null{(what == "Value" ? ": give \"\" for an empty one." : ".")}";
            }

            if (Past(text) is { } past)
            {
                return $"The cookie's {what} holds {past}: a header field's character is one octet. {Encode}";
            }
        }

        return null;
    }

    /// <summary>The first character of a text that no octet is.</summary>
    /// <param name="text">The text.</param>
    /// <returns>"U+20AC at index 3"; null when each is one.</returns>
    private static string? Past(string text)
    {
        int at = text.AsSpan().IndexOfAnyExceptInRange('\0', '\xFF');
        return at < 0 ? null : string.Create(CultureInfo.InvariantCulture, $"U+{(int)text[at]:X4} at index {at}");
    }

    /// <summary>The sentence for a cookie that <see cref="MaxCookieSize"/> is too small for.</summary>
    /// <param name="name">Its name.</param>
    /// <returns>The rule and what to do.</returns>
    private string TooLong(string name) =>
        $"Cookie '{name}' is longer than this store keeps: its name and value together, and its path, may have {_maxCookieSize} octets each. new HttpAsmCookies {{ MaxCookieSize = ... }} keeps longer ones, 65,536 at most.";

    /// <summary>The sentence for a cookie that httpasm_cookies_set refused: which of its rules it was.</summary>
    /// <param name="cookie">The cookie, its Domain and its octets judged already.</param>
    /// <returns>The property, the rule and what to do.</returns>
    private static string WhyInvalid(HttpAsmCookie cookie)
    {
        if (cookie.Name.Length == 0)
        {
            return "The cookie has no Name.";
        }

        foreach ((string what, string text) in ((string, string)[])[("Name", cookie.Name), ("Value", cookie.Value), ("Path", cookie.Path)])
        {
            int at = text.AsSpan().IndexOfAny(what == "Path" ? s_neverInAPath : s_never);
            if (at >= 0)
            {
                return string.Create(CultureInfo.InvariantCulture, $"The cookie's {what} holds U+{(int)text[at]:X4} at index {at}, where a Cookie field would end the cookie or itself. {Encode}");
            }

            if (text.Length > 0 && (text[0] is ' ' or '\t' || text[^1] is ' ' or '\t'))
            {
                return $"The cookie's {what} begins or ends with white space, which whoever reads it cuts off. {Encode}";
            }
        }

        if (cookie.Name.Contains('=', StringComparison.Ordinal))
        {
            return $"The cookie's Name '{cookie.Name}' holds a \"=\": whoever reads it takes what follows for the value. {Encode}";
        }

        return cookie.Path.StartsWith('/')
            ? $"Cookie '{cookie.Name}' could not go out in a field and come back the same."                          // (nothing is known that comes here: the rules above are the library's)
            : $"The Path of cookie '{cookie.Name}' is '{cookie.Path}': a path begins with \"/\", and \"/\" is every one.";
    }

    /// <summary>The store, made where there is none yet.</summary>
    /// <returns>The store.</returns>
    /// <exception cref="PlatformNotSupportedException">Not Linux x64.</exception>
    /// <exception cref="InvalidOperationException">The library is not the one this assembly mirrors, or the system gave it no random octets.</exception>
    /// <exception cref="OutOfMemoryException">There is no memory for one.</exception>
    private Store Made()
    {
        if (Volatile.Read(ref _store) is { } store)
        {
            return store;
        }

        if (!Native.IsSupported)
        {
            throw new PlatformNotSupportedException(
                "HttpAsm's cookies are kept on Linux x64 only (libhttpasm.so); " + Native.Elsewhere("use SocketsHttpHandler and its CookieContainer here", "use new HttpClient() here, for which the browser keeps the cookies"));
        }

        Native.CheckLayouts();                                          // (a store may be used without any handler)
        return Make(out int error) ?? throw (error == Enomem ? new OutOfMemoryException("There is no memory for a cookie store.") : new InvalidOperationException($"libhttpasm.so made no cookie store: {Internal.Errors.Describe(error)}."));
    }

    /// <summary>Makes the store; of two threads that do so at once, both get the one that was there first.</summary>
    /// <param name="error">0, or the library's errno.</param>
    /// <returns>The store; null when there is none.</returns>
    private Store? Make(out int error)
    {
        var made = new Store(this, out error);
        if (error != 0)
        {
            return null;
        }

        Store? first = Interlocked.CompareExchange(ref _store, made, null);
        if (first is null)
        {
            return made;
        }

        made.Free();                                                    // (nobody has seen it)
        return first;
    }

    /// <summary>
    /// The library's store, and the only place that calls it. It is freed when nobody holds this object any more: neither the <see cref="HttpAsmCookies"/> it belongs to, nor a call that is running
    /// on it.
    /// </summary>
    /// <remarks>
    /// So every method keeps this object alive until its native call has returned (<see cref="GC.KeepAlive"/>): without that the collector could free the store under the call, once the last use of
    /// <c>this</c> is the handle's reading. That is all the counting there is - a <see cref="SafeHandle"/>'s two interlocked instructions a call would be the only thing that threads sending
    /// requests write to in common.
    /// </remarks>
    private sealed unsafe class Store
    {
        /// <summary>What <see cref="AskPublicSuffix"/> caught, for the call on this thread that asked: the library's frame between the two lets no exception through.</summary>
        [ThreadStatic]
        private static Exception? t_asked;

        /// <summary>The store; 0 where it could not be made, or was freed.</summary>
        private nint _cookies;

        /// <summary>Whom the library's question goes to: this object, weakly - the handle is freed by its finalizer, and a strong one would keep that from ever coming. Not made without a
        /// question.</summary>
        private GCHandle _self;

        /// <summary>The program's question; null: none.</summary>
        private readonly Func<string, bool>? _isPublicSuffix;

        /// <summary>Makes it.</summary>
        /// <param name="settings">The limits and the question.</param>
        /// <param name="error">0, or the errno of why there is none.</param>
        internal Store(HttpAsmCookies settings, out int error)
        {
            var options = new HttpAsmCookiesOptions
            {
                MaxCookies = (uint)settings._capacity,
                MaxPerDomain = (uint)settings._perDomainCapacity,
                MaxOctets = (uint)settings._maxCookieSize,
            };
            if (settings.IsPublicSuffix is { } isPublicSuffix)
            {
                _isPublicSuffix = isPublicSuffix;
                _self = GCHandle.Alloc(this, GCHandleType.Weak);
                options.PublicSuffix = &AskPublicSuffix;
                options.Context = GCHandle.ToIntPtr(_self);
            }

            int failure = 0;
            _cookies = Native.CookiesCreate(&options, &failure);
            error = _cookies == 0 ? failure : 0;
        }

        /// <summary>Nobody holds it, so no call is running: its cookies go.</summary>
        ~Store() => Free();

        /// <summary>Frees it: the finalizer's work, and that of whoever made a store that nobody has seen. Not beside a call.</summary>
        internal void Free()
        {
            GC.SuppressFinalize(this);
            if (_cookies != 0)
            {
                Native.CookiesDestroy(_cookies);
                _cookies = 0;
            }

            if (_self.IsAllocated)
            {
                _self.Free();
            }
        }

        /// <summary>Whether it keeps no cookie: one load.</summary>
        internal bool HasNone
        {
            get
            {
                bool none = Native.CookiesCount(_cookies) == 0;
                GC.KeepAlive(this);
                return none;
            }
        }

        /// <summary>How many it keeps, once those that are over have gone.</summary>
        /// <returns>Their number.</returns>
        internal int Count()
        {
            var all = new HttpAsmCookieRequest { Now = Now };
            uint count;
            _ = Native.CookiesList(_cookies, &all, null, 0, &count);    // (no room: counted, not copied)
            GC.KeepAlive(this);
            return (int)count;
        }

        /// <summary><see cref="HttpAsmCookies.Write"/>.</summary>
        /// <param name="uri">The request's URI.</param>
        /// <param name="target">Its target's octets.</param>
        /// <param name="room">Receives the value.</param>
        /// <returns>Its octets.</returns>
        internal int Write(Uri uri, ReadOnlySpan<byte> target, Span<byte> room)
        {
            byte* host = stackalloc byte[HostMost];
            fixed (byte* path = target)
            fixed (byte* output = room)
            {
                HttpAsmCookieRequest to = Request(HttpConnectionHandler.HostOf(uri), host, path, target.Length, IsSecure(uri), Now);
                long length = to.HostLength == 0 ? 0 : Native.CookiesWrite(_cookies, &to, output, (nuint)room.Length);  // (no host that a cookie could be for: the library would say 0 too)
                GC.KeepAlive(this);
                return checked((int)length);
            }
        }

        /// <summary>A Set-Cookie value that a program gives.</summary>
        /// <param name="uri">The request's URI.</param>
        /// <param name="value">The value, each character an octet.</param>
        /// <param name="asked">What the program's question about public suffixes threw, or null.</param>
        /// <returns>What became of it.</returns>
        internal SetCookieAnswer Receive(Uri uri, string value, out Exception? asked)
        {
            byte[] octets = Encoding.Latin1.GetBytes(value);
            try
            {
                fixed (byte* text = octets)
                {
                    return Receive(HttpConnectionHandler.HostOf(uri), Encoding.Latin1.GetBytes(uri.PathAndQuery), IsSecure(uri), Now, text, (uint)octets.Length, out asked);
                }
            }
            finally
            {
                Array.Clear(octets);
            }
        }

        /// <summary>One Set-Cookie value.</summary>
        /// <param name="from">The host of the request that was answered.</param>
        /// <param name="target">Its target's octets.</param>
        /// <param name="secure">Whether it went over TLS.</param>
        /// <param name="now">The time.</param>
        /// <param name="value">The value's octets.</param>
        /// <param name="length">Their number.</param>
        /// <param name="asked">What the program's question about public suffixes threw, or null; the cookie is refused then.</param>
        /// <returns>What became of it; -EINVAL for a host that is longer than any.</returns>
        internal SetCookieAnswer Receive(string from, byte[] target, bool secure, long now, byte* value, uint length, out Exception? asked)
        {
            byte* host = stackalloc byte[HostMost];
            fixed (byte* path = target)
            {
                HttpAsmCookieRequest request = Request(from, host, path, target.Length, secure, now);
                SetCookieAnswer answer = Native.CookiesReceive(_cookies, &request, value, length);
                GC.KeepAlive(this);                                     // (and with it the question, which the library may ask until here)
                (asked, t_asked) = (t_asked, null);
                return answer;
            }
        }

        /// <summary>A cookie of the program's own.</summary>
        /// <param name="cookie">The cookie, each character an octet.</param>
        /// <param name="domain">Its Domain as the store knows hosts.</param>
        /// <returns>What became of it.</returns>
        internal SetCookieAnswer Set(HttpAsmCookie cookie, string domain)
        {
            byte[] texts = Texts(cookie, domain, cookie.Value);
            try
            {
                fixed (byte* at = texts)
                {
                    HttpAsmStoredCookie given = Given(at, cookie, domain, cookie.Value.Length);
                    given.Flags = (cookie.HostOnly ? CookieFlags.HostOnly : 0) | (cookie.Secure ? CookieFlags.Secure : 0) | (cookie.HttpOnly ? CookieFlags.HttpOnly : 0)
                        | (CookieFlags)((uint)cookie.SameSite << 4) & CookieFlags.SameSite;
                    if (cookie.Expires is { } expires)
                    {
                        given.Flags |= CookieFlags.Persistent;
                        given.Expires = expires.ToUnixTimeMilliseconds();
                    }

                    given.Created = cookie.Created?.ToUnixTimeMilliseconds() ?? 0;          // (0: now)
                    given.Accessed = cookie.LastUsed?.ToUnixTimeMilliseconds() ?? 0;
                    SetCookieAnswer answer = Native.CookiesSet(_cookies, &given, Now);
                    GC.KeepAlive(this);
                    return answer;
                }
            }
            finally
            {
                Array.Clear(texts);
            }
        }

        /// <summary>The cookie of a name, a domain and a path goes.</summary>
        /// <param name="cookie">What names it.</param>
        /// <param name="domain">Its Domain as the store knows hosts.</param>
        /// <returns>Whether there was one.</returns>
        internal bool Remove(HttpAsmCookie cookie, string domain)
        {
            fixed (byte* at = Texts(cookie, domain, ""))
            {
                HttpAsmStoredCookie given = Given(at, cookie, domain, 0);
                bool removed = Native.CookiesRemove(_cookies, &given) == 1;
                GC.KeepAlive(this);
                return removed;
            }
        }

        /// <summary>Every cookie goes, or the session's.</summary>
        /// <param name="flags">0, or <see cref="Native.CookiesSession"/>.</param>
        internal void Clear(uint flags)
        {
            _ = Native.CookiesClear(_cookies, flags);
            GC.KeepAlive(this);
        }

        /// <summary>A copy of a request's cookies in the order they would go out in, or of all of them, the oldest first.</summary>
        /// <param name="uri">The request's URI; null: all.</param>
        /// <returns>The copy.</returns>
        internal HttpAsmCookie[] List(Uri? uri)
        {
            byte* host = stackalloc byte[HostMost];
            byte[] target = uri is null ? [] : Encoding.Latin1.GetBytes(uri.PathAndQuery);
            int size = 4096;
            fixed (byte* path = target)
            {
                HttpAsmCookieRequest of = uri is null ? new HttpAsmCookieRequest { Now = Now } : Request(HttpConnectionHandler.HostOf(uri), host, path, target.Length, IsSecure(uri), Now);
                if (uri is not null && of.HostLength == 0)
                {
                    return [];                                          // (to the library no host means all cookies)
                }

                while (true)
                {
                    byte[] room = ArrayPool<byte>.Shared.Rent(size);
                    try
                    {
                        fixed (byte* at = room)                         // (an array's first octet is aligned to 8, as the records need it)
                        {
                            uint count;
                            long needed = Native.CookiesList(_cookies, &of, at, (nuint)room.Length, &count);
                            GC.KeepAlive(this);
                            if (needed <= room.Length)
                            {
                                var cookies = new HttpAsmCookie[count];
                                for (int i = 0; i < cookies.Length; i++)
                                {
                                    cookies[i] = Told(((HttpAsmStoredCookie*)at)[i]);
                                }

                                return cookies;
                            }

                            size = checked((int)(needed + (needed >> 3)));                  // (an eighth more: other threads may be adding)
                        }
                    }
                    finally
                    {
                        ArrayPool<byte>.Shared.Return(room, clearArray: true);              // sessions' secrets are not for the pool's next user
                    }
                }
            }
        }

        /// <summary>httpasm_public_suffix_fn: the program's question, asked by the library on the thread that receives a cookie.</summary>
        /// <param name="context"><see cref="_self"/>.</param>
        /// <param name="domain">The domain's octets.</param>
        /// <param name="length">Their number.</param>
        /// <returns>1 where everybody can register names under it, or nobody can say; else 0.</returns>
        [UnmanagedCallersOnly]
        private static int AskPublicSuffix(nint context, byte* domain, nuint length)
        {
            try
            {
                return ((Store)GCHandle.FromIntPtr(context).Target!)._isPublicSuffix!(Encoding.Latin1.GetString(domain, (int)length)) ? 1 : 0;
            }
            catch (Exception e)
            {
                t_asked = e;
                return 1;                                               // a cookie for more hosts than one, of which nobody knows whose they are: not kept
            }
        }

        /// <summary>A request as the library asks for one.</summary>
        /// <param name="host">The URI's host as it is sent.</param>
        /// <param name="room">Room for it, <see cref="HostMost"/> octets that stay where they are.</param>
        /// <param name="target">The target, pinned.</param>
        /// <param name="targetLength">Its octets.</param>
        /// <param name="secure">Whether it goes over TLS.</param>
        /// <param name="now">The time.</param>
        /// <returns>The structure; with a host of no octets for one that is longer than any.</returns>
        private static HttpAsmCookieRequest Request(string host, byte* room, byte* target, int targetLength, bool secure, long now) => new()
        {
            Host = room,
            HostLength = host.Length <= HostMost ? (uint)Encoding.ASCII.GetBytes(host, new Span<byte>(room, HostMost)) : 0,
            Target = target,
            TargetLength = (uint)targetLength,
            Now = now,
            Flags = secure ? CookieFlags.Secure : 0,
        };

        /// <summary>A cookie's texts one behind another: its name, a value, its domain, its path. (One octet at least, for <c>fixed</c> gives an empty array no address.)</summary>
        /// <param name="cookie">The cookie.</param>
        /// <param name="domain">Its Domain as the store knows hosts.</param>
        /// <param name="value">The value.</param>
        /// <returns>The octets.</returns>
        private static byte[] Texts(HttpAsmCookie cookie, string domain, string value)
        {
            byte[] texts = new byte[cookie.Name.Length + value.Length + domain.Length + cookie.Path.Length + 1];
            int at = Encoding.Latin1.GetBytes(cookie.Name, texts);
            at += Encoding.Latin1.GetBytes(value, texts.AsSpan(at));
            at += Encoding.Latin1.GetBytes(domain, texts.AsSpan(at));
            Encoding.Latin1.GetBytes(cookie.Path, texts.AsSpan(at));
            return texts;
        }

        /// <summary>A cookie as the library takes it, over <see cref="Texts"/>.</summary>
        /// <param name="at">The texts, pinned.</param>
        /// <param name="cookie">The cookie.</param>
        /// <param name="domain">Its Domain as the store knows hosts.</param>
        /// <param name="valueLength">The value's octets.</param>
        /// <returns>The structure, only what names the cookie and its value filled.</returns>
        private static HttpAsmStoredCookie Given(byte* at, HttpAsmCookie cookie, string domain, int valueLength) => new()
        {
            Name = at,
            NameLength = (uint)cookie.Name.Length,
            Value = at + cookie.Name.Length,
            ValueLength = (uint)valueLength,
            Domain = at + cookie.Name.Length + valueLength,
            DomainLength = (uint)domain.Length,
            Path = at + cookie.Name.Length + valueLength + domain.Length,
            PathLength = (uint)cookie.Path.Length,
        };

        /// <summary>A told cookie copied out of the room it lies in.</summary>
        /// <param name="cookie">The cookie.</param>
        /// <returns>The copy.</returns>
        private static HttpAsmCookie Told(in HttpAsmStoredCookie cookie) =>
            new(Text(cookie.Name, cookie.NameLength), Text(cookie.Value, cookie.ValueLength), Text(cookie.Domain, cookie.DomainLength))
            {
                Path = Text(cookie.Path, cookie.PathLength),
                HostOnly = (cookie.Flags & CookieFlags.HostOnly) != 0,
                Secure = (cookie.Flags & CookieFlags.Secure) != 0,
                HttpOnly = (cookie.Flags & CookieFlags.HttpOnly) != 0,
                SameSite = (HttpAsmSameSite)((uint)(cookie.Flags & CookieFlags.SameSite) >> 4),
                Expires = (cookie.Flags & CookieFlags.Persistent) != 0 ? DateTimeOffset.FromUnixTimeMilliseconds(cookie.Expires) : null,
                Created = DateTimeOffset.FromUnixTimeMilliseconds(cookie.Created),
                LastUsed = DateTimeOffset.FromUnixTimeMilliseconds(cookie.Accessed),
            };

        /// <summary>Octets as a text, one character each.</summary>
        /// <param name="text">The octets.</param>
        /// <param name="length">Their number.</param>
        /// <returns>The text.</returns>
        private static string Text(byte* text, uint length) => Encoding.Latin1.GetString(text, (int)length);
    }
}
