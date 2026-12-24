using System.Runtime.InteropServices;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) libhttpasm.so's calls for cookies (httpasm.h, "Cookies"): RFC 6265's grammar, and the store that threads share.
/// </summary>
internal static unsafe partial class Native
{
    /// <summary>int httpasm_cookie_read(httpasm_cookie *, value, length, now): a Set-Cookie value into its parts (RFC 6265 5.2).</summary>
    /// <param name="cookie">Receives them, pointing into the value; written whole.</param>
    /// <param name="value">The field's value.</param>
    /// <param name="length">Its octets.</param>
    /// <param name="now">When it came, ms since 1970: what Max-Age counts from.</param>
    /// <returns><see cref="SetCookieAnswer.Kept"/>, <see cref="SetCookieAnswer.Malformed"/> or <see cref="SetCookieAnswer.Control"/>.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_cookie_read")]
    internal static partial int CookieRead(NativeCookie* cookie, byte* value, nuint length, long now);

    /// <summary>int httpasm_cookie_date(text, length, int64_t *time): a cookie-date (RFC 6265 5.1.1).</summary>
    /// <param name="text">The date's octets.</param>
    /// <param name="length">Their count.</param>
    /// <param name="time">Receives it, ms since 1970; stays when the text is none.</param>
    /// <returns>0; -1: no date.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_cookie_date")]
    internal static partial int CookieDate(byte* text, nuint length, long* time);

    /// <summary>int httpasm_cookie_domain_match(host, host_length, domain, domain_length): RFC 6265 5.1.3.</summary>
    /// <param name="host">The host's octets.</param>
    /// <param name="hostLength">Their count.</param>
    /// <param name="domain">The cookie's domain.</param>
    /// <param name="domainLength">Its octets.</param>
    /// <returns>1 or 0.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_cookie_domain_match")]
    internal static partial int CookieDomainMatch(byte* host, nuint hostLength, byte* domain, nuint domainLength);

    /// <summary>int httpasm_cookie_path_match(path, path_length, cookie_path, cookie_path_length): RFC 6265 5.1.4.</summary>
    /// <param name="path">The request's path, without its query.</param>
    /// <param name="pathLength">Its octets.</param>
    /// <param name="cookiePath">The cookie's.</param>
    /// <param name="cookiePathLength">Its octets.</param>
    /// <returns>1 or 0.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_cookie_path_match")]
    internal static partial int CookiePathMatch(byte* path, nuint pathLength, byte* cookiePath, nuint cookiePathLength);

    /// <summary>size_t httpasm_cookie_default_path(target, length): RFC 6265 5.1.4's default-path.</summary>
    /// <param name="target">The request's target.</param>
    /// <param name="length">Its octets.</param>
    /// <returns>How many of its first octets are the default-path; 0: "/" is.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_cookie_default_path")]
    internal static partial nuint CookieDefaultPath(byte* target, nuint length);

    /// <summary>httpasm_cookies *httpasm_cookies_create(options, int *error): an empty store.</summary>
    /// <param name="options">Its limits and its public suffixes; null: the defaults.</param>
    /// <param name="error">Receives a negative errno when there is none.</param>
    /// <returns>The store, or 0.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_cookies_create")]
    internal static partial nint CookiesCreate(CookiesOptions* options, int* error);

    /// <summary>void httpasm_cookies_destroy(cookies): the store and all it holds go; no call on it may be running.</summary>
    /// <param name="cookies">The store, or 0.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_cookies_destroy")]
    internal static partial void CookiesDestroy(nint cookies);

    /// <summary>int httpasm_cookies_receive(cookies, from, value, length): one Set-Cookie value of an answer.</summary>
    /// <param name="cookies">The store.</param>
    /// <param name="from">The request it answers.</param>
    /// <param name="value">The value.</param>
    /// <param name="length">Its octets.</param>
    /// <returns>A <see cref="SetCookieAnswer"/>, or a negative errno.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_cookies_receive")]
    internal static partial int CookiesReceive(nint cookies, CookieRequest* from, byte* value, nuint length);

    /// <summary>int64_t httpasm_cookies_write(cookies, to, out, capacity): the Cookie value of a request.</summary>
    /// <param name="cookies">The store.</param>
    /// <param name="to">The request.</param>
    /// <param name="output">Receives the value.</param>
    /// <param name="capacity">Its room.</param>
    /// <returns>The value's octets, whatever the room; 0: no cookie is for it.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_cookies_write")]
    internal static partial long CookiesWrite(nint cookies, CookieRequest* to, byte* output, nuint capacity);

    /// <summary>int httpasm_cookies_set(cookies, cookie, now): a cookie of the program's own.</summary>
    /// <param name="cookies">The store.</param>
    /// <param name="cookie">The cookie; copied.</param>
    /// <param name="now">ms since 1970.</param>
    /// <returns><see cref="SetCookieAnswer.Kept"/>, <see cref="SetCookieAnswer.Expired"/>, <see cref="SetCookieAnswer.TooLong"/>, or a negative errno.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_cookies_set")]
    internal static partial int CookiesSet(nint cookies, NativeCookie* cookie, long now);

    /// <summary>int httpasm_cookies_remove(cookies, cookie): the cookie of a name, a domain and a path goes.</summary>
    /// <param name="cookies">The store.</param>
    /// <param name="cookie">What names it.</param>
    /// <returns>1; 0: there is none.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_cookies_remove")]
    internal static partial int CookiesRemove(nint cookies, NativeCookie* cookie);

    /// <summary>int httpasm_cookies_clear(cookies, flags): every cookie goes, or the session's.</summary>
    /// <param name="cookies">The store.</param>
    /// <param name="flags">0, or 1 (HTTPASM_COOKIES_SESSION): those without a lifetime of their own.</param>
    /// <returns>How many went, or a negative errno.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_cookies_clear")]
    internal static partial int CookiesClear(nint cookies, uint flags);

    /// <summary>uint32_t httpasm_cookies_count(cookies): how many it keeps, the expired that no call noticed yet among them.</summary>
    /// <param name="cookies">The store.</param>
    /// <returns>Their number.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_cookies_count")]
    internal static partial uint CookiesCount(nint cookies);

    /// <summary>int64_t httpasm_cookies_list(cookies, of, room, size, count): what is kept, copied out.</summary>
    /// <param name="cookies">The store.</param>
    /// <param name="of">The request whose cookies are asked for; with no host, all of them.</param>
    /// <param name="room">Receives the array, then what it points to.</param>
    /// <param name="size">Its octets.</param>
    /// <param name="count">Receives how many there are.</param>
    /// <returns>The octets needed, whatever the size.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_cookies_list")]
    internal static partial long CookiesList(nint cookies, CookieRequest* of, void* room, nuint size, uint* count);

    /// <summary>mallinfo2(3): what malloc has given out, over all of its arenas.</summary>
    /// <returns>Its ten counts: octets mapped on their own are the fifth, octets in use the eighth.</returns>
    [LibraryImport("libc", EntryPoint = "mallinfo2")]
    private static partial MallocCounts Mallinfo2();

    /// <summary>struct mallinfo2: ten size_t.</summary>
    [System.Runtime.CompilerServices.InlineArray(10)]
    private struct MallocCounts
    {
        /// <summary>The first; the others follow it.</summary>
        private nuint count;
    }

    /// <summary>The octets of memory the process has from malloc: the library's blocks, and the runtime's own, so that only a large difference says anything.</summary>
    /// <returns>Their number.</returns>
    internal static long MemoryInUse()
    {
        MallocCounts counts = Mallinfo2();
        return (long)(counts[4] + counts[7]);
    }
}

/// <summary>What became of a Set-Cookie value (httpasm.h, HTTPASM_SET_COOKIE_*).</summary>
internal enum SetCookieAnswer
{
    /// <summary>The store has it.</summary>
    Kept = 0,

    /// <summary>It was over when it came; what it names is gone.</summary>
    Expired = 1,

    /// <summary>No "=" before the first ";", or no name before that.</summary>
    Malformed = 2,

    /// <summary>It holds a control character.</summary>
    Control = 3,

    /// <summary>Longer than the store keeps.</summary>
    TooLong = 4,

    /// <summary>Its Domain does not cover the host it came from.</summary>
    Domain = 5,

    /// <summary>Its Domain is a public suffix.</summary>
    PublicSuffix = 6,

    /// <summary>Secure, and not from https.</summary>
    Insecure = 7,

    /// <summary>Not what its name promises.</summary>
    Prefix = 8,

    /// <summary>Not from https, and before a Secure one of its name.</summary>
    Shadows = 9,

    /// <summary>Not from https, and only a Secure one could make room.</summary>
    Full = 10,
}

/// <summary>HTTPASM_COOKIE_* (httpasm.h).</summary>
[Flags]
internal enum CookieFlags : uint
{
    /// <summary>None.</summary>
    None = 0,

    /// <summary>It has a lifetime of its own.</summary>
    Persistent = 1,

    /// <summary>Only over https; of a request: it goes over https.</summary>
    Secure = 2,

    /// <summary>Not for a page's scripts.</summary>
    HttpOnly = 4,

    /// <summary>For its host alone.</summary>
    HostOnly = 8,

    /// <summary>SameSite=Lax.</summary>
    Lax = 0x10,

    /// <summary>SameSite=Strict.</summary>
    Strict = 0x20,

    /// <summary>SameSite=None.</summary>
    AnySite = 0x30,
}

/// <summary>httpasm_cookie (httpasm.h, 80 octets).</summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct NativeCookie
{
    /// <summary>httpasm_struct_size's index of it.</summary>
    public const uint StructId = 112;

    /// <summary>HTTPASM_COOKIE_NEVER: 9999-12-31T23:59:59.999Z, the last a cookie's times reach.</summary>
    public const long Never = 253402300799999;

    /// <summary>The name's octets.</summary>
    public byte* Name;

    /// <summary>The value's.</summary>
    public byte* Value;

    /// <summary>The domain's.</summary>
    public byte* Domain;

    /// <summary>The path's; null: none was given.</summary>
    public byte* Path;

    /// <summary>Their counts.</summary>
    public uint NameLength;

    /// <summary>The value's.</summary>
    public uint ValueLength;

    /// <summary>The domain's; 0: none was given.</summary>
    public uint DomainLength;

    /// <summary>The path's.</summary>
    public uint PathLength;

    /// <summary>ms since 1970, with <see cref="CookieFlags.Persistent"/>; else <see cref="Never"/>.</summary>
    public long Expires;

    /// <summary>ms since 1970.</summary>
    public long Created;

    /// <summary>ms since 1970, whole seconds in a store.</summary>
    public long Accessed;

    /// <summary>What was said of it.</summary>
    public CookieFlags Flags;

    /// <summary>Zero.</summary>
    public uint Reserved;
}

/// <summary>httpasm_cookie_request (httpasm.h, 40 octets).</summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct CookieRequest
{
    /// <summary>httpasm_struct_size's index of it.</summary>
    public const uint StructId = 111;

    /// <summary>The URI's host.</summary>
    public byte* Host;

    /// <summary>Its path and query.</summary>
    public byte* Target;

    /// <summary>The host's octets.</summary>
    public uint HostLength;

    /// <summary>The target's.</summary>
    public uint TargetLength;

    /// <summary>ms since 1970.</summary>
    public long Now;

    /// <summary><see cref="CookieFlags.Secure"/>: over https.</summary>
    public CookieFlags Flags;

    /// <summary>Zero.</summary>
    public uint Reserved;
}

/// <summary>httpasm_cookies_options (httpasm.h, 32 octets).</summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct CookiesOptions
{
    /// <summary>httpasm_struct_size's index of it.</summary>
    public const uint StructId = 113;

    /// <summary>In all; 0: 3000.</summary>
    public uint MaxCookies;

    /// <summary>Of one domain; 0: 180.</summary>
    public uint MaxPerDomain;

    /// <summary>A name and its value together, and a path; 0: 4096.</summary>
    public uint MaxOctets;

    /// <summary>Zero.</summary>
    public uint Flags;

    /// <summary>int (*)(void *context, const uint8_t *domain, size_t length): whether a domain is a public suffix.</summary>
    public delegate* unmanaged<void*, byte*, nuint, int> PublicSuffix;

    /// <summary>Its first argument.</summary>
    public void* Context;
}

/// <summary>A cookie as a store told it, or as a test gives one: <see cref="NativeCookie"/>'s fields with their texts copied, Latin-1.</summary>
/// <param name="Name">Its name.</param>
/// <param name="Value">Its value.</param>
/// <param name="Domain">Its domain.</param>
/// <param name="Path">Its path.</param>
/// <param name="Flags">What was said of it.</param>
/// <param name="Expires">ms since 1970, or <see cref="NativeCookie.Never"/>.</param>
/// <param name="Created">ms since 1970.</param>
/// <param name="Accessed">ms since 1970, whole seconds.</param>
internal sealed record KeptCookie(string Name, string Value, string Domain, string Path, CookieFlags Flags = 0, long Expires = NativeCookie.Never, long Created = 0, long Accessed = 0);

/// <summary>
/// One store of libhttpasm.so's, called as its C ABI has it and with everything a call reads or writes at the end of a page that a guard page
/// follows. For one thread at a time: the pages are the instance's (the store itself is for any number).
/// </summary>
internal sealed unsafe class CookieStore : IDisposable
{
    /// <summary>Where a host, a target, a value and what is written go.</summary>
    private readonly GuardedBuffer host = new(), target = new(), text = new(), room = new();

    /// <summary>The arrays that texts longer than a page went to, by the pages they went past: each lives until the next one takes its place.</summary>
    private readonly Dictionary<GuardedBuffer, byte[]> longer = [];

    /// <summary>What <see cref="AskSuffix"/> asks, kept alive for as long as the store.</summary>
    private readonly GCHandle suffixes;

    /// <summary>The store.</summary>
    private readonly nint store;

    /// <summary>Creates it.</summary>
    /// <param name="maxCookies">httpasm_cookies_options.max_cookies.</param>
    /// <param name="maxPerDomain">Its max_per_domain.</param>
    /// <param name="maxOctets">Its max_octets.</param>
    /// <param name="isSuffix">Whether a domain is a public suffix; null: no question is asked.</param>
    /// <exception cref="InvalidOperationException">There is no store.</exception>
    public CookieStore(uint maxCookies = 0, uint maxPerDomain = 0, uint maxOctets = 0, Func<string, bool>? isSuffix = null)
    {
        var options = new CookiesOptions { MaxCookies = maxCookies, MaxPerDomain = maxPerDomain, MaxOctets = maxOctets };
        if (isSuffix is not null)
        {
            suffixes = GCHandle.Alloc(isSuffix);
            options.PublicSuffix = &AskSuffix;
            options.Context = (void*)GCHandle.ToIntPtr(suffixes);
        }

        int error = 0;
        store = Native.CookiesCreate(&options, &error);
        if (store == 0)
        {
            throw new InvalidOperationException($"no store: {error}");
        }
    }

    /// <summary>The store's address, for calls that this class has no method for.</summary>
    public nint Handle => store;

    /// <summary>How many cookies it keeps.</summary>
    public uint Count => Native.CookiesCount(store);

    /// <summary>httpasm_public_suffix_fn over a managed function.</summary>
    /// <param name="context">Its handle.</param>
    /// <param name="domain">The domain.</param>
    /// <param name="length">Its octets.</param>
    /// <returns>1 or 0.</returns>
    [UnmanagedCallersOnly]
    private static int AskSuffix(void* context, byte* domain, nuint length) =>
        ((Func<string, bool>)GCHandle.FromIntPtr((nint)context).Target!)(Encoding.Latin1.GetString(domain, (int)length)) ? 1 : 0;

    /// <summary>Puts a text where a guard page follows it; one that is longer than a page, in an array of its own that stays where it is.</summary>
    /// <param name="pages">The pages.</param>
    /// <param name="value">The text, Latin-1.</param>
    /// <returns>Its first octet.</returns>
    private byte* Place(GuardedBuffer pages, string value)
    {
        if (value.Length <= GuardedBuffer.PageSize)
        {
            return pages.AtPageEnd(Encoding.Latin1.GetBytes(value));
        }

        byte[] pinned = GC.AllocateUninitializedArray<byte>(value.Length, pinned: true);
        Encoding.Latin1.GetBytes(value, pinned);
        longer[pages] = pinned;
        fixed (byte* first = pinned)
        {
            return first;                   // (it stays there: allocated pinned, and referenced above)
        }
    }

    /// <summary>One text of a listed cookie, which must lie in the room behind the records.</summary>
    /// <param name="text">Its first octet.</param>
    /// <param name="length">Its octets.</param>
    /// <param name="first">Where the texts begin.</param>
    /// <param name="end">Where the room ends.</param>
    /// <returns>The text, Latin-1.</returns>
    private static string Text(byte* text, uint length, byte* first, byte* end)
    {
        Assert.True(text >= first && text + length <= end, "a text outside the room");
        return Encoding.Latin1.GetString(text, (int)length);
    }

    /// <summary>A request as a URI names it.</summary>
    /// <param name="uri">"http://host/target" or "https://...", Latin-1; not checked any further.</param>
    /// <param name="now">ms since 1970.</param>
    /// <returns>The structure, its texts in this instance's pages.</returns>
    private CookieRequest Request(string uri, long now)
    {
        bool secure = uri.StartsWith("https://", StringComparison.Ordinal);
        string rest = uri[(secure ? 8 : 7)..];
        int end = rest.IndexOfAny(['/', '*']);              // (no host holds either; "*" is a target of its own)
        string name = end < 0 ? rest : rest[..end], path = end < 0 ? "" : rest[end..];
        return new CookieRequest
        {
            Host = Place(host, name),
            HostLength = (uint)name.Length,
            Target = Place(target, path),
            TargetLength = (uint)path.Length,
            Now = now,
            Flags = secure ? CookieFlags.Secure : 0,
        };
    }

    /// <summary>httpasm_cookies_receive.</summary>
    /// <param name="uri">The request's URI.</param>
    /// <param name="value">The Set-Cookie value, Latin-1.</param>
    /// <param name="now">ms since 1970.</param>
    /// <returns>What became of it.</returns>
    public SetCookieAnswer Receive(string uri, string value, long now = 0)
    {
        CookieRequest from = Request(uri, now);
        return (SetCookieAnswer)Native.CookiesReceive(store, &from, Place(text, value), (nuint)value.Length);
    }

    /// <summary>httpasm_cookies_write, into exactly the room it says it needs: asked first with none, then with one octet too few, which must
    /// change neither the answer nor what lies past the room.</summary>
    /// <param name="uri">The request's URI.</param>
    /// <param name="now">ms since 1970.</param>
    /// <returns>The Cookie value; empty: there is none.</returns>
    public string Write(string uri, long now = 0)
    {
        CookieRequest to = Request(uri, now);
        long length = Native.CookiesWrite(store, &to, null, 0);
        Assert.InRange(length, 0, 1 << 24);
        if (length == 0)
        {
            return "";
        }

        if (length > GuardedBuffer.PageSize)
        {
            byte[] large = new byte[length];
            fixed (byte* at = large)
            {
                Assert.Equal(length, Native.CookiesWrite(store, &to, at, (nuint)length));
            }

            return Encoding.Latin1.GetString(large);
        }

        byte* output = room.AtPageEnd(new byte[length]);
        output[length - 1] = 0xA5;
        Assert.Equal(length, Native.CookiesWrite(store, &to, output, (nuint)length - 1));
        Assert.Equal(0xA5, output[length - 1]);
        Assert.Equal(length, Native.CookiesWrite(store, &to, output, (nuint)length));
        return Encoding.Latin1.GetString(output, (int)length);
    }

    /// <summary>A cookie as the C ABI takes it. Its texts lie one behind another at a page's end: an octet read past the last would fault.</summary>
    /// <param name="cookie">The cookie.</param>
    /// <returns>The structure.</returns>
    public NativeCookie Give(KeptCookie cookie)
    {
        string all = cookie.Name + cookie.Value + cookie.Domain + cookie.Path;
        byte* at = Place(text, all);
        return new NativeCookie
        {
            Name = at,
            NameLength = (uint)cookie.Name.Length,
            Value = at + cookie.Name.Length,
            ValueLength = (uint)cookie.Value.Length,
            Domain = at + cookie.Name.Length + cookie.Value.Length,
            DomainLength = (uint)cookie.Domain.Length,
            Path = cookie.Path.Length == 0 ? null : at + all.Length - cookie.Path.Length,
            PathLength = (uint)cookie.Path.Length,
            Flags = cookie.Flags,
            Expires = cookie.Expires,
            Created = cookie.Created,
            Accessed = cookie.Accessed,
        };
    }

    /// <summary>httpasm_cookies_set.</summary>
    /// <param name="cookie">The cookie.</param>
    /// <param name="now">ms since 1970.</param>
    /// <returns>What became of it.</returns>
    public SetCookieAnswer Set(KeptCookie cookie, long now = 0)
    {
        NativeCookie given = Give(cookie);
        return (SetCookieAnswer)Native.CookiesSet(store, &given, now);
    }

    /// <summary>httpasm_cookies_remove.</summary>
    /// <param name="name">The cookie's name.</param>
    /// <param name="domain">Its domain.</param>
    /// <param name="path">Its path; empty: none is given.</param>
    /// <returns>Whether there was one.</returns>
    public bool Remove(string name, string domain, string path = "")
    {
        NativeCookie given = Give(new KeptCookie(name, "", domain, path));
        int removed = Native.CookiesRemove(store, &given);
        Assert.InRange(removed, 0, 1);
        return removed == 1;
    }

    /// <summary>httpasm_cookies_clear.</summary>
    /// <param name="flags">0 all, 1 the session's.</param>
    /// <returns>How many went.</returns>
    public int Clear(uint flags = 0) => Native.CookiesClear(store, flags);

    /// <summary>httpasm_cookies_list: all cookies, or a request's, into exactly the room it says it needs; a room one octet smaller is told so,
    /// and what the answer points to lies in the room.</summary>
    /// <param name="uri">The request's URI; null: all of them.</param>
    /// <param name="now">ms since 1970.</param>
    /// <returns>The cookies, in order.</returns>
    public List<KeptCookie> List(string? uri = null, long now = 0)
    {
        CookieRequest of = uri is null ? new CookieRequest { Now = now } : Request(uri, now);
        uint count = 0xA5A5A5A5;
        long size = Native.CookiesList(store, &of, null, 0, &count);
        Assert.InRange(size, count * (long)sizeof(NativeCookie), 1 << 28);
        var cookies = new List<KeptCookie>();
        if (count == 0)
        {
            Assert.Equal(0, size);
            return cookies;
        }

        byte[] octets = new byte[size + 1];
        octets[size] = 0xA5;
        fixed (byte* at = octets)
        {
            uint again;
            Assert.Equal(size, Native.CookiesList(store, &of, at, (nuint)size - 1, &again));
            Assert.Equal(count, again);
            Assert.True(octets.AsSpan(..^1).IndexOfAnyExcept((byte)0) < 0, "a room that is too small stays as it was");
            Assert.Equal(size, Native.CookiesList(store, &of, at, (nuint)size, &again));
            Assert.Equal(count, again);
            Assert.Equal(0xA5, octets[size]);
            byte* texts = at + (count * sizeof(NativeCookie)), end = at + size, next = texts;
            for (uint i = 0; i < count; i++)
            {
                NativeCookie c = ((NativeCookie*)at)[i];
                Assert.Equal(0u, c.Reserved);
                cookies.Add(new KeptCookie(Text(c.Name, c.NameLength, texts, end), Text(c.Value, c.ValueLength, texts, end), Text(c.Domain, c.DomainLength, texts, end),
                    Text(c.Path, c.PathLength, texts, end), c.Flags, c.Expires, c.Created, c.Accessed));
                next += c.NameLength + c.ValueLength + c.DomainLength + c.PathLength;
            }

            Assert.True(next == end, "the texts fill the room");
        }

        return cookies;
    }

    /// <summary>The store goes, and the pages.</summary>
    public void Dispose()
    {
        Native.CookiesDestroy(store);
        if (suffixes.IsAllocated)
        {
            suffixes.Free();
        }

        host.Dispose();
        target.Dispose();
        text.Dispose();
        room.Dispose();
    }
}
