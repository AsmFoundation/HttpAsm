using System.Runtime.InteropServices;

namespace HttpAsm.Net.Http.Interop;

/// <summary>What became of a cookie that was given to a store (httpasm.h's httpasm_set_cookie_answer): <see cref="Kept"/> and <see cref="Expired"/> are what
/// a server or a program meant, every other value is a rule that stood against it. Below 0: an errno.</summary>
internal enum SetCookieAnswer
{
    /// <summary>It is kept, in the place of the one with its name, domain and path if there was one.</summary>
    Kept = 0,

    /// <summary>It was over when it came, and the one with its name, domain and path is gone: how a server takes a cookie back.</summary>
    Expired = 1,

    /// <summary>No "=" before the first ";", or no name before it.</summary>
    Malformed = 2,

    /// <summary>It holds a control character.</summary>
    Control = 3,

    /// <summary>Its name and value together, or its path, are longer than the store keeps.</summary>
    TooLong = 4,

    /// <summary>Its Domain does not cover the host that it came from.</summary>
    Domain = 5,

    /// <summary>Its Domain is one that everybody registers names under.</summary>
    PublicSuffix = 6,

    /// <summary>It is Secure and came over http.</summary>
    Insecure = 7,

    /// <summary>Its name promises what it does not keep ("__Secure-", "__Host-").</summary>
    Prefix = 8,

    /// <summary>It came over http and would stand in for a Secure cookie of its name.</summary>
    Shadows = 9,

    /// <summary>It came over http, and only a Secure cookie could make room for it.</summary>
    Full = 10,
}

/// <summary>What is said of a cookie, and of a request that asks for some (httpasm.h's httpasm_cookie_flags).</summary>
[Flags]
internal enum CookieFlags : uint
{
    /// <summary>It has a lifetime of its own: <see cref="HttpAsmStoredCookie.Expires"/> counts.</summary>
    Persistent = 1,

    /// <summary>Of a cookie: sent over https alone. Of a request: it goes over https.</summary>
    Secure = 2,

    /// <summary>Not for a page's scripts; told, for whoever has any.</summary>
    HttpOnly = 4,

    /// <summary>For its host alone, not for those below it.</summary>
    HostOnly = 8,

    /// <summary>The two bits of SameSite: 0 for none that is known, else 1 Lax, 2 Strict, 3 None - <see cref="HttpAsmSameSite"/>'s own numbers, times 16.</summary>
    SameSite = 0x30,
}

/// <summary>Whom a cookie comes from or goes to (httpasm.h's httpasm_cookie_request, 40 octets). The texts are the caller's, for the call alone.</summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct HttpAsmCookieRequest
{
    /// <summary>The URI's host as it is sent: a name as A-labels, an IPv6 address in its brackets; without the port, which cookies do not see.</summary>
    public byte* Host;
    /// <summary>The URI's path; a query behind it is passed over.</summary>
    public byte* Target;
    /// <summary><see cref="Host"/>'s octets, 1 to 255; 0 only for <see cref="Native.CookiesList"/>, where it asks for all cookies.</summary>
    public uint HostLength;
    /// <summary><see cref="Target"/>'s octets.</summary>
    public uint TargetLength;
    /// <summary>Milliseconds since 1970, by one clock for all calls.</summary>
    public long Now;
    /// <summary><see cref="CookieFlags.Secure"/> where it goes over https, else 0.</summary>
    public CookieFlags Flags;
    /// <summary>Zero.</summary>
    public uint Reserved;
}

/// <summary>
/// One cookie as a store takes and tells it (httpasm.h's httpasm_cookie, 80 octets). Told ones point into the room that
/// <see cref="Native.CookiesList"/> filled, so they are read before that goes; given ones are copied by the call.
/// </summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct HttpAsmStoredCookie
{
    /// <summary>HTTPASM_COOKIE_NEVER, 9999-12-31T23:59:59.999Z: the last moment a cookie's times reach.</summary>
    public const long Never = 253402300799999;

    /// <summary>The name.</summary>
    public byte* Name;
    /// <summary>The value, its quotes among it when it has some.</summary>
    public byte* Value;
    /// <summary>The domain, without a "." before it.</summary>
    public byte* Domain;
    /// <summary>The path.</summary>
    public byte* Path;
    /// <summary><see cref="Name"/>'s octets.</summary>
    public uint NameLength;
    /// <summary><see cref="Value"/>'s octets.</summary>
    public uint ValueLength;
    /// <summary><see cref="Domain"/>'s octets.</summary>
    public uint DomainLength;
    /// <summary><see cref="Path"/>'s octets.</summary>
    public uint PathLength;
    /// <summary>With <see cref="CookieFlags.Persistent"/>, the millisecond since 1970 from which on it is over.</summary>
    public long Expires;
    /// <summary>When it was made, milliseconds since 1970: older cookies go out first. Given as 0 it is now.</summary>
    public long Created;
    /// <summary>When it was last sent, or came: to the second. Given as 0 it is now.</summary>
    public long Accessed;
    /// <summary>What is said of it.</summary>
    public CookieFlags Flags;
    /// <summary>Zero.</summary>
    public uint Reserved;
}

/// <summary>What a store is made with (httpasm.h's httpasm_cookies_options, 32 octets); 0 takes a default.</summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct HttpAsmCookiesOptions
{
    /// <summary>As many are kept in all.</summary>
    public uint MaxCookies;
    /// <summary>As many are kept of one domain.</summary>
    public uint MaxPerDomain;
    /// <summary>The longest name and value together, and the longest path; 65,536 at most.</summary>
    public uint MaxOctets;
    /// <summary>Zero.</summary>
    public uint Flags;
    /// <summary>Whether everybody can register names under a domain; null: only a domain of one label is held for one. Runs on the thread that receives the cookie.</summary>
    public delegate* unmanaged<nint, byte*, nuint, int> PublicSuffix;
    /// <summary>Its first argument.</summary>
    public nint Context;
}

/// <summary>
/// (C5) The library's calls for a store of cookies (httpasm.h, "Cookies"). Every one may run on any number of threads at once, but
/// <see cref="CookiesDestroy"/>.
/// </summary>
internal static unsafe partial class Native
{
    /// <summary>httpasm_struct_size's id of <see cref="HttpAsmCookieRequest"/>.</summary>
    internal const uint StructCookieRequest = 111;

    /// <summary>httpasm_struct_size's id of <see cref="HttpAsmStoredCookie"/>.</summary>
    internal const uint StructCookie = 112;

    /// <summary>httpasm_struct_size's id of <see cref="HttpAsmCookiesOptions"/>.</summary>
    internal const uint StructCookiesOptions = 113;

    /// <summary>HTTPASM_FIELD_SET_COOKIE (httpasm_fields.h): the field of an answer whose values are never one list, for a comma is a cookie's own.</summary>
    internal const ushort FieldSetCookie = 46;

    /// <summary>HTTPASM_COOKIES_SESSION: <see cref="CookiesClear"/> takes the cookies without a lifetime of their own alone.</summary>
    internal const uint CookiesSession = 1;

    /// <summary>An empty store, some 8 KiB of the library's memory.</summary>
    /// <param name="options">Its limits and its question about public suffixes.</param>
    /// <param name="error">Receives a negative errno where there is none.</param>
    /// <returns>The store, or 0.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_cookies_create")]
    internal static partial nint CookiesCreate(HttpAsmCookiesOptions* options, int* error);

    /// <summary>Frees a store with its cookies. Footgun: no other call on it may be running, or come after.</summary>
    /// <param name="cookies">The store.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_cookies_destroy")]
    internal static partial void CookiesDestroy(nint cookies);

    /// <summary>How many cookies are kept, those that expired unnoticed among them: one load, so most requests' only call here, and without a transition of the collector's.</summary>
    /// <param name="cookies">The store.</param>
    /// <returns>Their number; 0 is exact.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_cookies_count")]
    [SuppressGCTransition]
    internal static partial uint CookiesCount(nint cookies);

    /// <summary>One Set-Cookie value of an answer, by the rules for servers.</summary>
    /// <param name="cookies">The store.</param>
    /// <param name="from">The request that was answered.</param>
    /// <param name="value">The field's value, its octets as they came.</param>
    /// <param name="length">Their number.</param>
    /// <returns>What became of it; -ENOMEM leaves the store as it was.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_cookies_receive")]
    internal static partial SetCookieAnswer CookiesReceive(nint cookies, HttpAsmCookieRequest* from, byte* value, nuint length);

    /// <summary>The Cookie value of a request; each cookie in it counts as used now.</summary>
    /// <param name="cookies">The store.</param>
    /// <param name="to">The request.</param>
    /// <param name="output">Receives the value.</param>
    /// <param name="capacity">Its room.</param>
    /// <returns>The value's octets, 0 for none. More than <paramref name="capacity"/>: nothing in <paramref name="output"/> means anything, and it is asked again with so much room.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_cookies_write")]
    internal static partial long CookiesWrite(nint cookies, HttpAsmCookieRequest* to, byte* output, nuint capacity);

    /// <summary>A cookie of the program's own, which no rule for servers is asked about.</summary>
    /// <param name="cookies">The store.</param>
    /// <param name="cookie">The cookie; copied.</param>
    /// <param name="now">Milliseconds since 1970.</param>
    /// <returns><see cref="SetCookieAnswer.Kept"/>, <see cref="SetCookieAnswer.Expired"/>, <see cref="SetCookieAnswer.TooLong"/>; -EINVAL for one that could not go out in a field and come back
    /// the same; -ENOMEM.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_cookies_set")]
    internal static partial SetCookieAnswer CookiesSet(nint cookies, HttpAsmStoredCookie* cookie, long now);

    /// <summary>The cookie of a name, a domain and a path goes.</summary>
    /// <param name="cookies">The store.</param>
    /// <param name="cookie">What names it; nothing else in it is looked at.</param>
    /// <returns>1, or 0 where there is none.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_cookies_remove")]
    internal static partial int CookiesRemove(nint cookies, HttpAsmStoredCookie* cookie);

    /// <summary>Every cookie goes, or the session's.</summary>
    /// <param name="cookies">The store.</param>
    /// <param name="flags">0, or <see cref="CookiesSession"/>.</param>
    /// <returns>How many went.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_cookies_clear")]
    internal static partial int CookiesClear(nint cookies, uint flags);

    /// <summary>What a store keeps, copied out: an array of <see cref="HttpAsmStoredCookie"/>, then the texts that they point to.</summary>
    /// <param name="cookies">The store.</param>
    /// <param name="of">The request whose cookies are asked for, in the order it would send them; with no host all of them, oldest first.</param>
    /// <param name="room">Receives them; aligned to 8 octets.</param>
    /// <param name="size">Its octets.</param>
    /// <param name="count">Receives how many there are, whatever the size.</param>
    /// <returns>The octets it takes. More than <paramref name="size"/>: nothing was written but the count.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_cookies_list")]
    internal static partial long CookiesList(nint cookies, HttpAsmCookieRequest* of, void* room, nuint size, uint* count);
}
