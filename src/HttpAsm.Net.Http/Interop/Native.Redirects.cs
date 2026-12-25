using System.Runtime.InteropServices;

namespace HttpAsm.Net.Http.Interop;

/// <summary>What <see cref="Native.RedirectNext"/> says of an answer (httpasm.h's httpasm_redirect_answer): only <see cref="Follow"/> is a
/// next request, every other value is a reason to hand the answer to the caller. Below 0: this side called it wrongly.</summary>
internal enum RedirectAnswer
{
    /// <summary>No redirect: another status than the six, no Location, or one that says nothing.</summary>
    None = 0,

    /// <summary>The next request is in the structure.</summary>
    Follow = 1,

    /// <summary>The Location names no place a client could reach: no host, or none that is one; no such port.</summary>
    Malformed = 2,

    /// <summary>Another scheme than http and https. .NET's handler sends HTTP to whatever host and port such a URI has.</summary>
    Scheme = 3,

    /// <summary>A user stands before the host ("https://bank.example@evil.example/"), an error in what a server sends (RFC 9110 4.2.4).
    /// .NET's handler goes there without the user.</summary>
    UserInfo = 4,

    /// <summary>From https to http.</summary>
    Downgrade = 5,

    /// <summary>The content would have to go again and cannot. Never said here: the handler does not claim to know
    /// (<see cref="Stages.RedirectHandler"/> lets the content itself fail, as .NET's does).</summary>
    Spent = 6,

    /// <summary>As many as may be were followed.</summary>
    Limit = 7,
}

/// <summary>What is said of the next request (httpasm.h's httpasm_next_flags); which of the answered request's fields go with it is
/// decided by these alone (<see cref="Native.RedirectKeeps"/>).</summary>
[Flags]
internal enum RedirectNextFlags : uint
{
    /// <summary>It goes over https.</summary>
    Secure = 1,

    /// <summary>It goes to another origin: another scheme, host or port than the answered request's. What belongs to an origin (Host,
    /// Cookie, Referer, Origin) stays behind.</summary>
    Crosses = 2,

    /// <summary>The content goes again.</summary>
    Resend = 4,

    /// <summary>It became a GET: without content, nor the fields that describe one.</summary>
    Bare = 8,

    /// <summary>Its host holds percent-encodings, which <see cref="Uri"/> parses in no host: decode it first.</summary>
    EncodedHost = 16,
}

/// <summary>
/// One redirect (httpasm.h's httpasm_redirect, 88 octets): the request that was answered and its answer going in, the next request
/// coming out. The texts are pointers into the caller's memory, for the call alone.
/// </summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct HttpAsmRedirect
{
    /// <summary>In: the answered request's URI, absolute, in octets, with its fragment: the next one inherits it.</summary>
    public byte* Uri;
    /// <summary>In: the answer's first Location, the octets as they came; null for none.</summary>
    public byte* Location;
    /// <summary>In: the room for the next URI; it overlaps neither text.</summary>
    public byte* Next;
    /// <summary>In: <see cref="Uri"/>'s octets.</summary>
    public uint UriLength;
    /// <summary>In: <see cref="Location"/>'s octets.</summary>
    public uint LocationLength;
    /// <summary>In: <see cref="Next"/>'s octets, <see cref="Native.UriRoom"/> at least.</summary>
    public uint NextCapacity;
    /// <summary>In: whether the answered request had content, and whether that can go again (HTTPASM_REDIRECT_CONTENT, _CONTENT_ONCE). 0 here, always: it decides nothing but <see cref="RedirectNextFlags.Resend"/> and an answer that says "spent",
    /// and the handler asks for neither - its message has its content or none, and whether an <see cref="HttpContent"/> can be read again is known only once it was tried.</summary>
    public uint Flags;
    /// <summary>In: the answer's status.</summary>
    public ushort Status;
    /// <summary>In: the request's HTTPASM_METHOD_*, 0 for any other.</summary>
    public ushort Method;
    /// <summary>In: the redirects followed for this request before this one.</summary>
    public uint Followed;
    /// <summary>In: as many are followed; 0 means 50, not none.</summary>
    public uint Most;
    /// <summary>Out: the next URI's octets in <see cref="Next"/>.</summary>
    public uint NextLength;
    /// <summary>Out: what the next request is.</summary>
    public RedirectNextFlags NextFlags;
    /// <summary>Out: GET, or <see cref="Method"/> again.</summary>
    public ushort NextMethod;
    /// <summary>Out: the next URI's port, host byte order.</summary>
    public ushort NextPort;
    /// <summary>Out: where the next Host value begins in the next URI.</summary>
    public uint Authority;
    /// <summary>Out: its octets.</summary>
    public uint AuthorityLength;
    /// <summary>Out: how many of them are the host.</summary>
    public uint HostLength;
    /// <summary>Out: where the next request-target begins in the next URI.</summary>
    public uint Target;
    /// <summary>Out: its octets.</summary>
    public uint TargetLength;
    /// <summary>Zero.</summary>
    public uint Reserved;
}

/// <summary>(C5) The library's calls for redirects (httpasm.h, "Redirects"): both only compute, in memory of the caller's.</summary>
internal static unsafe partial class Native
{
    /// <summary>httpasm_struct_size's id of <see cref="HttpAsmRedirect"/>.</summary>
    internal const uint StructRedirect = 110;

    /// <summary>HTTPASM_FIELD_LOCATION (httpasm_fields.h).</summary>
    internal const ushort FieldLocation = 37;

    /// <summary>HTTPASM_URI_ROOM: the room that a next URI may need at most, whatever comes out.</summary>
    /// <param name="uriLength">The answered request's URI, octets.</param>
    /// <param name="locationLength">The Location, octets.</param>
    /// <returns>The octets to have ready.</returns>
    internal static int UriRoom(int uriLength, int locationLength) => 3 * (uriLength + locationLength) + 4;

    /// <summary>
    /// What follows an answer (RFC 9110 15.4): the Location resolved against the request's URI, its fragment inherited, the method and
    /// the content as the status has them.
    /// </summary>
    /// <param name="redirect">The request and its answer; receives the next request.</param>
    /// <returns>The <see cref="RedirectAnswer"/>; -1 (the request's URI is no http or https one with a host) and -2 (too little room) are
    /// this side's mistakes, never a server's.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_redirect_next")]
    internal static partial RedirectAnswer RedirectNext(HttpAsmRedirect* redirect);

    /// <summary>
    /// Whether a field of the answered request goes with the next one: Authorization and Proxy-Authorization never, Host, Cookie, Referer
    /// and Origin only to the same origin, what describes content only with content.
    /// </summary>
    /// <param name="redirect">Only its <see cref="HttpAsmRedirect.NextFlags"/> are read.</param>
    /// <param name="name">The field's name, in any case.</param>
    /// <param name="length">Its octets.</param>
    /// <returns>1 when it goes along, 0 when it does not.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_redirect_keeps")]
    internal static partial int RedirectKeeps(HttpAsmRedirect* redirect, byte* name, nuint length);
}
