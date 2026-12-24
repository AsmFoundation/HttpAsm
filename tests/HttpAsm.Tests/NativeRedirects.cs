using System.Runtime.InteropServices;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) libhttpasm.so's calls for redirects (httpasm.h, "Redirects"): a reference resolved, and what follows a 3xx.
/// </summary>
internal static unsafe partial class Native
{
    /// <summary>int64_t httpasm_uri_resolve(out, capacity, base, base_length, reference, reference_length): a URI reference resolved
    /// against its base (RFC 3986 5.2).</summary>
    /// <param name="output">Receives the result; it overlaps neither text.</param>
    /// <param name="capacity">Its octets: <see cref="UriRoom"/> at least.</param>
    /// <param name="baseUri">The base's octets (null for none, when the reference has a scheme).</param>
    /// <param name="baseLength">Their count.</param>
    /// <param name="reference">The reference's octets (null for an empty one).</param>
    /// <param name="referenceLength">Their count.</param>
    /// <returns>The result's octets; -1 when neither text has a scheme, or one passes 4 GiB; -2 when the room is too small.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_uri_resolve")]
    internal static partial long UriResolve(byte* output, nuint capacity, byte* baseUri, nuint baseLength, byte* reference, nuint referenceLength);

    /// <summary>HTTPASM_URI_ROOM (httpasm.h): the room a resolved reference may need at most.</summary>
    /// <param name="baseLength">The base's octets.</param>
    /// <param name="referenceLength">The reference's.</param>
    /// <returns>The room's octets.</returns>
    internal static int UriRoom(int baseLength, int referenceLength) => 3 * (baseLength + referenceLength) + 4;

    /// <summary>int httpasm_redirect_next(httpasm_redirect *redirect): what follows an answer.</summary>
    /// <param name="redirect">The request, its answer and the room for the next URI; receives the next request.</param>
    /// <returns>A <see cref="RedirectAnswer"/>; -1 when the request's URI is no http or https one with a host, -2 when the room is
    /// less than <see cref="UriRoom"/>.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_redirect_next")]
    internal static partial int RedirectNext(Redirect* redirect);

    /// <summary>int httpasm_redirect_keeps(redirect, name, length): whether a field goes with the next request.</summary>
    /// <param name="redirect">One that <see cref="RedirectNext"/> answered <see cref="RedirectAnswer.Follow"/> for.</param>
    /// <param name="name">The field's name.</param>
    /// <param name="length">Its octets.</param>
    /// <returns>1: it goes along; 0: it does not.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_redirect_keeps")]
    internal static partial int RedirectKeeps(Redirect* redirect, byte* name, nuint length);
}

/// <summary>httpasm_redirect_next's answers (httpasm.h).</summary>
internal enum RedirectAnswer
{
    /// <summary>The answer is no redirect, or names no place: the caller's.</summary>
    None = 0,

    /// <summary>The next request is in the structure.</summary>
    Follow = 1,

    /// <summary>The Location is no http or https URI a client could reach.</summary>
    Malformed = 2,

    /// <summary>It names another scheme.</summary>
    Scheme = 3,

    /// <summary>It has a userinfo.</summary>
    UserInfo = 4,

    /// <summary>It leads from https to http.</summary>
    Downgrade = 5,

    /// <summary>The content would have to go again, and cannot.</summary>
    Spent = 6,

    /// <summary>As many as may be were followed.</summary>
    Limit = 7,
}

/// <summary>httpasm_redirect.next_flags (httpasm.h).</summary>
[Flags]
internal enum NextFlags : uint
{
    /// <summary>The next request goes over https.</summary>
    Secure = 1,

    /// <summary>To another origin.</summary>
    Crosses = 2,

    /// <summary>With the content again.</summary>
    Resend = 4,

    /// <summary>It became a GET: without the content and the fields about it.</summary>
    Bare = 8,

    /// <summary>Its host holds percent-encodings.</summary>
    EncodedHost = 16,
}

/// <summary>httpasm_redirect (httpasm.h, 88 octets): one redirect, what it is judged from and what follows.</summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct Redirect
{
    /// <summary>httpasm_struct_size's index of it.</summary>
    public const uint StructId = 110;

    /// <summary><see cref="Flags"/>: the request had content.</summary>
    public const uint Content = 1;

    /// <summary><see cref="Flags"/>: which cannot be sent a second time.</summary>
    public const uint ContentOnce = 2;

    /// <summary>In: the answered request's URI, absolute.</summary>
    public byte* Uri;

    /// <summary>In: the answer's Location, or null.</summary>
    public byte* Location;

    /// <summary>In: the room for the next URI.</summary>
    public byte* Next;

    /// <summary>In.</summary>
    public uint UriLength;

    /// <summary>In.</summary>
    public uint LocationLength;

    /// <summary>In: <see cref="Native.UriRoom"/> at least.</summary>
    public uint NextCapacity;

    /// <summary>In: <see cref="Content"/>, <see cref="ContentOnce"/>.</summary>
    public uint Flags;

    /// <summary>In: the answer's status.</summary>
    public ushort Status;

    /// <summary>In: the request's HTTPASM_METHOD_*, 0 for any other.</summary>
    public ushort Method;

    /// <summary>In: the redirects followed for the request before this one.</summary>
    public uint Followed;

    /// <summary>In: as many are followed; 0: 50.</summary>
    public uint Most;

    /// <summary>Out: the next URI's octets.</summary>
    public uint NextLength;

    /// <summary>Out.</summary>
    public NextFlags NextFlags;

    /// <summary>Out: HTTPASM_METHOD_GET (1), or <see cref="Method"/>.</summary>
    public ushort NextMethod;

    /// <summary>Out: host byte order.</summary>
    public ushort NextPort;

    /// <summary>Out: where Host's value begins in the next URI.</summary>
    public uint Authority;

    /// <summary>Out: its octets.</summary>
    public uint AuthorityLength;

    /// <summary>Out: how many of them are the host.</summary>
    public uint HostLength;

    /// <summary>Out: where the path begins in the next URI.</summary>
    public uint Target;

    /// <summary>Out: the path's and the query's octets.</summary>
    public uint TargetLength;

    /// <summary>Zero.</summary>
    public uint Reserved;
}
