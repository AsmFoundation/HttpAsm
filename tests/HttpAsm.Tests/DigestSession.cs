using System.Runtime.InteropServices;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// Room of any size whose last octet is the last readable one before an inaccessible page, painted 0xA5: what a test hands to a
/// function that writes, so that an octet past the room ends the run. (GuardedBuffer holds a page at most.)
/// </summary>
/// <remarks>Linux only (mmap and mprotect). Dispose unmaps it.</remarks>
internal sealed unsafe class PaintedRoom : IDisposable
{
    /// <summary>The mapping's address and size, the guard page included.</summary>
    private readonly nint mapping, size;

    /// <summary>The room's first octet: 8-octet aligned when its size is a multiple of 8.</summary>
    public byte* At { get; }

    /// <summary>Its octets.</summary>
    public int Length { get; }

    /// <summary>Maps the room and the page behind it.</summary>
    /// <param name="length">The room's octets; 0 is allowed.</param>
    /// <exception cref="InvalidOperationException">mmap or mprotect failed.</exception>
    public PaintedRoom(int length)
    {
        nint pages = (length + GuardedBuffer.PageSize - 1) / GuardedBuffer.PageSize * GuardedBuffer.PageSize;
        size = pages + GuardedBuffer.PageSize;
        mapping = Native.Mmap(0, (nuint)size, Native.ProtReadWrite, Native.MapPrivateAnonymous, -1, 0);
        if (mapping == -1 || Native.Mprotect(mapping + pages, GuardedBuffer.PageSize, Native.ProtNone) != 0)
        {
            throw new InvalidOperationException($"mmap or mprotect failed: errno {Marshal.GetLastPInvokeError()}");
        }

        At = (byte*)(mapping + pages - length);
        Length = length;
        Span.Fill(0xA5);
    }

    /// <summary>The room's octets.</summary>
    public Span<byte> Span => new(At, Length);

    /// <summary>Unmaps it.</summary>
    public void Dispose() => _ = Native.Munmap(mapping, (nuint)size);
}

/// <summary>
/// One Digest session (httpasm_digest) as DigestAuthTests drive it: made in a room of exactly the octets httpasm_digest_size says, with
/// every input at the end of a page, and every text written into a room of exactly its length - after a room one octet smaller was
/// refused, and used no nonce count.
/// </summary>
internal sealed unsafe class DigestSession : IDisposable
{
    /// <summary>The session's memory.</summary>
    private readonly PaintedRoom room;

    /// <summary>The session.</summary>
    public void* Pointer => room.At;

    /// <summary>Its memory's octets, as they lie there.</summary>
    public Span<byte> Octets => room.Span;

    /// <summary>Takes a room with a session in it.</summary>
    /// <param name="room">The room; disposed with this.</param>
    private DigestSession(PaintedRoom room) => this.room = room;

    /// <summary>Reads a value's first Digest challenge and does something with it.</summary>
    /// <typeparam name="T">What that gives.</typeparam>
    /// <param name="value">The WWW-Authenticate value, Latin-1.</param>
    /// <param name="use">Called with the challenge, whose pointers are good until it returns.</param>
    /// <param name="flags">Flags added to the challenge's (HTTPASM_CHALLENGE_PROXY).</param>
    /// <returns>Its answer.</returns>
    /// <exception cref="Xunit.Sdk.XunitException">The value holds no challenge of the scheme.</exception>
    public static T WithChallenge<T>(string value, Func<nint, T> use, uint flags = 0)
    {
        using var guard = new PaintedRoom(value.Length);
        Encoding.Latin1.GetBytes(value, guard.Span);
        nuint offset = 0;
        Challenge c;
        while (Native.ChallengeNext(guard.At, (nuint)value.Length, &offset, &c) == 1)
        {
            if (c.Id == 2)
            {
                c.Flags |= flags;
                return use((nint)(&c));
            }
        }

        Assert.Fail("no Digest challenge: " + value);
        return default!;
    }

    /// <summary>Makes a session, or says why there is none.</summary>
    /// <param name="value">The WWW-Authenticate value that holds the challenge, Latin-1.</param>
    /// <param name="user">The user name.</param>
    /// <param name="password">The password.</param>
    /// <param name="random">What the cnonce is made of.</param>
    /// <param name="error">0, or the error.</param>
    /// <param name="proxy">Whether the challenge is a proxy's.</param>
    /// <returns>The session; null with an error, the memory then untouched.</returns>
    /// <exception cref="Xunit.Sdk.XunitException">A room of one octet less than httpasm_digest_size says was taken, or a refusal
    /// wrote something.</exception>
    public static DigestSession? Make(string value, byte[] user, byte[] password, byte[] random, out int error, bool proxy = false)
    {
        int result = 0;
        DigestSession? made = WithChallenge<DigestSession?>(value, challenge =>
        {
            var c = (Challenge*)challenge;
            // (Rounded up to the 8 octets a session is aligned to: the few behind its size are checked to stay as they were.)
            nuint size = Native.DigestSize(c, (nuint)user.Length);
            int rounded = (int)((size + 7) & ~(nuint)7);
            var memory = new PaintedRoom(rounded);
            using PaintedRoom u = new(user.Length), p = new(password.Length), r = new(random.Length);
            user.CopyTo(u.Span);
            password.CopyTo(p.Span);
            random.CopyTo(r.Span);
            result = Native.DigestInit(memory.At, size, c, u.At, (nuint)user.Length, p.At, (nuint)password.Length, r.At, (nuint)random.Length);
            Assert.True(memory.Span[(int)size..].IndexOfAnyExcept((byte)0xA5) < 0, "written past the size it said");
            if (result != 0)
            {
                Assert.True(memory.Span.IndexOfAnyExcept((byte)0xA5) < 0, "refused, and written all the same");
                memory.Dispose();
                return null;
            }

            using var small = new PaintedRoom(rounded);
            Assert.Equal(-66, Native.DigestInit(small.At, size - 1, c, u.At, (nuint)user.Length, p.At, (nuint)password.Length, r.At, (nuint)random.Length));
            Assert.True(small.Span.IndexOfAnyExcept((byte)0xA5) < 0, "too small, and written all the same");
            return new DigestSession(memory);
        }, proxy ? 2u : 0u);
        error = result;
        return made;
    }

    /// <summary>Makes a session that must be made.</summary>
    /// <param name="value">The WWW-Authenticate value.</param>
    /// <param name="user">The user name, written in UTF-8.</param>
    /// <param name="password">The password, written in UTF-8.</param>
    /// <param name="cnonce">The cnonce wanted: the Base64 text of 12 octets or more.</param>
    /// <returns>The session.</returns>
    /// <exception cref="Xunit.Sdk.XunitException">It was refused.</exception>
    public static DigestSession Make(string value, string user, string password, string cnonce)
    {
        DigestSession? made = Make(value, Encoding.UTF8.GetBytes(user), Encoding.UTF8.GetBytes(password), Convert.FromBase64String(cnonce), out int error);
        Assert.Equal(0, error);
        return made!;
    }

    /// <summary>One request, as it was answered.</summary>
    /// <param name="Text">The field's value, Latin-1; "" where an error was returned.</param>
    /// <param name="Result">The octets, or the error.</param>
    /// <param name="Count">The nonce count it was given.</param>
    /// <param name="Qop">The qop it was answered with.</param>
    /// <param name="Method">The method.</param>
    /// <param name="Target">The request-target.</param>
    internal sealed record Answered(string Text, long Result, uint Count, uint Qop, string Method, string Target);

    /// <summary>Writes one request's credentials into a room of exactly their length, after one an octet smaller was refused.</summary>
    /// <param name="method">The method.</param>
    /// <param name="target">The request-target, Latin-1.</param>
    /// <param name="content">The content, for auth-int; null: no digest of it is given.</param>
    /// <returns>What came.</returns>
    /// <exception cref="Xunit.Sdk.XunitException">A length or a room is not kept to.</exception>
    public Answered Write(string method, string target, byte[]? content = null)
    {
        using PaintedRoom m = new(method.Length), t = new(target.Length), d = new(32);
        Encoding.Latin1.GetBytes(method, m.Span);
        Encoding.Latin1.GetBytes(target, t.Span);
        DigestRequest request = new()
        {
            Method = m.At, MethodLength = (uint)method.Length, Target = t.At, TargetLength = (uint)target.Length,
            Content = content is null ? null : ContentDigest(content, d), Count = 77, Qop = 77,
        };
        int most = (int)Native.DigestTextLength(Pointer, (nuint)target.Length);
        long probe = 0;
        // The exact length: the first room that is taken, from too small a one up. (Auth's is four octets shorter than auth-int's.)
        int length = most - 5;
        for (; probe == 0 && length <= most; length++)
        {
            using var small = new PaintedRoom(length);
            probe = Native.DigestWrite(Pointer, &request, small.At, (nuint)length);
            if (probe == 0)
            {
                Assert.True(small.Span.IndexOfAnyExcept((byte)0xA5) < 0 && request.Count == 77, "too small, and written all the same");
            }
            else
            {
                Assert.True(probe < 0 || probe == length, $"{probe} octets, in the first room that was large enough, of {length}");
                Assert.True(probe > 0 || (small.Span.IndexOfAnyExcept((byte)0xA5) < 0 && request.Count == 77), "refused, and written all the same");
                return new Answered(probe < 0 ? "" : Encoding.Latin1.GetString(small.At, length), probe, request.Count, request.Qop, method, target);
            }
        }

        Assert.Fail($"no room of up to {most} octets was large enough");
        return null!;
    }

    /// <summary>The digest of a content by the session's hash, through the three functions, in two pieces.</summary>
    /// <param name="content">The content.</param>
    /// <param name="into">32 octets of room.</param>
    /// <returns>The room.</returns>
    private byte* ContentDigest(byte[] content, PaintedRoom into)
    {
        Sha512Context h;
        using var c = new PaintedRoom(content.Length);
        content.CopyTo(c.Span);
        nuint half = (nuint)content.Length / 2;
        Native.DigestContentInit(Pointer, &h);
        Native.DigestContentUpdate(Pointer, &h, c.At, half);
        Native.DigestContentUpdate(Pointer, &h, c.At + half, (nuint)content.Length - half);
        Native.DigestContentFinal(Pointer, &h, into.At);
        return into.At;
    }

    /// <summary>Whether an Authentication-Info value proves, for a request answered here, that the server knows the password.</summary>
    /// <param name="answered">The request.</param>
    /// <param name="info">The value, Latin-1.</param>
    /// <param name="content">The answer's content; null: no digest of it is given.</param>
    /// <returns>httpasm_digest_verify's answer.</returns>
    public int Verify(Answered answered, string info, byte[]? content = null)
    {
        using PaintedRoom t = new(answered.Target.Length), i = new(info.Length), d = new(32);
        Encoding.Latin1.GetBytes(answered.Target, t.Span);
        Encoding.Latin1.GetBytes(info, i.Span);
        // (The method is no part of a server's proof: an address that is not mapped says that it is not read.)
        DigestRequest request = new()
        {
            Method = (byte*)8, MethodLength = 3, Target = t.At, TargetLength = (uint)answered.Target.Length,
            Content = content is null ? null : ContentDigest(content, d), Count = answered.Count, Qop = answered.Qop,
        };
        return Native.DigestVerify(Pointer, &request, i.At, (nuint)info.Length);
    }

    /// <summary>The session after this one, by an Authentication-Info value.</summary>
    /// <param name="info">The value, Latin-1.</param>
    /// <param name="result">httpasm_digest_next's answer.</param>
    /// <returns>The session, or null where none was made, its memory then untouched.</returns>
    /// <exception cref="Xunit.Sdk.XunitException">A room is not kept to.</exception>
    public DigestSession? Next(string info, out int result)
    {
        using var i = new PaintedRoom(info.Length);
        Encoding.Latin1.GetBytes(info, i.Span);
        nuint size = Native.DigestNextSize(Pointer, (nuint)info.Length);
        int rounded = (int)((size + 7) & ~(nuint)7);
        var memory = new PaintedRoom(rounded);
        result = Native.DigestNext(Pointer, i.At, (nuint)info.Length, memory.At, size);
        Assert.True(memory.Span[(int)size..].IndexOfAnyExcept((byte)0xA5) < 0, "written past the size it said");
        if (result != 1)
        {
            Assert.True(memory.Span.IndexOfAnyExcept((byte)0xA5) < 0, "none made, and written all the same");
            memory.Dispose();
            return null;
        }

        using var small = new PaintedRoom(rounded);
        Assert.Equal(-66, Native.DigestNext(Pointer, i.At, (nuint)info.Length, small.At, size - 1));
        Assert.True(small.Span.IndexOfAnyExcept((byte)0xA5) < 0, "too small, and written all the same");
        return new DigestSession(memory);
    }

    /// <summary>Whether a target lies in the session's protection space.</summary>
    /// <param name="origin">The origin.</param>
    /// <param name="target">The path and query.</param>
    /// <returns>The answer.</returns>
    public bool Covers(string origin, string target)
    {
        using PaintedRoom o = new(origin.Length), t = new(target.Length);
        Encoding.Latin1.GetBytes(origin, o.Span);
        Encoding.Latin1.GetBytes(target, t.Span);
        int answer = Native.DigestCovers(Pointer, o.At, (nuint)origin.Length, t.At, (nuint)target.Length);
        Assert.InRange(answer, 0, 1);
        return answer == 1;
    }

    /// <summary>Wipes the session (httpasm_digest_wipe) and gives its memory back.</summary>
    /// <exception cref="Xunit.Sdk.XunitException">Something of the session was left.</exception>
    public void Dispose()
    {
        Native.DigestWipe(Pointer);
        // Whatever a session wrote is zeros now; what it never wrote is paint still.
        Assert.True(room.Span.IndexOfAnyExcept((byte)0, (byte)0xA5) < 0, "a wipe that left something");
        room.Dispose();
    }
}
