using System.Net.Http;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using HttpAsm.Net.Http.Interop;

namespace HttpAsm.Net.Http.Stages;

/// <summary>
/// (C5) A Digest authentication session (RFC 7616 3.6; httpasm.h's httpasm_digest): one challenge, one user and password, any number of requests, each
/// answered with the next count of the server's nonce. In native memory, for it is as good as the password: whoever has it can answer in the user's
/// name, and memory of .NET's moves, leaving copies behind.
/// </summary>
/// <remarks>
/// Any number of threads may answer in one at once. It is counted who holds it (<see cref="TryHold"/>, <see cref="Release"/>), and the last one wipes and frees
/// it: a request may check an answer in a session that a newer one has taken the place of. Footgun: every other member is for a holder alone. One that
/// is forgotten is wiped when the garbage collector finds it.
/// </remarks>
internal sealed unsafe class DigestSession
{
    /// <summary>The random octets a session is made with: as many as the library uses.</summary>
    private const int RandomOctets = 48;

    /// <summary>The native session; 0 once freed.</summary>
    private nint _session;

    /// <summary>Who holds it; at 0 it is gone, for good.</summary>
    private int _holders = 1;

    /// <summary>A session over memory that belongs to it from now on.</summary>
    /// <param name="session">The memory, a session made in it.</param>
    /// <param name="space">See <see cref="Space"/>.</param>
    /// <param name="depth">See <see cref="Depth"/>.</param>
    private DigestSession(nint session, string space, int depth)
    {
        _session = session;
        (Space, Depth) = (space, depth);
        WantsContent = Native.DigestQop(session) == Native.DigestAuthInt;
    }

    /// <summary>What tells the server's protection spaces apart: the challenge's realm and its domain, as they came. Of two sessions with the same credentials and the same space,
    /// the newer one does for both.</summary>
    internal string Space { get; }

    /// <summary>How deep the space lies: the characters of the longest path that the challenge's domain names, 0 where it names none and means the whole origin. Of two sessions that cover a request the deeper one is the
    /// closer one; where a domain names several places, its longest path stands for all of them.</summary>
    internal int Depth { get; }

    /// <summary>Whether the server takes no answer that leaves the content out (qop=auth-int alone): <see cref="Write"/> then needs its digest.</summary>
    internal bool WantsContent { get; }

    /// <summary>Makes a session of a challenge.</summary>
    /// <param name="challenge">The challenge, and the credentials for it: neither is needed any more afterwards.</param>
    /// <param name="composed">The server asks for UTF-8, and expects Unicode's form C then (RFC 7616 4).</param>
    /// <returns>The session, held by the caller; null for what cannot be answered: a user name with a colon or a control character.</returns>
    /// <exception cref="HttpRequestException">The kernel gives no random octets: with others, a server could choose all that the password is hashed with.</exception>
    internal static DigestSession? Create(in AuthenticationHelper.AuthenticationChallenge challenge, bool composed)
    {
        using var user = new SecretText(challenge.Credential.UserName, composed, stackalloc byte[SecretText.OnStack]);
        using var password = new SecretText(challenge.Credential.Password, composed, stackalloc byte[SecretText.OnStack]);
        var random = stackalloc byte[RandomOctets];
        var refused = Native.Random(random, RandomOctets);
        if (refused != 0)
            throw new HttpRequestException(HttpRequestError.UserAuthenticationError, $"No answer to the server's Digest challenge could be made: the kernel gave no random octets (error {refused}).");
        nint memory = 0;
        try
        {
            fixed (byte* scheme = "Digest"u8)
            fixed (byte* text = challenge.ChallengeData)
            fixed (byte* u = user.Octets)
            fixed (byte* p = password.Octets)
            {
                var native = Describe(scheme, text, challenge);
                var size = Native.DigestSize(&native, (nuint)user.Octets.Length);
                if (size == nuint.MaxValue)
                    return null;
                memory = (nint)NativeMemory.Alloc(size);
                if (Native.DigestInit(memory, size, &native, u, (nuint)user.Octets.Length, p, (nuint)password.Octets.Length, random, RandomOctets) != 0)
                    return null;
                var session = new DigestSession(memory, SpaceOf(text, native.TextLength, out var depth), depth);
                memory = 0;                                                 // the session's from now on
                return session;
            }
        }
        finally
        {
            // (a refused one is untouched: there is nothing to wipe in it)
            NativeMemory.Free((void*)memory);
            CryptographicOperations.ZeroMemory(new Span<byte>(random, RandomOctets));
        }
    }

    /// <summary>A Digest challenge as the library takes it.</summary>
    /// <param name="scheme">The scheme's name, pinned.</param>
    /// <param name="text">The challenge's parameters, pinned.</param>
    /// <param name="challenge">The challenge they are of.</param>
    /// <returns>It, valid as long as the pins.</returns>
    internal static HttpAsmChallenge Describe(byte* scheme, byte* text, in AuthenticationHelper.AuthenticationChallenge challenge) => new()
    {
        Scheme = scheme,
        SchemeLength = 6,
        Text = text,
        TextLength = (uint)(challenge.ChallengeData?.Length ?? 0),
        Id = Native.AuthDigest,
        Flags = challenge.Flags,
    };

    /// <summary>A challenge's realm and domain, as <see cref="Space"/> keeps them.</summary>
    /// <param name="text">The challenge's parameters.</param>
    /// <param name="length">Their octets.</param>
    /// <param name="depth">Receives what <see cref="Depth"/> keeps.</param>
    /// <returns>The two, a line each; both empty where the challenge names neither.</returns>
    private static string SpaceOf(byte* text, uint length, out int depth)
    {
        const uint Realm = 1, Domain = 2;                                   // HTTPASM_AUTH_PARAM_*
        string realm = "", domain = "";
        nuint offset = 0;
        HttpAsmAuthParam param;
        while (Native.AuthParamNext(text, length, &offset, &param) == 1)
        {
            if (param.Id == Realm)
                realm = Encoding.Latin1.GetString(param.Value, (int)param.ValueLength);
            else if (param.Id == Domain)
                domain = Encoding.Latin1.GetString(param.Value, (int)param.ValueLength);
        }
        depth = 0;
        foreach (var part in domain.AsSpan().Split(' '))
        {
            var uri = domain.AsSpan(part);
            if (uri.IndexOf("://") is >= 0 and var scheme)
            {
                // (a URI with its origin in front: its path begins at the slash behind that, and is "/" without one)
                uri = uri[(scheme + 3)..];
                var path = uri.IndexOf('/');
                uri = path < 0 ? "/" : uri[path..];
            }
            depth = Math.Max(depth, uri.Length);
        }
        return $"{realm}\n{domain}";
    }

    /// <summary>One more holder.</summary>
    /// <returns>False where the last one let go before: the session is gone.</returns>
    internal bool TryHold()
    {
        var holders = Volatile.Read(ref _holders);
        while (holders > 0)
        {
            var seen = Interlocked.CompareExchange(ref _holders, holders + 1, holders);
            if (seen == holders)
                return true;
            holders = seen;
        }
        return false;
    }

    /// <summary>A holder lets go; the last one wipes the session.</summary>
    internal void Release()
    {
        if (Interlocked.Decrement(ref _holders) != 0)
            return;
        GC.SuppressFinalize(this);
        Free();
    }

    /// <summary>A session that nobody let go, of a handler that nobody disposed.</summary>
    ~DigestSession() => Free();

    /// <summary>Wipes the session and gives its memory back.</summary>
    private void Free()
    {
        if (_session == 0)
            return;
        Native.DigestWipe(_session);
        NativeMemory.Free((void*)_session);
        _session = 0;
    }

    /// <summary>Writes the credentials of one request: the field's value (<see cref="DigestValue"/>). Each one uses up one count of the nonce, whether or not the request is ever sent.</summary>
    /// <param name="method">The request's method.</param>
    /// <param name="target">Its target: what goes as uri.</param>
    /// <param name="content">Its content's digest (<see cref="DigestContentStream"/>), or null.</param>
    /// <param name="room">Where to.</param>
    /// <param name="most">Where the room is too small, how much will do.</param>
    /// <param name="count">Receives the count it got, where one was written.</param>
    /// <param name="qop">Receives the quality of protection it got, likewise.</param>
    /// <returns>The value's octets; 0 where the room is too small; below 0 for none: the nonce was counted to its end, or the server wants the content's digest and there is none.</returns>
    internal int Write(byte[] method, byte[] target, byte[]? content, Span<byte> room, out int most, ref uint count, ref uint qop)
    {
        most = 0;
        var length = Native.DigestTextLength(_session, (nuint)target.Length);
        if (length > (nuint)Array.MaxLength)
            return -1;
        most = (int)length;
        long written;
        fixed (byte* m = method)
        fixed (byte* u = target)
        fixed (byte* c = content)
        fixed (byte* r = room)
        {
            var request = new HttpAsmDigestRequest { Method = m, MethodLength = (uint)method.Length, Target = u, TargetLength = (uint)target.Length, Content = c };
            written = Native.DigestWrite(_session, &request, r, (nuint)room.Length);
            if (written > 0)
                (count, qop) = (request.Count, request.Qop);
        }
        GC.KeepAlive(this);
        return (int)written;
    }

    /// <summary>The session for the requests after one that was let in, by what its answer says (RFC 7616 3.5).</summary>
    /// <param name="method">That request's method.</param>
    /// <param name="target">Its target.</param>
    /// <param name="count">The count it got.</param>
    /// <param name="qop">The quality of protection it got.</param>
    /// <param name="information">The answer's Authentication-Info values.</param>
    /// <returns>A session held for the caller: this one, or the one with the next nonce; null where the proof is wrong.</returns>
    internal DigestSession? After(byte[] method, byte[] target, uint count, uint qop, byte[][] information)
    {
        foreach (var line in information)
        {
            nint memory = 0;
            try
            {
                fixed (byte* m = method)
                fixed (byte* u = target)
                fixed (byte* i = line)
                {
                    // Without the answer's content, whose end has not come yet: a proof that covers it (auth-int) counts as none.
                    var request = new HttpAsmDigestRequest { Method = m, MethodLength = (uint)method.Length, Target = u, TargetLength = (uint)target.Length, Count = count, Qop = qop };
                    if (Native.DigestVerify(_session, &request, i, (nuint)line.Length) == Native.DigestProofWrong)
                        return null;
                    var size = Native.DigestNextSize(_session, (nuint)line.Length);
                    if (size == nuint.MaxValue)
                        continue;
                    memory = (nint)NativeMemory.Alloc(size);
                    if (Native.DigestNext(_session, i, (nuint)line.Length, memory, size) != 1)
                        continue;
                    var next = new DigestSession(memory, Space, Depth);
                    memory = 0;                                             // that one's from now on
                    return next;
                }
            }
            finally
            {
                NativeMemory.Free((void*)memory);
                GC.KeepAlive(this);
            }
        }
        return TryHold() ? this : null;
    }

    /// <summary>Whether a request may carry the session's credentials unasked: whether it lies in the space that the challenge named.</summary>
    /// <param name="origin">The origin that gave the challenge, as RFC 6454 6.2 writes it.</param>
    /// <param name="target">The request's path and query.</param>
    /// <returns>True when it does.</returns>
    internal bool Covers(ReadOnlySpan<byte> origin, ReadOnlySpan<byte> target)
    {
        fixed (byte* o = origin)
        fixed (byte* t = target)
        {
            var covers = Native.DigestCovers(_session, o, (nuint)origin.Length, t, (nuint)target.Length) == 1;
            GC.KeepAlive(this);
            return covers;
        }
    }

    /// <summary>Begins a content's digest.</summary>
    /// <param name="hash">The running hash, pinned.</param>
    internal void BeginContent(HttpAsmContentHash* hash)
    {
        Native.DigestContentInit(_session, hash);
        GC.KeepAlive(this);
    }

    /// <summary>Feeds the content's next octets.</summary>
    /// <param name="hash">The running hash, pinned.</param>
    /// <param name="octets">The octets.</param>
    internal void AddContent(HttpAsmContentHash* hash, ReadOnlySpan<byte> octets)
    {
        fixed (byte* o = octets)
            Native.DigestContentUpdate(_session, hash, o, (nuint)octets.Length);
        GC.KeepAlive(this);
    }

    /// <summary>Ends a content's digest.</summary>
    /// <param name="hash">The running hash, pinned; wiped.</param>
    /// <returns>The digest, as <see cref="Write"/> takes it.</returns>
    internal byte[] EndContent(HttpAsmContentHash* hash)
    {
        var digest = new byte[Native.ContentDigestMost];
        fixed (byte* d = digest)
            Native.DigestContentFinal(_session, hash, d);
        GC.KeepAlive(this);
        return digest;
    }
}

/// <summary>(C5) What a content writes itself into for its digest: every octet is hashed and none is kept.</summary>
/// <param name="session">The session whose hash it is, held for as long as this lives.</param>
internal sealed unsafe class DigestContentStream(DigestSession session) : Stream
{
    /// <summary>The running hash.</summary>
    private HttpAsmContentHash _hash = Begin(session);

    /// <summary>A hash that has seen nothing yet.</summary>
    /// <param name="session">The session.</param>
    /// <returns>It.</returns>
    private static HttpAsmContentHash Begin(DigestSession session)
    {
        HttpAsmContentHash hash;
        session.BeginContent(&hash);
        return hash;
    }

    /// <summary>The digest of all that was written; nothing may be written after it.</summary>
    /// <returns>It.</returns>
    internal byte[] Final()
    {
        fixed (HttpAsmContentHash* hash = &_hash)
            return session.EndContent(hash);
    }

    /// <summary>Hashes octets.</summary>
    /// <param name="buffer">They.</param>
    public override void Write(ReadOnlySpan<byte> buffer)
    {
        fixed (HttpAsmContentHash* hash = &_hash)
            session.AddContent(hash, buffer);
    }

    /// <summary>Hashes octets.</summary>
    /// <param name="buffer">The array.</param>
    /// <param name="offset">The first octet's index.</param>
    /// <param name="count">How many.</param>
    /// <exception cref="ArgumentOutOfRangeException">offset and count lie outside buffer.</exception>
    public override void Write(byte[] buffer, int offset, int count) => Write(buffer.AsSpan(offset, count));

    /// <summary>Hashes octets, at once: a hash waits for nothing, and <see cref="Stream"/>'s own version would go by the pool.</summary>
    /// <param name="buffer">They.</param>
    /// <param name="cancellationToken">Looked at first.</param>
    /// <returns>A completed task.</returns>
    public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
    {
        if (cancellationToken.IsCancellationRequested)
            return ValueTask.FromCanceled(cancellationToken);
        Write(buffer.Span);
        return ValueTask.CompletedTask;
    }

    /// <summary>Hashes octets, at once.</summary>
    /// <param name="buffer">The array.</param>
    /// <param name="offset">The first octet's index.</param>
    /// <param name="count">How many.</param>
    /// <param name="cancellationToken">Looked at first.</param>
    /// <returns>A completed task.</returns>
    /// <exception cref="ArgumentOutOfRangeException">offset and count lie outside buffer.</exception>
    public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
        WriteAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    /// <summary>False: it is written alone.</summary>
    public override bool CanRead => false;

    /// <summary>False.</summary>
    public override bool CanSeek => false;

    /// <summary>True.</summary>
    public override bool CanWrite => true;

    /// <summary>Not supported.</summary>
    /// <exception cref="NotSupportedException">Always.</exception>
    public override long Length => throw new NotSupportedException();

    /// <summary>Not supported.</summary>
    /// <exception cref="NotSupportedException">Always.</exception>
    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    /// <summary>Nothing waits to be flushed.</summary>
    public override void Flush()
    {
    }

    /// <summary>Not supported.</summary>
    /// <param name="buffer">Unused.</param>
    /// <param name="offset">Unused.</param>
    /// <param name="count">Unused.</param>
    /// <returns>Never.</returns>
    /// <exception cref="NotSupportedException">Always.</exception>
    public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

    /// <summary>Not supported.</summary>
    /// <param name="offset">Unused.</param>
    /// <param name="origin">Unused.</param>
    /// <returns>Never.</returns>
    /// <exception cref="NotSupportedException">Always.</exception>
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    /// <summary>Not supported.</summary>
    /// <param name="value">Unused.</param>
    /// <exception cref="NotSupportedException">Always.</exception>
    public override void SetLength(long value) => throw new NotSupportedException();
}
