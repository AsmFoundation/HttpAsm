using System.Buffers.Text;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using HttpAsm.Net.Http.Interop;

namespace HttpAsm.Net.Http.Stages;

/// <summary>
/// (C5) What an Authorization or a Proxy-Authorization field says: not its octets but what they are made of, so that they are written where they are needed, into a head that is about to go out
/// (<see cref="Internal.RequestScratch.Encode"/>), and are wiped there once the library has read it.
/// </summary>
/// <remarks>
/// <para>
/// Kept as octets, Basic's value would be the password in the clear for as long as its request waits for an answer, minutes maybe, and in an array that the garbage collector moves: each move leaves a copy behind that nobody can wipe.
/// (Until 2026-12-25 it was: HttpClientCredentialsMemoryTests found such copies.)
/// </para>
/// <para>
/// A value is written once for each sending. So a request that goes again has one of its own, as Digest wants it, whose server takes a count that comes twice for a replay; and Basic's says what the program's object says at that moment.
/// </para>
/// </remarks>
internal abstract class AuthorizationValue
{
    /// <summary>The octets of the stack that a value is tried in first, where it is no head's yet (<see cref="TryWrite"/>). Most values are a few hundred long; Kerberos' tokens may be thousands.</summary>
    private const int OnStack = 1024;

    /// <summary>Writes the value, its scheme in front.</summary>
    /// <param name="room">Where to: memory that the garbage collector does not move, and that the caller wipes.</param>
    /// <param name="most">Where the room is too small, how much will do; without a meaning otherwise.</param>
    /// <returns>Its octets. 0: the room is too small, and nothing was written. Below 0: there is no value, and the field is left out.</returns>
    internal abstract int Write(Span<byte> room, out int most);

    /// <summary>The value on its own, for a CONNECT, which the engine writes itself (<see cref="ProxyAuthentication.AnswerTunnelAsync"/>).</summary>
    /// <returns>It, in an array that is never moved, for whoever gets it to wipe; null where there is none.</returns>
    internal byte[]? ToArray()
    {
        if (!TryWrite(stackalloc byte[OnStack], out var written))
            return null;
        var value = GC.AllocateUninitializedArray<byte>(written.Length, pinned: true);
        written.CopyTo(value);
        CryptographicOperations.ZeroMemory(written);
        return value;
    }

    /// <summary>Whether there is a value: it is written once for nothing, and wiped.</summary>
    /// <returns>False where the field would be left out.</returns>
    protected bool IsThere()
    {
        var there = TryWrite(stackalloc byte[OnStack], out var written);
        CryptographicOperations.ZeroMemory(written);
        return there;
    }

    /// <summary>Writes the value wherever it fits.</summary>
    /// <param name="room">Room on the caller's stack.</param>
    /// <param name="written">Receives the value, for the caller to wipe: in the room, or in an array that is never moved.</param>
    /// <returns>False where there is none.</returns>
    private bool TryWrite(Span<byte> room, out Span<byte> written)
    {
        int length;
        while ((length = Write(room, out var most)) == 0)
            room = GC.AllocateUninitializedArray<byte>(most, pinned: true);
        written = length < 0 ? default : room[..length];
        return length > 0;
    }
}

/// <summary>(C5) Basic's (RFC 7617): a name and a password in Base64, and so for anybody to read who sees it.</summary>
/// <param name="credential">The program's object. It is read each time the value is written, so a change of it counts at once.</param>
/// <param name="composed">The server asks for UTF-8 (charset="UTF-8"), and expects Unicode's form C then (RFC 7617 2.1).</param>
internal sealed class BasicValue(NetworkCredential credential, bool composed) : AuthorizationValue
{
    /// <summary>The value for some credentials, where Basic can carry them.</summary>
    /// <param name="credential">The credentials.</param>
    /// <param name="composed">See the constructor.</param>
    /// <returns>It; null for a name with a colon, after which the server would read the password, and for a control character in either: there is nothing to answer with, and the 401 is the program's.</returns>
    internal static BasicValue? For(NetworkCredential credential, bool composed)
    {
        // (the library says so when it writes the value: once for nothing, at a challenge alone, rather than a rule of our own beside its)
        var value = new BasicValue(credential, composed);
        return value.IsThere() ? value : null;
    }

    /// <summary>The program's object: whoever has another one now has other credentials.</summary>
    internal NetworkCredential Credential => credential;

    /// <inheritdoc/>
    /// <remarks>A name with a domain goes as "domain\user", .NET's form of it.</remarks>
    internal override unsafe int Write(Span<byte> room, out int most)
    {
        using var user = new SecretText(!string.IsNullOrEmpty(credential.Domain) ? credential.Domain + "\\" + credential.UserName : credential.UserName, composed, stackalloc byte[SecretText.OnStack]);
        using var password = new SecretText(credential.Password, composed, stackalloc byte[SecretText.OnStack]);
        var length = Native.BasicTextLength((nuint)user.Octets.Length, (nuint)password.Octets.Length);
        most = 0;
        if (length > (nuint)Array.MaxLength)
            return -1;
        most = (int)length;
        fixed (byte* r = room)
        fixed (byte* u = user.Octets)
        fixed (byte* p = password.Octets)
            return (int)Native.BasicWrite(r, (nuint)room.Length, u, (nuint)user.Octets.Length, p, (nuint)password.Octets.Length);
    }
}

/// <summary>
/// (C5) Digest's (RFC 7616): one request's answer in a session, and what the proof in the server's own answer is checked by. It holds the session, which somebody else may drop meanwhile, until <see cref="Dispose"/>.
/// </summary>
/// <remarks>Disposed once, by whoever made it. A head that is written after that, as a content may still write itself whose request was given up, gets no value.</remarks>
internal sealed class DigestValue : AuthorizationValue, IDisposable
{
    /// <summary>The session, held.</summary>
    private readonly DigestSession _session;

    /// <summary>The request's method and target, which the answer covers.</summary>
    private readonly byte[] _method, _target;

    /// <summary>The digest of its content, for a server that wants that covered too; else null.</summary>
    private readonly byte[]? _content;

    /// <summary>What the value written last was given: the nonce's count, and the quality of protection.</summary>
    private uint _count, _qop;

    /// <summary>For <see cref="For"/>.</summary>
    /// <param name="session">The session, held for this object.</param>
    /// <param name="method">The method.</param>
    /// <param name="target">The target.</param>
    /// <param name="content">The content's digest, or null.</param>
    private DigestValue(DigestSession session, string method, string target, byte[]? content) =>
        (_session, _method, _target, _content) = (session, Encoding.ASCII.GetBytes(method), Encoding.ASCII.GetBytes(target), content);

    /// <summary>A request's answer in a session.</summary>
    /// <param name="session">The session.</param>
    /// <param name="method">The request's method, "CONNECT" for a tunnel's.</param>
    /// <param name="target">What goes as uri.</param>
    /// <param name="content">Its content's digest (<see cref="DigestContentStream"/>), where <see cref="DigestSession.WantsContent"/>; else null.</param>
    /// <returns>It, for the caller to dispose; null for a session that was dropped meanwhile.</returns>
    internal static DigestValue? For(DigestSession session, string method, string target, byte[]? content) =>
        session.TryHold() ? new DigestValue(session, method, target, content) : null;

    /// <inheritdoc/>
    /// <remarks>Each value uses up one count of the nonce, whether or not its request is ever sent. A nonce that was counted to its end has none left: the request goes without, and is refused with a new one.</remarks>
    internal override int Write(Span<byte> room, out int most)
    {
        most = 0;
        // (held once more for this call: who made this object may put it away meanwhile, on another thread)
        if (!_session.TryHold())
            return -1;
        try
        {
            return _session.Write(_method, _target, _content, room, out most, ref _count, ref _qop);
        }
        finally
        {
            _session.Release();
        }
    }

    /// <summary>
    /// Reads what the server says of the session for the requests to come (Authentication-Info, or a proxy's field; RFC 7616 3.5): the next nonce, and its proof that it knows the password too.
    /// </summary>
    /// <param name="information">The fields' values, of the answer that let the request in.</param>
    /// <returns>
    /// The session for the requests after this one, held for whoever gets it: another one where the server named its next nonce, else this one. Null where the proof is wrong: whoever answered does not know the password, or answered another
    /// request. The answer is the program's all the same, for the RFC names no consequence and a server need not prove anything; but nothing is learnt from it, and the session ends.
    /// </returns>
    internal DigestSession? ReadInformation(byte[][] information) => _session.After(_method, _target, _count, _qop, information);

    /// <summary>Lets the session go.</summary>
    public void Dispose() => _session.Release();
}

/// <summary>(C5) A message of NTLM's or Negotiate's: its token in Base64.</summary>
/// <param name="scheme">The scheme's name.</param>
/// <param name="token">What <see cref="System.Net.Security.NegotiateAuthentication"/> made. Footgun: it is not wiped, for it may be the conversation's own: .NET's NTLM keeps its first message, and hashes it into its last.</param>
internal sealed class TokenValue(string scheme, byte[] token) : AuthorizationValue
{
    /// <inheritdoc/>
    internal override int Write(Span<byte> room, out int most)
    {
        most = scheme.Length + 1 + Base64.GetMaxEncodedToUtf8Length(token.Length);
        if (room.Length < most)
            return 0;
        Encoding.ASCII.GetBytes(scheme, room);
        room[scheme.Length] = (byte)' ';
        Base64.EncodeToUtf8(token, room[(scheme.Length + 1)..], out _, out var written);
        return scheme.Length + 1 + written;
    }
}
