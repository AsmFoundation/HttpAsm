using System.Security.Cryptography;
using HttpAsm.Net.Http.Internal;

namespace HttpAsm.Net.Http.Stages;

/// <summary>
/// (C5) One request on its way to one place, however often it is sent there: what its first sending and every one that answers a challenge have in common. The code that answers a 401 or a 407 writes what the next sending needs, the engine
/// tells what the last answer left. A redirect's next hop gets a new one, so that nothing meant for one place ever goes to another.
/// </summary>
/// <remarks>
/// <para>
/// It is a parameter, not a mark on the request (<see cref="RequestMarks"/>): a handler without credentials passes null and pays nothing, a program cannot read a password out of its own request's options, and nothing has to be taken back.
/// The credentials are not written into <see cref="HttpRequestMessage.Headers"/> either, as .NET's handler writes them: there they would stand in every log of <see cref="HttpResponseMessage.RequestMessage"/>, go to the next origin after a
/// redirect unless somebody thought of it, and stay in memory as strings that nobody can wipe.
/// </para>
/// <para>
/// Who makes one ends it (<see cref="Dispose"/>), whatever became of the request: a connection that is still kept goes back to its pool, and the credentials are wiped. Not thread-safe, and it need not be: one sending at a time, and the engine
/// writes here only before it completes that sending.
/// </para>
/// </remarks>
internal sealed class RequestHop : IDisposable
{
    /// <summary>
    /// Where the request goes, chosen at the first sending - the address, the protocol, the proxy that leads there - and kept for the others: <see cref="HttpConnectionHandler"/>'s alone. Chosen anew, a second sending might go
    /// another way, where neither the connection of the answer before nor whoever asked in it would be found.
    /// </summary>
    internal Origin? Place { get; set; }

    /// <summary>
    /// The value of the Authorization field, for every sending from now on until another one is set (<see cref="Authorize"/>): it goes in the place of the field the program wrote, if it wrote one. Null: that one goes, or none.
    /// </summary>
    internal byte[]? Authorization { get; private set; }

    /// <summary>The same for a proxy that reads the request: Proxy-Authorization's value.</summary>
    internal byte[]? ProxyAuthorization { get; private set; }

    /// <summary>
    /// The connection that the next sending goes over, or over none at all; null: over any. That sending takes it (<see cref="Begin"/>), and names it for itself alone: the one after goes over any connection again unless this is set anew.
    /// </summary>
    internal KeptConnection? Connection { get; set; }

    /// <summary>
    /// The connection the last answer came over, where that answer has a word of NTLM's or Negotiate's and the connection lives on: it waits for the next message once the answer was read to its end, or, after the server's last word, for a look at that
    /// one. Null in every other case, among them an answer that closes its connection and one over HTTP/2 or HTTP/3. Who has no next message leaves it here: the next sending, or the hop's end, gives it back.
    /// </summary>
    internal KeptConnection? Kept { get; set; }

    /// <summary>What binds a token to the TLS connection that the last answer came over (RFC 5929's tls-server-end-point, the hash of the server's certificate), told with a challenge of NTLM's or Negotiate's; null: nothing does, for the connection is in the
    /// clear, or the certificate is one the RFC gives no hash to.</summary>
    internal byte[]? EndPoint { get; set; }

    /// <summary>
    /// Why the last sending failed, as the engine heard it (a negative code of the library's); 0 where it did not, or where the engine never came to it. It tells a connection that was gone before anything was sent over it (-ENOTCONN) from
    /// a failure after which nobody knows what the server did.
    /// </summary>
    internal int Error { get; set; }

    /// <summary>
    /// The request goes over HTTP/1.1 alone from now on, whatever its version asks for first. Set where a server challenged with Negotiate or NTLM over a protocol that carries neither, and only where the request's version policy allows HTTP/1.1.
    /// </summary>
    internal bool Http11 { get; set; }

    /// <summary>
    /// A conversation of NTLM's or Negotiate's is under way: the next answer's connection must live on for one more message, though the handler keeps no connections (<see cref="HttpAsmClientOptions.IdleTimeout"/> or
    /// <see cref="HttpAsmClientOptions.ConnectionLifetime"/> zero), whose requests otherwise ask for theirs to be closed. It closes after the last message then, as an idle one does.
    /// </summary>
    internal bool Converses { get; set; }

    /// <summary>
    /// Whether the last sending went through a proxy that reads the request, an http origin's behind an HTTP proxy; <see cref="HttpConnectionHandler"/> says it at each. Between the program and such an origin there are two connections, so NTLM and
    /// Negotiate are answered there only where the 401 has "Proxy-Support: Session-Based-Authentication" (RFC 4559 6; .NET's rule too). A tunnel is no such case: the connection through it is the program's own.
    /// </summary>
    internal bool ReadByProxy { get; set; }

    /// <summary>Sets the credentials that the sendings from now on carry, or takes them away; the ones before are wiped.</summary>
    /// <param name="proxy">True for the proxy's field, false for the origin's.</param>
    /// <param name="value">The field's value, its scheme in front, which belongs to this object from now on; null: none.</param>
    internal void Authorize(bool proxy, byte[]? value)
    {
        byte[]? before;
        if (proxy)
            (before, ProxyAuthorization) = (ProxyAuthorization, value);
        else
            (before, Authorization) = (Authorization, value);
        // (one that is set again, for the same credentials go with a second sending, stays)
        if (!ReferenceEquals(before, value))
            CryptographicOperations.ZeroMemory(before);
    }

    /// <summary>Whether a field that the program wrote gives way to one of ours: the two have the same name, and we have a value for it.</summary>
    /// <param name="name">The name of the program's field.</param>
    /// <returns>True when the program's must not be sent.</returns>
    internal bool Replaces(string name) =>
        (Authorization is not null && string.Equals(name, "Authorization", StringComparison.OrdinalIgnoreCase))
        || (ProxyAuthorization is not null && string.Equals(name, "Proxy-Authorization", StringComparison.OrdinalIgnoreCase));

    /// <summary>
    /// The engine begins a sending: what the last answer left is over - a connection that nobody claimed goes back to its pool -, and the connection that this one names is the engine's.
    /// </summary>
    /// <returns>The connection to go over, or null for any. The engine calls <see cref="KeptConnection.Take"/> once the request is on it, and <see cref="KeptConnection.Release"/> however the sending ended.</returns>
    internal KeptConnection? Begin()
    {
        Kept?.Release();
        Kept = null;
        EndPoint = null;
        Error = 0;
        var over = Connection;
        Connection = null;
        return over;
    }

    /// <summary>The request has its answer, or its failure: what is still kept goes back, and the credentials are wiped. A second call does nothing.</summary>
    public void Dispose()
    {
        Kept?.Release();
        Kept = null;
        // (set for a sending that never began: the name did not resolve, the token was cancelled)
        Connection?.Release();
        Connection = null;
        Authorize(proxy: false, null);
        Authorize(proxy: true, null);
    }
}
