using System.Net.Sockets;
using System.Security.Authentication;

namespace HttpAsm.Tests;

/// <summary>
/// A client of a server that has room for so many and no more: it has a connection of its own, which stays until it is disposed, or it is sent away. In any version of HTTP, with and without TLS.
/// </summary>
internal sealed class Guest : IDisposable
{
    /// <summary>CONNECTION_REFUSED (RFC 9000 20.1).</summary>
    private const ulong ConnectionRefused = 0x02;

    /// <summary>HTTP/1.1's connection, or null.</summary>
    private readonly RawConnection? _one;

    /// <summary>HTTP/2's, or null.</summary>
    private readonly H2Connection? _two;

    /// <summary>HTTP/3's, or null.</summary>
    private readonly H3Client? _three;

    /// <summary>HTTP/2's last stream.</summary>
    private int _stream = -1;

    /// <summary>HTTP/3's last stream.</summary>
    private ulong _its;

    /// <summary>Connects, as far as the server lets it.</summary>
    /// <param name="over">What it speaks.</param>
    /// <param name="port">The server's port.</param>
    /// <exception cref="IOException">The server closed the connection.</exception>
    /// <exception cref="SocketException">It reset it, or nobody listens there.</exception>
    /// <exception cref="AuthenticationException">It closed it in the handshake.</exception>
    private Guest(LentOver over, int port)
    {
        switch (over)
        {
            case LentOver.Http1:
                _one = new RawConnection(port);
                break;
            case LentOver.Http1Tls:
                _one = TlsVisitor.Connect(port, protocols: "http/1.1").Http1();
                break;
            case LentOver.Http2:
                _two = new H2Connection(port);
                break;
            case LentOver.Http2Tls:
                _two = TlsVisitor.Connect(port).Http2();
                break;
            default:
                _three = new H3Client(port);
                break;
        }
    }

    /// <summary>A client that comes, and asks once.</summary>
    /// <param name="over">What it speaks.</param>
    /// <param name="port">The server's port.</param>
    /// <returns>The client, its first request answered; null: the server sent it away.</returns>
    /// <exception cref="SocketException">It is in, as far as anybody can tell, and no answer came within its patience.</exception>
    /// <exception cref="IOException">The same over TLS.</exception>
    /// <exception cref="TimeoutException">The same over HTTP/3.</exception>
    public static Guest? Of(LentOver over, int port) => Of(over, port, out _);

    /// <summary>The same, and what it heard where it was sent away.</summary>
    /// <param name="over">What it speaks.</param>
    /// <param name="port">The server's port.</param>
    /// <param name="goodbye">Empty: it is in. Over TCP "closed": its connection ended without a word of HTTP's, by an end or a reset, wherever it stood by then. Over QUIC "refused": its handshake was, in the way that RFC 9000 5.2.2 has for it; or the code
    /// that ended a connection which was up already, "closed 0x100".</param>
    /// <returns>As above.</returns>
    /// <exception cref="SocketException">As above.</exception>
    /// <exception cref="IOException">As above.</exception>
    /// <exception cref="TimeoutException">As above.</exception>
    public static Guest? Of(LentOver over, int port, out string goodbye)
    {
        Guest? guest = null;
        try
        {
            guest = new Guest(over, port);
            if (guest.Asks())
            {
                goodbye = "";
                return guest;
            }

            QuicSeen end = guest._three!.Closed!;
            goodbye = !guest._three.Quic.Connected && end.A == ConnectionRefused && (end.Flags & (QuicApi.EfPeer | QuicApi.EfApplication)) == QuicApi.EfPeer ? "refused" : $"closed 0x{end.A:x}";
        }
        catch (Exception e) when (e is IOException or SocketException or AuthenticationException && !IsLate(e))
        {
            goodbye = "closed";
        }

        guest?.Dispose();
        return null;
    }

    /// <summary>Whether a client's own patience was over. That is no goodbye of the server's: whoever takes it for one calls everybody sent away who is let in and has to wait, as a test here did until a planted fault lived on it.</summary>
    /// <param name="e">What was thrown, or what lies within that.</param>
    /// <returns>True for a socket's timeout.</returns>
    private static bool IsLate(Exception? e) => e is SocketException { SocketErrorCode: SocketError.TimedOut } || (e is not null && IsLate(e.InnerException));

    /// <summary>Waits for a place, which somebody is about to leave: tries until a client gets one.</summary>
    /// <param name="over">What the client speaks.</param>
    /// <param name="port">The server's port.</param>
    /// <returns>The client, served once.</returns>
    /// <exception cref="TimeoutException">Nobody left one within twenty seconds.</exception>
    public static Guest Waits(LentOver over, int port)
    {
        for (long end = Environment.TickCount64 + 20_000; Environment.TickCount64 < end; Pause.AtLeast(5))
        {
            if (Of(over, port) is { } guest)
            {
                return guest;
            }
        }

        throw new TimeoutException("no place within twenty seconds");
    }

    /// <summary>One request on its connection.</summary>
    /// <param name="target">The request's target.</param>
    /// <returns>Whether it was answered 200. False over HTTP/3, too, where the connection ended.</returns>
    /// <exception cref="IOException">The connection ended.</exception>
    /// <exception cref="SocketException">It was reset.</exception>
    public bool Asks(string target = "/")
    {
        if (_three is { Quic.Connected: false } && !_three.Connect())
        {
            return false;
        }

        Sends(target);
        return _one is not null ? _one.ReadResponse().Status == 200 : _two is not null ? _two.ReadResponse(_stream).Status == 200 : _three!.Await(_its).Code == 200;
    }

    /// <summary>A request whose answer it does not wait for.</summary>
    /// <param name="target">Its target.</param>
    public void Sends(string target)
    {
        if (_one is not null)
        {
            _one.Send($"GET {target} HTTP/1.1\r\nHost: t\r\n\r\n");
        }
        else if (_two is not null)
        {
            _two.SendRequest(_stream += 2, path: target);
        }
        else
        {
            _its = _three!.Send(H3Client.Request("GET", target));
            _three.Quic.Flush();
        }
    }

    /// <summary>Waits until the server ends its connection, as far as the server says so before it does: to HTTP/2's GOAWAY, or to TLS's.</summary>
    public void AwaitEnd()
    {
        if (_one is not null)
        {
            Assert.True(_one.ServerClosed(20_000), "the connection stays");
        }
        else if (_two is not null)
        {
            Assert.NotNull(_two.ExpectGoAway());
        }
        else
        {
            Assert.Equal((ulong)H3Codes.NoError, _three!.AwaitClose(20_000).A);
        }
    }

    /// <summary>Goes over TCP without waiting for anything: a reset, as of a client that crashed. (Where its end of the connection only closes, the server takes that for the end of what it had to say, and still has an answer for it.)</summary>
    /// <exception cref="InvalidOperationException">It speaks HTTP/3.</exception>
    public void Breaks()
    {
        if (_three is not null)
        {
            throw new InvalidOperationException("QUIC has no reset that a client could send");
        }

        _one?.Abort();
        _two?.Abort();
    }

    /// <summary>Goes: over HTTP/3 it says so, and over TCP its end of the connection closes.</summary>
    public void Dispose()
    {
        _one?.Dispose();
        _two?.Dispose();
        _three?.Dispose();
    }
}
