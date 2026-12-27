using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) Pulls the cable of a TCP connection, and plugs it in again, over loopback and without any privilege. One end is told to sign its segments and to take none that is not signed (TCP_MD5SIG, RFC 2385), of which the other end
/// knows nothing: each kernel drops what the other sends, without a word. So nothing is acknowledged, and both repeat what they sent, ever more seldom, as to a host that fell off the network.
/// </summary>
/// <remarks>Footgun: once it is plugged in, what was lost comes only when its sender repeats it next, and the time between two repetitions doubles (200 ms, 400, 800 ...). What the end's kernel had before can be read all the while. Ask
/// <see cref="Require"/> first: a kernel may be built without the option (WSL's is).</remarks>
internal static class NetworkCable
{
    /// <summary>IPPROTO_TCP.</summary>
    private const int IpProtoTcp = 6;

    /// <summary>TCP_MD5SIG (linux/tcp.h): any user may set it, on a connection in any state (Linux 5.8).</summary>
    private const int TcpMd5Sig = 14;

    /// <summary>Skips the test on a kernel without the option. Not on CI, whose kernels have it: there the test fails where it is missing, or nobody would hear that it does not run any more.</summary>
    /// <exception cref="Xunit.Sdk.SkipException">The kernel does not know the option.</exception>
    public static void Require()
    {
        using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        bool missing = false;
        try
        {
            Sign(socket, new IPEndPoint(IPAddress.Loopback, 1), 4);
        }
        catch (SocketException e) when (e.SocketErrorCode == SocketError.ProtocolOption)
        {
            missing = true;
        }

        Assert.SkipWhen(missing && Environment.GetEnvironmentVariable("CI") is null, "this kernel is built without TCP_MD5SIG, which stands for a network that fails");
    }

    /// <summary>From now on neither end hears the other.</summary>
    /// <param name="socket">One of them, connected.</param>
    /// <exception cref="SocketException">The kernel refused the key.</exception>
    public static void Pull(Socket socket) => Sign(socket, (IPEndPoint)socket.RemoteEndPoint!, 4);

    /// <summary>Both hear again what the other repeats from here on.</summary>
    /// <param name="socket">The end that was given to <see cref="Pull"/>.</param>
    /// <exception cref="SocketException">Its cable was not pulled.</exception>
    public static void Plug(Socket socket) => Sign(socket, (IPEndPoint)socket.RemoteEndPoint!, 0);

    /// <summary>Gives a socket the key for its peer, or takes it away.</summary>
    /// <param name="socket">The socket.</param>
    /// <param name="peer">The peer: the kernel goes by its address alone.</param>
    /// <param name="length">The key's octets; 0 takes it away.</param>
    /// <exception cref="SocketException">The kernel refused it.</exception>
    private static void Sign(Socket socket, IPEndPoint peer, ushort length)
    {
        // struct tcp_md5sig, 216 octets: the address (a sockaddr_storage of 128), flags, a prefix' length, the key's length at 130, an interface, the key at 136
        byte[] signature = new byte[216];
        SocketAddress address = peer.Serialize();
        address.Buffer.Span[..address.Size].CopyTo(signature);
        BinaryPrimitives.WriteUInt16LittleEndian(signature.AsSpan(130), length);
        "none"u8.CopyTo(signature.AsSpan(136));
        socket.SetRawSocketOption(IpProtoTcp, TcpMd5Sig, signature);
    }
}
