using System.Diagnostics;
using System.Net;
using System.Net.Sockets;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) A server's UDP port that is nobody's for some milliseconds whenever a test asks. It stands between one client and the server and passes their datagrams on. Asked to vanish, it passes the server's next one to the client, closes
/// its socket right behind that, and has the same port again a little later: what the client answers meanwhile the kernel refuses (ICMP), as if the server's process were gone.
/// </summary>
/// <remarks>Footgun: the port may be taken by somebody else while it is nobody's. It is asked for again for two seconds then, and <see cref="AssertNoFailure"/> says so when that was not enough: ask it first, for whatever else a test finds follows from that. The number is one that the kernel
/// gives nobody by itself (<see cref="OriginPorts"/>). (Until 2027-01-01 it was the kernel's, which has 28,000 of them for every socket of every test beside this one.)</remarks>
internal sealed class VanishingPort : IDisposable
{
    /// <summary>The socket that is connected to the server.</summary>
    private readonly Socket far = new(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp) { ReceiveBufferSize = 1 << 22 };

    /// <summary>The thread that passes the datagrams on; every socket is its own.</summary>
    private readonly Thread thread;

    /// <summary>The socket at the port, another one after each gap.</summary>
    private Socket near;

    /// <summary>The gap that was asked for and not made yet, in ms, and how many were made.</summary>
    private int asked, gaps;

    /// <summary>The longest of them, in ticks of <see cref="Stopwatch"/>, and when the one that there is now began (0: there is none).</summary>
    private long longest, since;

    /// <summary>Set to end the gap that there is before its time (<see cref="Return"/>).</summary>
    private readonly ManualResetEventSlim returned = new();

    /// <summary>The port is nobody's now.</summary>
    private volatile bool away;

    /// <summary>What ended the thread, where anything did.</summary>
    private volatile Exception? failure;

    /// <summary>The thread is to end.</summary>
    private volatile bool over;

    /// <summary>Takes a port and begins to pass on.</summary>
    /// <param name="server">The server's own port, on the loopback address.</param>
    /// <exception cref="SocketException">No port is free.</exception>
    public VanishingPort(int server)
    {
        far.Connect(IPAddress.Loopback, server);
        near = OriginPorts.Udp(room: 1 << 22);
        Port = ((IPEndPoint)near.LocalEndPoint!).Port;
        thread = new Thread(Run) { IsBackground = true, Name = "vanishing-port" };
        thread.Start();
    }

    /// <summary>The port, for the client.</summary>
    public int Port { get; }

    /// <summary>How many gaps there were.</summary>
    public int Gaps => Volatile.Read(ref gaps);

    /// <summary>How long the longest of them was, one that is not over counted as far as it came: a busy machine may make one longer than was asked for, and a client that gave its server up meanwhile is seen before the port is back.</summary>
    public double LongestMs
    {
        get
        {
            long began = Volatile.Read(ref since), most = Volatile.Read(ref longest);
            return (began == 0 ? most : Math.Max(most, Stopwatch.GetTimestamp() - began)) * 1000.0 / Stopwatch.Frequency;
        }
    }

    /// <summary>Whether the port is nobody's at this moment: false before the server's next datagram went by, and again once the port is back.</summary>
    public bool Away => away;

    /// <summary>The port vanishes right behind the server's next datagram.</summary>
    /// <param name="milliseconds">For how long, unless <see cref="Return"/> ends it sooner. Three are more than a client takes to answer a datagram, and less than any probe timeout of QUIC's, which allows for a peer's delay of 25 ms.</param>
    public void Vanish(int milliseconds) => Volatile.Write(ref asked, milliseconds);

    /// <summary>The port comes back now, whatever was left of its gap: for a test that puts what happens meanwhile in order instead of timing it. Ask only while it is <see cref="Away"/>: called too soon it does nothing, and the gap that
    /// comes lasts its time.</summary>
    /// <returns>Whether it is back: false when somebody else had it for five seconds. (No exception: a worker's callback asks, which must not throw.)</returns>
    public bool Return()
    {
        if (away)
        {
            returned.Set();
        }

        return SpinWait.SpinUntil(() => !away, 5_000);
    }

    /// <summary>Tells what ended the thread, if anything did.</summary>
    /// <exception cref="InvalidOperationException">A socket failed; the cause is inside.</exception>
    public void AssertNoFailure()
    {
        if (failure is { } cause)
        {
            throw new InvalidOperationException("the port between the client and its server failed", cause);
        }
    }

    /// <summary>Ends it: both sockets close. A gap that still lasts ends first.</summary>
    public void Dispose()
    {
        over = true;
        returned.Set();
        thread.Join();
        near.Dispose();
        far.Dispose();
        returned.Dispose();
    }

    /// <summary>A socket at the port again, which was nobody's for a while.</summary>
    /// <param name="port">The port.</param>
    /// <returns>The socket.</returns>
    /// <exception cref="SocketException">The port is somebody's, and was for two seconds.</exception>
    private static Socket Bound(int port)
    {
        for (var clock = Stopwatch.StartNew(); ; Thread.Sleep(1))
        {
            try
            {
                return OriginPorts.Udp(port, room: 1 << 22);
            }
            catch (SocketException) when (clock.ElapsedMilliseconds < 2_000)
            {
                // somebody's still
            }
        }
    }

    /// <summary>The thread: whatever comes on either side goes to the other, until <see cref="Dispose"/>.</summary>
    private void Run()
    {
        byte[] datagram = new byte[65_536];
        EndPoint client = new IPEndPoint(IPAddress.Any, 0);
        try
        {
            while (!over)
            {
                List<Socket> ready = [near, far];
                Socket.Select(ready, null, null, 1_000);
                if (ready.Contains(near))
                {
                    int come = near.ReceiveFrom(datagram, ref client);
                    far.Send(datagram.AsSpan(0, come));
                }

                if (ready.Contains(far))
                {
                    int come = far.Receive(datagram);
                    near.SendTo(datagram.AsSpan(0, come), client);
                    if (Interlocked.Exchange(ref asked, 0) is > 0 and var milliseconds)
                    {
                        Leave(milliseconds);
                    }
                }
            }
        }
        catch (SocketException e)
        {
            failure = e;
        }
    }

    /// <summary>The port is nobody's for as long, or until somebody asks for it back, or as much longer as the machine makes it.</summary>
    /// <param name="milliseconds">How long.</param>
    /// <exception cref="SocketException">Somebody else took it meanwhile.</exception>
    private void Leave(int milliseconds)
    {
        long begun = Stopwatch.GetTimestamp();
        Volatile.Write(ref since, begun);
        near.Dispose();
        away = true;
        returned.Wait(milliseconds);
        near = Bound(Port);
        Volatile.Write(ref longest, Math.Max(longest, Stopwatch.GetTimestamp() - begun));
        Volatile.Write(ref since, 0);      // (behind the longest: whoever looks between the two finds this one in either)
        Interlocked.Increment(ref gaps);
        returned.Reset();
        away = false;                       // (last: who waited for the port finds the gap counted)
    }
}
