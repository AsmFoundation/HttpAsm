using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C3a step 4) The server's side of one TLS connection, by the library's own engine
/// (<see cref="EngineTlsPeer"/>), carrying the connection's plaintext over a loopback socket pair - so a test's
/// <see cref="H2Peer"/> serves HTTP/2 over TLS frame by frame on <see cref="Inner"/> exactly as it serves one in the
/// clear. A thread of its own moves the octets: the client's records opened into the pair, what the peer writes sealed
/// into records. The engine is that thread's alone (it is not thread-safe): a test acts on the TLS layer itself - a
/// KeyUpdate, close_notify - through <see cref="Run"/>, which that thread runs in order with the octets around it.
/// </summary>
/// <remarks>
/// The ends pass through as the clear's would: the client's close (FIN or reset) becomes the pair's FIN towards the
/// peer, so its reads end; the peer's close (its Dispose, or a FIN) becomes a FIN without close_notify towards the client
/// - a connection's end, as a socket's close is in the clear (the client hears it as -ECONNRESET, as it does a FIN there)
/// -, and the peer's reset (<see cref="H2Peer.Abort"/>) a reset. close_notify goes only when a test asks for it.
/// </remarks>
internal sealed class TlsBridge : IDisposable
{
    /// <summary>The engine's side: the accepted socket and the server engine (this bridge's thread's alone once it runs).</summary>
    private readonly EngineTlsPeer tls;

    /// <summary>The pair's end this bridge reads the peer's octets from and writes the client's plaintext to.</summary>
    private readonly Socket outer;

    /// <summary>What tests asked the bridge's thread to do to the engine, each with its done signal.</summary>
    private readonly ConcurrentQueue<(Action<EngineTlsPeer> Act, ManualResetEventSlim Done)> commands = new();

    /// <summary>The bridge's thread.</summary>
    private readonly Thread thread;

    /// <summary>Set by <see cref="Dispose"/>: the thread ends at its next turn.</summary>
    private volatile bool stopping;

    /// <summary>1 once <see cref="Dispose"/> began: the engine is freed once.</summary>
    private int over;

    /// <summary>
    /// Shakes hands as the server on an accepted socket (on the caller's thread: the engine is no other thread's yet),
    /// then, connected, starts moving the octets.
    /// </summary>
    /// <param name="accepted">The accepted socket (the bridge's from here).</param>
    /// <param name="engine">The server engine for this connection - its configuration's ALPN list among its settings
    /// (the bridge's from here, disposed with it).</param>
    /// <exception cref="SocketException">The loopback pair could not be made.</exception>
    public TlsBridge(Socket accepted, TlsServerHarness engine)
    {
        tls = new EngineTlsPeer(accepted, engine);
        Connected = tls.Handshake();
        Protocol = Connected ? engine.Alpn() : null;
        // (C3a step 5) Read here, on the handshake's thread, before the bridge's thread owns the engine.
        ServerName = Connected ? engine.ServerName() : null;
        (Inner, outer) = Pair();
        thread = new Thread(Loop) { IsBackground = true, Name = "TlsBridge" };
        thread.Start();
    }

    /// <summary>Whether the handshake ended connected (false: it failed, or the client went first; the pair then carries
    /// nothing but the end).</summary>
    public bool Connected { get; }

    /// <summary>The protocol ALPN chose, or null (none chosen, or not connected).</summary>
    public string? Protocol { get; }

    /// <summary>(C3a step 5) The server_name the client's hello carried (SNI, RFC 6066 3), or null (none sent, or not
    /// connected) - which name the client asked this server for.</summary>
    public string? ServerName { get; }

    /// <summary>The pair's end a test's peer reads and writes the plaintext on (the peer's to close).</summary>
    public Socket Inner { get; }

    /// <summary>
    /// Runs an action on the engine, on the bridge's thread, and waits for it: what the peer wrote before is sealed
    /// before it, what the peer writes after, after it. The engine's output it queued is sent at once.
    /// </summary>
    /// <param name="act">The action (a KeyUpdate, close_notify, ...).</param>
    /// <exception cref="TimeoutException">The bridge did not run it within 10 s (its thread ended, or is stuck).</exception>
    public void Run(Action<EngineTlsPeer> act)
    {
        using var done = new ManualResetEventSlim();
        commands.Enqueue((act, done));
        if (!done.Wait(10_000))
        {
            throw new TimeoutException("the TLS bridge did not run the action");
        }
    }

    /// <summary>Stops the bridge's thread and closes both sockets and the engine. Again, from any thread: nothing more.</summary>
    public void Dispose()
    {
        if (Interlocked.Exchange(ref over, 1) != 0)
        {
            return;
        }

        stopping = true;
        if (thread.ManagedThreadId != Environment.CurrentManagedThreadId)
        {
            thread.Join(5_000);
        }

        outer.Dispose();
        Inner.Dispose();
        tls.Dispose();
    }

    /// <summary>A connected loopback TCP pair (TCP, not a Unix pair: the peer sets TCP_NODELAY on its end).</summary>
    /// <returns>The two ends.</returns>
    /// <exception cref="SocketException">No port, or the connect failed.</exception>
    private static (Socket Inner, Socket Outer) Pair()
    {
        using var listener = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        listener.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        listener.Listen(1);
        var inner = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        inner.Connect(listener.LocalEndPoint!);
        Socket outer = listener.Accept();
        outer.NoDelay = true;
        return (inner, outer);
    }

    /// <summary>
    /// The bridge's thread: in turns of a millisecond or two - the client's records opened (whatever came within one),
    /// their plaintext to the peer; the tests' actions run; the peer's octets sealed and sent - until the peer closes its
    /// end (a FIN towards the client), resets it (a reset towards the client), the client's end has ended and the peer
    /// closed too, or the bridge is disposed.
    /// </summary>
    private void Loop()
    {
        byte[] buffer = new byte[1 << 16];
        bool clientEnded = false;
        try
        {
            while (!stopping)
            {
                if (Connected && !clientEnded)
                {
                    tls.Pump(_ => false, 1);                       // what came within a millisecond, opened
                    if (tls.Plain.Count > 0)
                    {
                        outer.Send(CollectionsMarshal.AsSpan(tls.Plain));
                        tls.Plain.Clear();
                    }

                    if (tls.Ended)
                    {
                        clientEnded = true;
                        outer.Shutdown(SocketShutdown.Send);       // the peer's reads end, as in the clear
                    }
                }

                while (commands.TryDequeue(out (Action<EngineTlsPeer> Act, ManualResetEventSlim Done) command))
                {
                    command.Act(tls);
                    tls.Flush();
                    command.Done.Set();
                }

                if (!outer.Poll(1_000, SelectMode.SelectRead))
                {
                    continue;
                }

                int n = outer.Receive(buffer);
                if (n == 0)
                {
                    tls.Fin();                                      // the peer closed: the connection's end, no close_notify
                    break;
                }

                if (Connected && !clientEnded)
                {
                    tls.Write(buffer.AsSpan(0, n));                 // sealed into records and sent
                }
            }
        }
        catch (SocketException)
        {
            tls.Abort();                                            // the peer reset its end: the client's too
        }
        catch (Exception e) when (e is ObjectDisposedException or IOException or InvalidOperationException)
        {
            // disposed under the turn, or the client's end went while a record was sealed: the end either way
        }
        finally
        {
            // Whatever ended it, nothing comes through the pair any more, so the peer's reads end. Whoever closes the pair (Dispose) comes behind those reads in many a test: where the accepted socket was disposed under the turn, a peer that waited in one
            // stayed for the rest of the run, with its thread and both ends (five in one run of the suite, 2026-12-28).
            try
            {
                outer.Shutdown(SocketShutdown.Send);
            }
            catch (Exception e) when (e is SocketException or ObjectDisposedException)
            {
                // the peer's end is gone already, or Dispose was faster
            }

            // Actions asked for after the end are answered, so no test waits its 10 s for a bridge that stopped.
            while (commands.TryDequeue(out (Action<EngineTlsPeer> Act, ManualResetEventSlim Done) command))
            {
                command.Done.Set();
            }
        }
    }
}
