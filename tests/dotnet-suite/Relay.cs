// =============================================================================
// Relay.cs - what stands for a test's ConnectCallback, which HttpAsmHandler has not: some thousand of .NET's tests hand their handler a connection of their own making, a pair of streams in memory mostly, and look at what is
// done above it. Those are worth running.
//
// The relay is a SOCKS 5 proxy inside the process. The handler goes through it as through any proxy, the relay hears which server is meant, asks the test's callback for a connection there, and carries the octets both ways.
// So everything above the connection is the handler's own, over a real socket; what is about the callback itself (what the caller hears of an exception it throws, when it is asked, how its stream is written) is not, and those
// tests fail by differences that verdicts.tsv names. Two things of a callback's a relay has to do as .NET's handler does them, or it says of the handler what is not so: a handler that is disposed leaves the answers that are being
// read alone, and with them the connections; and a connection that nobody waits for any more is given up, which the callback hears by its token while it still opens it.
// =============================================================================
using System.IO;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace System.Net.Http.Functional.Tests
{
    /// <summary>A SOCKS 5 proxy on the loopback address, whose way to a server is a test's own callback.</summary>
    internal sealed class Relay : IDisposable
    {
        /// <summary>Where the handler dials.</summary>
        private readonly Socket _listener = new(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);

        /// <summary>The test's callback.</summary>
        private readonly Func<SocketsHttpConnectionContext, CancellationToken, ValueTask<Stream>> _connect;

        /// <summary>The request that was sent last: the one that a new connection is for, where a test asks (a handler that dials knows it; a proxy does not).</summary>
        private readonly Func<HttpRequestMessage> _request;

        /// <summary>Begins to listen.</summary>
        /// <param name="connect">The callback.</param>
        /// <param name="request">Tells the request that was sent last.</param>
        /// <exception cref="SocketException">No port is free.</exception>
        internal Relay(Func<SocketsHttpConnectionContext, CancellationToken, ValueTask<Stream>> connect, Func<HttpRequestMessage> request)
        {
            (_connect, _request) = (connect, request);
            _listener.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            _listener.Listen(256);
            Address = new Uri($"socks5://127.0.0.1:{((IPEndPoint)_listener.LocalEndPoint!).Port}");
            _ = ListenAsync();
        }

        /// <summary>The proxy's address, for the handler's settings.</summary>
        internal Uri Address { get; }

        /// <summary>No new connection is taken. Those there are go on until either side closes them: the handler has been disposed by then, and what is being read of its answers is not over by that.</summary>
        public void Dispose() => _listener.Dispose();

        /// <summary>.NET's own maker of what a callback is told: its constructor is no program's to call.</summary>
        /// <param name="endPoint">The server.</param>
        /// <param name="request">The request that the connection is for.</param>
        /// <returns>The context.</returns>
        [UnsafeAccessor(UnsafeAccessorKind.Constructor)]
        private static extern SocketsHttpConnectionContext Context(DnsEndPoint endPoint, HttpRequestMessage request);

        /// <summary>Takes one connection after another until the relay ends.</summary>
        /// <returns>The work, which never fails.</returns>
        private async Task ListenAsync()
        {
            try
            {
                while (true)
                    _ = ServeAsync(await _listener.AcceptAsync().ConfigureAwait(false));
            }
            catch (Exception)
            {
                // The relay is over.
            }
        }

        /// <summary>One connection of the handler's: SOCKS 5's two questions, the test's callback, then octets.</summary>
        /// <param name="socket">The connection, this method's to close.</param>
        /// <returns>The work, which never fails: what breaks closes the connection, and the handler tells that.</returns>
        private async Task ServeAsync(Socket socket)
        {
            using var closing = socket;
            socket.NoDelay = true;
            using var gone = new CancellationTokenSource();
            await using var near = new NetworkStream(socket, ownsSocket: false);
            Stream far = null;
            try
            {
                var octets = new byte[262];
                await near.ReadExactlyAsync(octets.AsMemory(0, 2), gone.Token).ConfigureAwait(false);                  // 5, how many methods
                await near.ReadExactlyAsync(octets.AsMemory(0, octets[1]), gone.Token).ConfigureAwait(false);
                await near.WriteAsync(new byte[] { 5, 0 }, gone.Token).ConfigureAwait(false);                          // nobody asks who is there
                await near.ReadExactlyAsync(octets.AsMemory(0, 4), gone.Token).ConfigureAwait(false);                  // 5, CONNECT, 0, the kind of address
                var kind = octets[3];                                                                                   // 1 an IPv4 address, 3 a name with its length before it, 4 an IPv6 address
                var length = kind == 1 ? 4 : 16;
                if (kind == 3)
                {
                    await near.ReadExactlyAsync(octets.AsMemory(0, 1), gone.Token).ConfigureAwait(false);
                    length = octets[0];
                }
                await near.ReadExactlyAsync(octets.AsMemory(0, length + 2), gone.Token).ConfigureAwait(false);
                var host = kind == 3 ? Encoding.ASCII.GetString(octets, 0, length) : new IPAddress(octets.AsSpan(0, length)).ToString();
                var port = octets[length] << 8 | octets[length + 1];
                using var enough = new CancellationTokenSource();
                var watch = WatchAsync(socket, gone, enough.Token);
                try
                {
                    far = await _connect(Context(new DnsEndPoint(host, port), _request()), gone.Token).ConfigureAwait(false);
                    if (far is null)
                        throw new InvalidOperationException("the callback gave no stream");
                }
                catch (Exception)
                {
                    await near.WriteAsync(new byte[] { 5, 1, 0, 1, 0, 0, 0, 0, 0, 0 }, gone.Token).ConfigureAwait(false);      // "general SOCKS server failure"
                    return;
                }
                finally
                {
                    // (whoever reads the socket next is alone with it)
                    enough.Cancel();
                    await watch.ConfigureAwait(false);
                }
                await near.WriteAsync(new byte[] { 5, 0, 0, 1, 0, 0, 0, 0, 0, 0 }, gone.Token).ConfigureAwait(false);
                // From the server until its end, which the handler sees as one; from the handler until it closes, which closes the test's stream, as a handler does that has it itself.
                var back = PumpAsync(far, near, gone.Token);
                var forth = PumpAsync(near, far, gone.Token);
                _ = back.ContinueWith(_ => { try { socket.Shutdown(SocketShutdown.Send); } catch (Exception) { /* closed already */ } }, TaskScheduler.Default);
                await forth.ConfigureAwait(false);
            }
            catch (Exception)
            {
                // Whatever broke, both ends close.
            }
            finally
            {
                gone.Cancel();
                if (far is not null)
                    await far.DisposeAsync().ConfigureAwait(false);
            }
        }

        /// <summary>Hears that the handler gave up a connection that is not there yet: it closes its socket, and has said nothing on it since it named the server.</summary>
        /// <param name="socket">The socket; nothing of what comes there is taken from it.</param>
        /// <param name="gone">Cancelled then, which the test's callback hears.</param>
        /// <param name="enough">Ends the watch: the callback is done.</param>
        /// <returns>The work, which never fails.</returns>
        private static async Task WatchAsync(Socket socket, CancellationTokenSource gone, CancellationToken enough)
        {
            try
            {
                if (await socket.ReceiveAsync(new byte[1], SocketFlags.Peek, enough).ConfigureAwait(false) == 0)
                    gone.Cancel();
            }
            catch (OperationCanceledException)
            {
                // The connection is there, or the callback failed.
            }
            catch (SocketException)
            {
                gone.Cancel();                                              // (closed with a reset)
            }
        }

        /// <summary>Carries octets one way.</summary>
        /// <param name="from">Where they are read.</param>
        /// <param name="to">Where they go, each piece at once.</param>
        /// <param name="cancellationToken">Ends it.</param>
        /// <returns>The work: done at the end of <paramref name="from"/>, or when either breaks; it never fails.</returns>
        private static async Task PumpAsync(Stream from, Stream to, CancellationToken cancellationToken)
        {
            var piece = new byte[16384];
            try
            {
                int read;
                while ((read = await from.ReadAsync(piece, cancellationToken).ConfigureAwait(false)) > 0)
                {
                    await to.WriteAsync(piece.AsMemory(0, read), cancellationToken).ConfigureAwait(false);
                    await to.FlushAsync(cancellationToken).ConfigureAwait(false);
                }
            }
            catch (Exception)
            {
                // One side is gone; whoever waits for this closes the other.
            }
        }
    }
}
