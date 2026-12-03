using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// A scripted HTTP responder on loopback for the fetch tests (M3 step 7d): every connection's request is read whole
/// (its head, and the body its Content-Length names) and kept, then answered with what the test's handler returns -
/// octets sent in pieces with pauses between them (a server that drips), or nothing at all (a server that never
/// answers), the connection closed after, or held open until the responder is disposed. Where <see cref="CannedServer"/>
/// serves one connection's script, this one serves any number, and lets a test assert what each request said: the
/// fetcher's request line, Host, its fields and its body are its output.
/// </summary>
internal sealed class FetchResponder : IDisposable
{
    /// <summary>A request as the responder read it.</summary>
    /// <param name="Head">The head's text (Latin-1), request line first, without the final CRLF CRLF.</param>
    /// <param name="Body">The body (Content-Length's octets; none without one).</param>
    internal sealed record Received(string Head, byte[] Body)
    {
        /// <summary>The request line: method, target, version.</summary>
        public string RequestLine => Head.Split("\r\n")[0];

        /// <summary>The request-target of the request line.</summary>
        public string Target => RequestLine.Split(' ')[1];

        /// <summary>The method.</summary>
        public string Method => RequestLine.Split(' ')[0];

        /// <summary>Every value of a field, by name case-insensitively, in order.</summary>
        /// <param name="name">The field's name.</param>
        /// <returns>The values (OWS around them removed).</returns>
        public IReadOnlyList<string> Values(string name) =>
            Head.Split("\r\n").Skip(1).Select(line => line.Split(':', 2)).Where(p => p.Length == 2 && p[0].Equals(name, StringComparison.OrdinalIgnoreCase))
                .Select(p => p[1].Trim(' ', '\t')).ToList();

        /// <summary>A field's one value, or null when absent.</summary>
        /// <param name="name">The field's name.</param>
        /// <returns>The value, or null.</returns>
        /// <exception cref="InvalidOperationException">The field came more than once.</exception>
        public string? Field(string name) => Values(name).SingleOrDefault();
    }

    /// <summary>What to answer.</summary>
    /// <param name="Pieces">The octets, sent piece by piece (none: send nothing).</param>
    /// <param name="PauseMs">The pause before each piece but the first.</param>
    /// <param name="Hold">Keep the connection open after the last piece, until disposal (else close it).</param>
    internal sealed record Reply(IReadOnlyList<byte[]> Pieces, int PauseMs = 0, bool Hold = false)
    {
        /// <summary>One piece of Latin-1 text, the connection closed after.</summary>
        /// <param name="text">The octets as text.</param>
        /// <returns>The reply.</returns>
        public static Reply Of(string text) => new([Encoding.Latin1.GetBytes(text)]);

        /// <summary>A 200 with a body, framed by Content-Length, with extra header lines.</summary>
        /// <param name="body">The body.</param>
        /// <param name="headers">Header lines, each "Name: value", sent before Content-Length.</param>
        /// <returns>The reply.</returns>
        public static Reply Ok(byte[] body, params string[] headers)
        {
            string head = "HTTP/1.1 200 OK\r\n" + string.Concat(headers.Select(h => h + "\r\n")) + $"Content-Length: {body.Length}\r\n\r\n";
            return new Reply([[.. Encoding.Latin1.GetBytes(head), .. body]]);
        }

        /// <summary>Nothing at all, the connection held open: a server that never answers.</summary>
        public static Reply Silence => new([], 0, Hold: true);
    }

    /// <summary>The listener.</summary>
    private readonly TcpListener listener;

    /// <summary>The handler: a request in, the reply out.</summary>
    private readonly Func<Received, Reply> handler;

    /// <summary>The accept loop.</summary>
    private readonly Task serving;

    /// <summary>The connections in progress (closed at disposal: held ones, silent ones).</summary>
    private readonly ConcurrentDictionary<Socket, byte> open = new();

    /// <summary>Set at disposal: held connections close, the loop ends.</summary>
    private readonly CancellationTokenSource stopping = new();

    /// <summary>Every request read, in the order they were read whole.</summary>
    private readonly ConcurrentQueue<Received> requests = new();

    /// <summary>Starts a responder on 127.0.0.1 (or <paramref name="address"/>) at a free port (or <paramref name="port"/>).</summary>
    /// <param name="handler">Answers each request; called on the connection's own thread.</param>
    /// <param name="address">The address to listen on (default 127.0.0.1).</param>
    /// <param name="port">The port (0: a free one).</param>
    /// <exception cref="SocketException">The port is taken.</exception>
    /// <remarks>
    /// Each connection runs on a thread of its own (LongRunning tasks: a held or dripping connection must not wait for the
    /// pool, which the parallel test run keeps busy). A connection whose peer goes away mid-reply is dropped quietly.
    /// </remarks>
    public FetchResponder(Func<Received, Reply> handler, IPAddress? address = null, int port = 0)
    {
        this.handler = handler;
        listener = new TcpListener(address ?? IPAddress.Loopback, port);
        listener.Start();
        serving = Task.Factory.StartNew(Accept, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
    }

    /// <summary>The port it listens on.</summary>
    public int Port => ((IPEndPoint)listener.LocalEndpoint).Port;

    /// <summary>The connections accepted so far.</summary>
    public int Connections => Volatile.Read(ref connections);

    /// <summary>The requests read so far, in order.</summary>
    public IReadOnlyList<Received> Requests => [.. requests];

    /// <summary>The connections accepted (Interlocked).</summary>
    private int connections;

    /// <summary>Stops listening, closes every connection, and waits for the loops (5 s at most).</summary>
    public void Dispose()
    {
        stopping.Cancel();
        listener.Stop();
        foreach (Socket socket in open.Keys)
        {
            socket.Dispose();
        }

        serving.Wait(TimeSpan.FromSeconds(5));
        stopping.Dispose();
    }

    /// <summary>Accepts until disposal, each connection served on its own long-running task.</summary>
    private void Accept()
    {
        while (!stopping.IsCancellationRequested)
        {
            Socket socket;
            try
            {
                socket = listener.AcceptSocket();
            }
            catch (Exception e) when (e is SocketException or ObjectDisposedException or InvalidOperationException)
            {
                return;                                                 // stopped
            }

            Interlocked.Increment(ref connections);
            open[socket] = 0;
            Task.Factory.StartNew(() => Serve(socket), CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
        }
    }

    /// <summary>Reads one request, answers it, and closes (or holds) the connection.</summary>
    /// <param name="socket">The connection.</param>
    private void Serve(Socket socket)
    {
        try
        {
            socket.NoDelay = true;
            Received? request = Read(socket);
            if (request is null)
            {
                return;                                                 // closed before a whole request
            }

            requests.Enqueue(request);
            Reply reply = handler(request);
            for (int i = 0; i < reply.Pieces.Count; i++)
            {
                if (i > 0 && reply.PauseMs > 0)
                {
                    if (stopping.Token.WaitHandle.WaitOne(reply.PauseMs))
                    {
                        return;                                         // disposed mid-drip
                    }
                }

                socket.Send(reply.Pieces[i]);
            }

            if (reply.Hold)
            {
                stopping.Token.WaitHandle.WaitOne();
            }
        }
        catch (Exception e) when (e is SocketException or ObjectDisposedException)
        {
            // the peer went away (a fetch that gave up: its deadline, its bound): nothing to serve
        }
        finally
        {
            open.TryRemove(socket, out _);
            socket.Dispose();
        }
    }

    /// <summary>Reads a request head to its CRLF CRLF, then the body its Content-Length names.</summary>
    /// <param name="socket">The connection.</param>
    /// <returns>The request, or null when the peer closed first.</returns>
    private static Received? Read(Socket socket)
    {
        var buffer = new List<byte>();
        byte[] chunk = new byte[16384];
        int end;
        while ((end = IndexOfHeadEnd(buffer)) < 0)
        {
            int n = socket.Receive(chunk);
            if (n == 0)
            {
                return null;
            }

            buffer.AddRange(chunk.AsSpan(0, n));
        }

        string head = Encoding.Latin1.GetString([.. buffer.Take(end)]);
        int length = 0;
        foreach (string line in head.Split("\r\n").Skip(1))
        {
            string[] p = line.Split(':', 2);
            if (p.Length == 2 && p[0].Equals("Content-Length", StringComparison.OrdinalIgnoreCase))
            {
                length = int.Parse(p[1].Trim(), System.Globalization.CultureInfo.InvariantCulture);
            }
        }

        var body = new List<byte>(buffer.Skip(end + 4));
        while (body.Count < length)
        {
            int n = socket.Receive(chunk);
            if (n == 0)
            {
                return null;
            }

            body.AddRange(chunk.AsSpan(0, n));
        }

        return new Received(head, [.. body.Take(length)]);
    }

    /// <summary>Where CRLF CRLF starts in what was read, or -1.</summary>
    /// <param name="octets">The octets.</param>
    /// <returns>The index.</returns>
    private static int IndexOfHeadEnd(List<byte> octets)
    {
        for (int i = 0; i + 3 < octets.Count; i++)
        {
            if (octets[i] == '\r' && octets[i + 1] == '\n' && octets[i + 2] == '\r' && octets[i + 3] == '\n')
            {
                return i;
            }
        }

        return -1;
    }
}
