using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) A server on 127.0.0.1 that carries a <see cref="StreamScript"/> out over HTTP/1.1 in the clear, one request after the other on each connection: what <see cref="ScriptedStreamOrigin"/> is for HTTP/2 and HTTP/3, so that one
/// script can hold a client to the same over all three. Of a plan it knows what HTTP/1.1 has: no request is turned away, and none is stopped in the middle of its content.
/// </summary>
internal sealed class ScriptedHttp1Origin : IDisposable
{
    /// <summary>The script.</summary>
    private readonly StreamScript script;

    /// <summary>The listener.</summary>
    private readonly TcpListener listener = new(IPAddress.Loopback, 0);

    /// <summary>Every connection, closed at the end.</summary>
    private readonly ConcurrentBag<Socket> sockets = [];

    /// <summary>What the connections' threads threw, but for a connection that broke.</summary>
    private readonly ConcurrentQueue<Exception> failures = new();

    /// <summary>Starts one.</summary>
    /// <param name="script">The script.</param>
    public ScriptedHttp1Origin(StreamScript script)
    {
        this.script = script;
        listener.Start();
        Port = ((IPEndPoint)listener.LocalEndpoint).Port;
        Task.Factory.StartNew(Accept, TaskCreationOptions.LongRunning);
    }

    /// <summary>Its port.</summary>
    public int Port { get; }

    /// <summary>What its threads met: a request that is none, or a fault of the script's own.</summary>
    /// <exception cref="Xunit.Sdk.XunitException">There was something.</exception>
    public void AssertNoFailures() => Assert.True(failures.IsEmpty, string.Join("\n", failures));

    /// <summary>Stops it, and ends every connection.</summary>
    public void Dispose()
    {
        listener.Stop();
        foreach (Socket socket in sockets)
        {
            socket.Dispose();
        }
    }

    /// <summary>Accepts until it is disposed, each connection on a thread of its own.</summary>
    private void Accept()
    {
        for (int number = 1; ; number++)
        {
            Socket socket;
            try
            {
                socket = listener.AcceptSocket();
            }
            catch (Exception e) when (e is InvalidOperationException or SocketException or ObjectDisposedException)
            {
                return;                                                     // stopped
            }

            sockets.Add(socket);
            int connection = number;
            Task.Factory.StartNew(() => Serve(socket, connection), TaskCreationOptions.LongRunning);
        }
    }

    /// <summary>Serves one connection until either side closes it.</summary>
    /// <param name="socket">The connection.</param>
    /// <param name="number">Its number, from 1.</param>
    private void Serve(Socket socket, int number)
    {
        socket.NoDelay = true;
        StreamSide side = script.Open(number, new Wire(socket));
        var reader = new Reader(side);
        byte[] buffer = new byte[65536];
        try
        {
            while (true)
            {
                bool goesOn;
                lock (script.Gate)
                {
                    goesOn = side.Step();
                }

                if (!socket.Poll(goesOn ? 0 : 2_000, SelectMode.SelectRead))
                {
                    continue;
                }

                int n = socket.Receive(buffer);
                if (n == 0)
                {
                    return;
                }

                lock (script.Gate)
                {
                    reader.Take(buffer.AsSpan(0, n));
                }
            }
        }
        catch (Exception e) when (e is SocketException or ObjectDisposedException)
        {
            // the client went, the script broke the answer off, or the test is over
        }
        catch (Exception e)
        {
            failures.Enqueue(e);
        }
        finally
        {
            lock (script.Gate)
            {
                side.OnEnd();
            }

            socket.Dispose();
        }
    }

    /// <summary>Reads a connection's requests, however their octets are cut.</summary>
    /// <param name="side">Whom it tells.</param>
    private sealed class Reader(StreamSide side)
    {
        /// <summary>What comes next.</summary>
        private enum Next
        {
            /// <summary>A request's head.</summary>
            Head,

            /// <summary>A content of known length.</summary>
            Content,

            /// <summary>A chunk's size line.</summary>
            Size,

            /// <summary>A chunk.</summary>
            Chunk,

            /// <summary>The line end behind a chunk.</summary>
            ChunkEnd,

            /// <summary>The lines behind the last chunk.</summary>
            Trailers,
        }

        /// <summary>The octets that are not read yet.</summary>
        private readonly List<byte> input = [];

        /// <summary>The request's number on the connection.</summary>
        private long stream;

        /// <summary>What is left of a content, or of a chunk.</summary>
        private long left;

        /// <summary>What comes next.</summary>
        private Next next;

        /// <summary>Octets came.</summary>
        /// <param name="octets">They.</param>
        public void Take(ReadOnlySpan<byte> octets)
        {
            input.AddRange(octets);
            while (Read())
            {
            }
        }

        /// <summary>Reads what comes next, where it is there.</summary>
        /// <returns>False: more has to come.</returns>
        private bool Read()
        {
            switch (next)
            {
                case Next.Head:
                    if (Upto("\r\n\r\n") is not { } head)
                    {
                        return false;
                    }

                    OnHead(head.Split("\r\n"));
                    return true;
                case Next.Content or Next.Chunk:
                    int n = (int)Math.Min(left, input.Count);
                    if (n == 0)
                    {
                        return false;
                    }

                    byte[] octets = Cut(n);
                    left -= n;
                    bool ends = next == Next.Content && left == 0;
                    if (left == 0)
                    {
                        next = next == Next.Content ? Next.Head : Next.ChunkEnd;
                    }

                    side.OnContent(stream, octets, ends);
                    return true;
                case Next.ChunkEnd:
                    if (Upto("\r\n") is not { } end)
                    {
                        return false;
                    }

                    Assert.Equal("", end);
                    next = Next.Size;
                    return true;
                case Next.Size:
                    if (Upto("\r\n") is not { } size)
                    {
                        return false;
                    }

                    left = long.Parse(size.Split(';')[0], NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture);
                    next = left == 0 ? Next.Trailers : Next.Chunk;
                    return true;
                default:
                    if (Upto("\r\n") is not { } line)
                    {
                        return false;
                    }

                    if (line.Length == 0)
                    {
                        next = Next.Head;
                        side.OnContent(stream, [], end: true);
                    }

                    return true;
            }
        }

        /// <summary>A request's head is there.</summary>
        /// <param name="lines">Its lines.</param>
        private void OnHead(string[] lines)
        {
            string[] line = lines[0].Split(' ');
            var fields = new List<HpackField> { new(":method", line[0]), new(":path", line[1]) };
            foreach (string[] field in lines.Skip(1).Select(text => text.Split(':', 2)))
            {
                fields.Add(new HpackField(field[0].ToLowerInvariant(), field[1].Trim()));
            }

            left = fields.FirstOrDefault(field => field.Name == "content-length") is { } length ? long.Parse(length.Value, CultureInfo.InvariantCulture) : 0;
            next = fields.Any(field => field.Name == "transfer-encoding") ? Next.Size : left > 0 ? Next.Content : Next.Head;
            side.OnHead(++stream, fields, end: next == Next.Head);
        }

        /// <summary>The octets up to some that are to come, and those as well.</summary>
        /// <param name="end">What they end with.</param>
        /// <returns>The text before the end; null: it is not there yet.</returns>
        private string? Upto(string end)
        {
            int at = CollectionsMarshal.AsSpan(input).IndexOf(Encoding.ASCII.GetBytes(end));
            return at < 0 ? null : Encoding.Latin1.GetString(Cut(at + end.Length)[..at]);
        }

        /// <summary>Takes octets off the front.</summary>
        /// <param name="count">How many.</param>
        /// <returns>They.</returns>
        private byte[] Cut(int count)
        {
            byte[] octets = [.. CollectionsMarshal.AsSpan(input)[..count]];
            input.RemoveRange(0, count);
            return octets;
        }
    }

    /// <summary>HTTP/1.1's messages.</summary>
    /// <param name="socket">The connection.</param>
    private sealed class Wire(Socket socket) : StreamWire
    {
        /// <summary>The answer's content goes in chunks, for its head names no length.</summary>
        private bool chunked;

        /// <summary>A piece, as long as the socket takes some: so a client that does not read holds up its own answer and no other connection of the script.</summary>
        /// <param name="stream">The request.</param>
        /// <returns>The octets.</returns>
        public override long Room(long stream) => socket.Poll(0, SelectMode.SelectWrite) ? 16_384 : 0;

        /// <inheritdoc/>
        public override void Head(long stream, (string Name, string Value)[] fields, bool end)
        {
            string? status = fields.FirstOrDefault(field => field.Name == ":status").Value;
            string lines = string.Concat(fields.Where(field => field.Name != ":status").Select(field => $"{field.Name}: {field.Value}\r\n"));
            if (status is null)
            {
                Send($"0\r\n{lines}\r\n");                                  // the fields behind a content in chunks
                return;
            }

            if (status[0] != '1')
            {
                bool framed = fields.Any(field => field.Name == "content-length") || status is "204" or "304";
                chunked = !framed && !end;
                lines += framed ? "" : end ? "content-length: 0\r\n" : "transfer-encoding: chunked\r\n";
            }

            Send($"HTTP/1.1 {status} So\r\n{lines}\r\n");
        }

        /// <inheritdoc/>
        public override void Data(long stream, ReadOnlySpan<byte> octets, bool end)
        {
            if (!octets.IsEmpty)
            {
                Send(chunked ? [.. Encoding.ASCII.GetBytes($"{octets.Length:x}\r\n"), .. octets, .. "\r\n"u8] : octets.ToArray());
            }

            if (end && chunked)
            {
                Send("0\r\n\r\n");
            }
        }

        /// <summary>Sends a text.</summary>
        /// <param name="text">It.</param>
        private void Send(string text) => Send(Encoding.Latin1.GetBytes(text));

        /// <summary>Sends octets, all of them.</summary>
        /// <param name="octets">They.</param>
        private void Send(byte[] octets)
        {
            for (int sent = 0; sent < octets.Length;)
            {
                sent += socket.Send(octets.AsSpan(sent));
            }
        }

        /// <summary>HTTP/1.1 has no way to ask: what went is taken for there.</summary>
        /// <param name="stream">The request.</param>
        /// <returns>True.</returns>
        public override bool HasArrived(long stream) => true;

        /// <summary>Ends the connection by a reset.</summary>
        /// <param name="request">The request.</param>
        public override void Break(StreamRequest request)
        {
            socket.LingerState = new LingerOption(true, 0);
            socket.Close();
        }

        /// <inheritdoc/>
        public override void Refuse(long stream) => throw new NotSupportedException("HTTP/1.1 turns no request away.");

        /// <inheritdoc/>
        public override void StopReading(long stream) => throw new NotSupportedException("HTTP/1.1 stops no content.");

        /// <inheritdoc/>
        public override void Leave(long last) => throw new NotSupportedException("HTTP/1.1 has no GOAWAY.");

        /// <inheritdoc/>
        public override void PassOver(long stream) => throw new NotSupportedException("HTTP/1.1 passes no request over.");

        /// <summary>None: nothing may stand between two messages.</summary>
        /// <param name="stream">The request.</param>
        /// <param name="random">Unused.</param>
        public override void Noise(long stream, Random random)
        {
        }
    }
}
