using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Globalization;
using System.Net.Sockets;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>How an answer that comes in parts ended for its client.</summary>
internal enum PartsEnd
{
    /// <summary>It goes on, or has not begun.</summary>
    None,

    /// <summary>As its framing says: the client has all of it.</summary>
    Whole,

    /// <summary>The connection ended in the middle of it, or before it, in order.</summary>
    Cut,

    /// <summary>It was reset: its stream with a code (<see cref="PartsAnswer.Code"/>), or the whole connection.</summary>
    Reset,
}

/// <summary>An answer as a <see cref="PartsClient"/> has it so far.</summary>
/// <param name="method">The request's method: a HEAD's answer ends with its head, whatever that says.</param>
internal sealed class PartsAnswer(string method)
{
    /// <summary>The request's method.</summary>
    public string Method { get; } = method;

    /// <summary>The stream it comes on (HTTP/2, HTTP/3).</summary>
    public ulong Stream { get; init; }

    /// <summary>The status; 0: no head came.</summary>
    public int Status { get; set; }

    /// <summary>The head's fields.</summary>
    public List<(string Name, string Value)> Fields { get; set; } = [];

    /// <summary>The fields behind the content; null: none came.</summary>
    public List<(string Name, string Value)>? Trailers { get; set; }

    /// <summary>The content so far.</summary>
    public MemoryStream Content { get; } = new();

    /// <summary>The lengths of what the content came in: HTTP/1.1's chunks, HTTP/2's DATA frames, HTTP/3's. Of an answer without any of them it has none.</summary>
    public List<int> Pieces { get; } = [];

    /// <summary>How it ended.</summary>
    public PartsEnd End { get; set; }

    /// <summary>The code of a stream's reset.</summary>
    public ulong Code { get; set; }

    /// <summary>The content's octets so far.</summary>
    public int Length => (int)Content.Length;

    /// <summary>The content so far, as Latin-1.</summary>
    public string Text => Encoding.Latin1.GetString(Content.GetBuffer(), 0, Length);

    /// <summary>A field's first value.</summary>
    /// <param name="name">The name (compared without case).</param>
    /// <returns>The value, or null.</returns>
    public string? Field(string name) => Fields.FirstOrDefault(f => f.Name.Equals(name, StringComparison.OrdinalIgnoreCase)).Value;

    /// <summary>What a failure shows of it.</summary>
    /// <returns>The status, the octets, the end.</returns>
    public override string ToString() => $"{Method}: status {Status}, {Length} octets in {Pieces.Count} pieces, {End}{(End == PartsEnd.Reset ? $" {Code:x}" : "")}";
}

/// <summary>
/// One connection that reads its answers as they arrive, over every version, with a strict reader of each version's framing. It reads only while it is asked to (<see cref="Until"/>): between two calls it is a client that takes nothing, but for
/// what its kernel takes by itself. HTTP/1.1's answers come in the order of their requests.
/// </summary>
internal sealed class PartsClient : IDisposable
{
    /// <summary>How an HTTP/1.1 answer goes on.</summary>
    private enum Next
    {
        /// <summary>With its head.</summary>
        Head,

        /// <summary>With a chunk's size.</summary>
        Size,

        /// <summary>With the octets of a chunk, or of a content whose length the head said.</summary>
        Octets,

        /// <summary>With the end of a chunk's line.</summary>
        LineEnd,

        /// <summary>With the line behind the last chunk.</summary>
        Last,

        /// <summary>With whatever comes before the connection's end.</summary>
        Anything,
    }

    /// <summary>SETTINGS_INITIAL_WINDOW_SIZE (RFC 9113 6.5.2).</summary>
    private const int InitialWindowSize = 4;

    /// <summary>SETTINGS_MAX_FIELD_SECTION_SIZE (RFC 9114 7.2.4.1).</summary>
    private const ulong MaxFieldSectionSize = 6;

    /// <summary>HTTP/1.1's connection, or null.</summary>
    public LoanWire? One { get; }

    /// <summary>HTTP/2's, or null.</summary>
    public H2Connection? Two { get; }

    /// <summary>HTTP/3's, or null.</summary>
    public H3Client? Three { get; }

    /// <summary>The answers that are owed or came, in the order of their requests.</summary>
    private readonly List<PartsAnswer> answers = [];

    /// <summary>HTTP/1.1: octets that came and say nothing whole yet.</summary>
    private byte[] held = [];

    /// <summary>HTTP/1.1: how the answer at hand goes on.</summary>
    private Next next;

    /// <summary>HTTP/1.1: how many octets of a chunk, or of a content of known length, are still to come.</summary>
    private long left;

    /// <summary>HTTP/2: whether the section at hand, which goes on in CONTINUATION frames, ends its stream: its first frame has said so.</summary>
    private bool endsBehind;

    /// <summary>HTTP/3: what reads each stream's frames, and how much of the connection's events it had.</summary>
    private readonly Dictionary<ulong, H3Stream> streams = [];

    /// <summary>HTTP/3: what decodes the heads; its own, for this reads each section once, as it came.</summary>
    private readonly QpackDecoder? decoder;

    /// <summary>HTTP/3: the events of the connection that were looked at.</summary>
    private int seen;

    /// <summary>HTTP/3: whether the connection is disposed, which it may be once.</summary>
    private bool gone;

    /// <summary>HTTP/2 and HTTP/3: whether the client opens its windows again as it reads (HTTP/3: from the next octet on). Else an answer stops where they end.</summary>
    public bool Consumes { get; set; } = true;

    /// <summary>A stream of HTTP/3's as far as it was read.</summary>
    private sealed class H3Stream : IDisposable
    {
        /// <summary>Its frames' reader.</summary>
        public H3Reader Reader { get; } = new(H3.ReadRequest | H3.FromServer);

        /// <summary>The frame at hand.</summary>
        public ulong Type { get; set; }

        /// <summary>A head's octets still to come.</summary>
        public ulong Missing { get; set; }

        /// <summary>Those that came.</summary>
        public List<byte> Section { get; } = [];

        /// <summary>How many octets stand before the first frame: a push stream's type and its number (RFC 9114 6.2.2), which is a small one here.</summary>
        public int Ahead { get; set; }

        /// <inheritdoc/>
        public void Dispose() => Reader.Dispose();
    }

    /// <summary>Connects.</summary>
    /// <param name="over">What it speaks.</param>
    /// <param name="port">The server's port on 127.0.0.1.</param>
    /// <param name="receiveBuffer">The socket's receive buffer over TCP (0: the kernel's own): a small one leaves what the client does not read with the server.</param>
    /// <param name="window">HTTP/2 and HTTP/3: the first window of each stream, in octets.</param>
    /// <param name="consumes"><see cref="Consumes"/>.</param>
    /// <param name="fieldLimit">HTTP/3: the largest section of fields that it says it takes (0: it says nothing).</param>
    public PartsClient(LentOver over, int port, int receiveBuffer = 0, uint window = 1 << 20, bool consumes = true, ulong fieldLimit = 0)
    {
        Consumes = consumes;
        switch (over)
        {
            case LentOver.Http1 or LentOver.Http1Tls:
                One = new LoanWire(port, over == LentOver.Http1Tls, receiveBuffer);
                break;
            case LentOver.Http2:
                Two = new H2Connection(port, receiveBuffer, (InitialWindowSize, window));
                break;
            case LentOver.Http2Tls:
                Two = TlsVisitor.Connect(port).Http2((InitialWindowSize, window));
                break;
            default:
                unsafe
                {
                    Three = new H3Client(port, configure: c =>
                    {
                        c->Params.InitialMaxStreamDataBidiLocal = window;
                        c->Params.InitialMaxData = Math.Max(window, 1 << 20);
                        c->Params.InitialMaxStreamsUni = 64;                // (what the server promises comes on streams of its own)
                    });
                }

                Assert.True(fieldLimit == 0 ? Three.Connect() : Three.Connect((MaxFieldSectionSize, fieldLimit)), $"the handshake ended with {Three.Closed}");
                Three.Quic.Connection.AutoConsume = consumes;
                decoder = new QpackDecoder(0, 0);
                break;
        }

        Two?.SendU32(H2Connection.WindowUpdate, 0, 1 << 30);                // (the connection's window is no stream's business here)
    }

    /// <summary>Asks for something.</summary>
    /// <param name="target">The request's target.</param>
    /// <param name="method">Its method.</param>
    /// <param name="version">Over HTTP/1.1: what the request line says.</param>
    /// <param name="fields">Over HTTP/1.1: more lines of the head, each with its end.</param>
    /// <param name="content">Its content, 16,384 octets at the most, which goes with the head; null: it has none.</param>
    /// <returns>The answer, of which nothing came yet.</returns>
    public PartsAnswer Ask(string target, string method = "GET", string version = "HTTP/1.1", string fields = "", string? content = null)
    {
        PartsAnswer answer;
        if (One is not null)
        {
            One.Send($"{method} {target} {version}\r\nHost: t\r\n{(content is null ? "" : $"Content-Length: {content.Length}\r\n")}{fields}\r\n{content}");
            answer = new PartsAnswer(method);
        }
        else if (Two is not null)
        {
            answer = new PartsAnswer(method) { Stream = (ulong)(answers.Count(static one => one.Stream % 2 == 1) * 2 + 1) };     // (the even ones are the server's)
            Two.SendRequest((int)answer.Stream, content is null, method, target);
            if (content is not null)
            {
                Two.SendFrame(H2Connection.Data, H2Connection.EndStream, (int)answer.Stream, Encoding.Latin1.GetBytes(content));
            }
        }
        else
        {
            answer = new PartsAnswer(method) { Stream = Three!.Send(H3Client.Request(method, target), content is null ? null : Encoding.Latin1.GetBytes(content)) };
            streams[answer.Stream] = new H3Stream();
            Three.Quic.Flush();
        }

        answers.Add(answer);
        return answer;
    }

    /// <summary>Over HTTP/1.1: waits for one answer more, whose request was sent by the test itself (<see cref="One"/>).</summary>
    /// <param name="method">The request's method.</param>
    /// <returns>The answer, of which nothing came yet.</returns>
    public PartsAnswer Expect(string method = "GET")
    {
        var answer = new PartsAnswer(method);
        answers.Add(answer);
        return answer;
    }

    /// <summary>Lets the server promise answers (server push). HTTP/2's may unless it is told otherwise; HTTP/3's has to know how many, and has heard of it when this returns.</summary>
    public void TakesPromises()
    {
        if (Three is not null)
        {
            Three.AllowPushes(60);
            Three.AwaitControlTaken();
        }
    }

    /// <summary>Over HTTP/2 and HTTP/3: waits for an answer that the server has promised, or will. Call it before anything of it is read: what comes on a stream that nobody waits for is passed over.</summary>
    /// <param name="number">Which of this connection's promises it is, from 0.</param>
    /// <returns>The answer, of which nothing came yet.</returns>
    public PartsAnswer ExpectPromise(int number)
    {
        // (RFC 9113 5.1.1: the server's streams are the even ones. Over HTTP/3 its control stream is 3 and its decoder's 7, and those of its pushes follow.)
        var answer = new PartsAnswer("GET") { Stream = Two is not null ? (ulong)(2 * number) + 2 : (ulong)(4 * number) + 11 };
        if (Three is not null)
        {
            streams[answer.Stream] = new H3Stream { Ahead = 2 };
        }

        answers.Add(answer);
        return answer;
    }

    /// <summary>Over HTTP/3: sends what was queued for the server and waits for nothing. (The other versions' calls have sent theirs.)</summary>
    public void Flush() => Three?.Quic.Flush();

    /// <summary>Takes nothing and asks for nothing for a while, but is there: over HTTP/3 it goes on saying what it has received.</summary>
    /// <param name="ms">How long.</param>
    public void Rest(int ms)
    {
        if (Three is null)
        {
            Pause.AtLeast(ms);
            return;
        }

        long until = Environment.TickCount64 + ms;
        Three.Quic.Pump(() => Environment.TickCount64 >= until, ms + 20_000, "a rest");
    }

    /// <summary>
    /// Is there until something is over, a server's stop say: over HTTP/3 a server says goodbye and waits until its client has acknowledged that (RFC 9114 5.2), and what was lent to an answer is the program's again once the last packet of it is acknowledged, which a client
    /// does up to 25 ms later where that one came alone. Both take a client that is there. (Over the other versions its kernel does that.)
    /// </summary>
    /// <param name="over">What ends it.</param>
    public void StaysUntil(Func<bool> over) => Three?.Quic.Pump(over, 20_000, "the end of what the client stays for");

    /// <summary>Reads until something is so, or no octet comes for some seconds.</summary>
    /// <param name="so">What to wait for, looked at behind each step.</param>
    /// <param name="what">Names it in a failure.</param>
    /// <exception cref="TimeoutException">It did not come.</exception>
    /// <exception cref="FormatException">The server broke a rule of the framing.</exception>
    public void Until(Func<bool> so, string what)
    {
        if (Three is not null)
        {
            try
            {
                Three.Quic.Pump(() =>
                {
                    Look();
                    return so();
                }, 20_000, what);
            }
            catch (TimeoutException e)
            {
                throw new TimeoutException($"{what}: {string.Join("; ", answers)}", e);
            }

            return;
        }

        while (!so())
        {
            if (One is not null ? !Step() : !Frame())
            {
                Assert.True(so(), $"{what}: the connection ended, {string.Join("; ", answers)}");
                return;
            }
        }
    }

    /// <summary>Reads until an answer has so much of its content.</summary>
    /// <param name="answer">The answer.</param>
    /// <param name="octets">How much.</param>
    public void UntilHas(PartsAnswer answer, int octets) => Until(() => answer.Length >= octets || answer.End != PartsEnd.None, $"{octets} octets");

    /// <summary>Reads until an answer's head came.</summary>
    /// <param name="answer">The answer.</param>
    public void UntilBegun(PartsAnswer answer) => Until(() => answer.Status != 0 || answer.End != PartsEnd.None, "a head");

    /// <summary>Reads until an answer is over, however that is.</summary>
    /// <param name="answer">The answer.</param>
    /// <returns>It.</returns>
    public PartsAnswer UntilOver(PartsAnswer answer)
    {
        Until(() => answer.End != PartsEnd.None, "an answer's end");
        return answer;
    }

    /// <summary>Ends this side of a connection over TCP, and reads on: the server learns that nothing more is asked for. Over TLS without a word of TLS's, as a client that closes does whose program is gone.</summary>
    /// <remarks>Nothing may be sent behind it, and a client of HTTP/2's that opens its windows again as it reads does that (<see cref="Consumes"/>).</remarks>
    /// <exception cref="InvalidOperationException">HTTP/3 has no side of a connection to end.</exception>
    public void EndSide()
    {
        if (Three is not null)
        {
            throw new InvalidOperationException("HTTP/3 has no side of a connection to end");
        }

        One?.ShutdownSend();
        Two?.ShutdownSend();
    }

    /// <summary>Over TCP: whether the server ends the connection now, in order, and nothing of an answer comes before that.</summary>
    /// <returns>True for an end; false for an answer's frame, or octets of HTTP/1.1. (HTTP/2's GOAWAY and other frames of the connection's own may come first.)</returns>
    public bool Ends()
    {
        if (One is not null)
        {
            return One.Ended();
        }

        while (Two!.ReadFrame() is { } frame)
        {
            if (frame.Stream != 0)
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>Ends the connection with a reset, without a word of what it speaks (HTTP/3: with the close that says it is done). Nothing may be read of it behind this.</summary>
    public void Abort()
    {
        One?.Abort();
        Two?.Abort();
        LeaveQuic();
    }

    /// <summary>Ends HTTP/3's connection, once: its memory is the library's own.</summary>
    private void LeaveQuic()
    {
        if (!gone)
        {
            gone = true;
            Three?.Dispose();
        }
    }

    /// <summary>Wants no more of one answer: its stream is reset (HTTP/2, HTTP/3).</summary>
    /// <param name="answer">The answer.</param>
    /// <exception cref="InvalidOperationException">HTTP/1.1 has no word for that.</exception>
    public void Cancel(PartsAnswer answer)
    {
        if (Two is not null)
        {
            Two.SendU32(H2Connection.RstStream, (int)answer.Stream, H2Connection.Cancel);
        }
        else if (Three is not null)
        {
            Assert.Equal(0, Three.Quic.Connection.StopStream(answer.Stream, H3Codes.RequestCancelled));
            Three.Quic.Flush();
        }
        else
        {
            throw new InvalidOperationException("HTTP/1.1 has no word for that");
        }
    }

    /// <inheritdoc/>
    public void Dispose()
    {
        One?.Dispose();
        Two?.Dispose();
        LeaveQuic();
        decoder?.Dispose();
        foreach (H3Stream stream in streams.Values)
        {
            stream.Dispose();
        }
    }

    // ---- HTTP/1.1 ---------------------------------------------------------------------------------------------

    /// <summary>Reads what the connection has, once, and takes all from it that is whole.</summary>
    /// <returns>False: the connection ended, and with it what was still owed.</returns>
    /// <exception cref="TimeoutException">No octet came for as long as the socket waits.</exception>
    private bool Step()
    {
        byte[] more = new byte[1 << 16];
        int n;
        bool torn = false;
        PartsEnd end = PartsEnd.Cut;
        try
        {
            n = One!.ReadSome(more);
        }
        catch (IOException e) when (e.InnerException is SocketException { SocketErrorCode: SocketError.TimedOut or SocketError.WouldBlock })
        {
            throw new TimeoutException($"no octet came: {string.Join("; ", answers)}", e);
        }
        catch (IOException e) when (e.InnerException is SocketException { SocketErrorCode: SocketError.ConnectionReset })
        {
            n = 0;
            end = PartsEnd.Reset;
        }
        catch (IOException e) when (e.InnerException is null)
        {
            (n, torn) = (0, true);                                          // (over TLS: the connection ended in the middle of a record, which is no end of anything)
        }

        if (n == 0)
        {
            PartsAnswer? first = answers.Find(a => a.End == PartsEnd.None);
            if (first is not null && next == Next.Anything && end == PartsEnd.Cut && !torn)
            {
                first.End = PartsEnd.Whole;                                 // (what such an answer's end is)
            }

            foreach (PartsAnswer answer in answers.Where(a => a.End == PartsEnd.None))
            {
                answer.End = end;
            }

            return false;
        }

        held = [.. held, .. more.AsSpan(0, n)];
        int taken = 0;
        while (held.Length > taken && Take(held.AsSpan(taken)) is var k and >= 0)
        {
            taken += k;
        }

        held = held[taken..];
        return true;
    }

    /// <summary>Takes the next thing of the answer at hand.</summary>
    /// <param name="octets">What is there, one octet at the least.</param>
    /// <returns>How many octets it took; -1: what comes next is not whole yet.</returns>
    /// <exception cref="FormatException">That is no HTTP/1.1, or not as this server writes it.</exception>
    private int Take(ReadOnlySpan<byte> octets)
    {
        PartsAnswer answer = answers.Find(a => a.End == PartsEnd.None) ?? throw new FormatException($"{octets.Length} octets behind the last answer: {Encoding.Latin1.GetString(octets[..Math.Min(80, octets.Length)])}");
        int line = octets.IndexOf("\r\n"u8);
        switch (next)
        {
            case Next.Head:
                int length = octets.IndexOf("\r\n\r\n"u8);
                if (length < 0)
                {
                    return -1;
                }

                string[] lines = Encoding.Latin1.GetString(octets[..length]).Split("\r\n");
                answer.Status = lines[0].StartsWith("HTTP/1.1 ", StringComparison.Ordinal) ? int.Parse(lines[0].AsSpan(9, 3), CultureInfo.InvariantCulture) : throw new FormatException($"no status line: {lines[0]}");
                answer.Fields = [.. lines[1..].Select(l => (l[..l.IndexOf(':')], l[(l.IndexOf(':') + 1)..].Trim()))];
                string? said = answer.Field("Content-Length"), coding = answer.Field("Transfer-Encoding");
                if (said is not null && coding is not null)
                {
                    throw new FormatException("a length and a coding");
                }

                left = 0;
                if (answer.Method == "HEAD" || answer.Status is < 200 or 204 or 304)
                {
                    answer.End = PartsEnd.Whole;
                }
                else if (coding is not null)
                {
                    next = coding == "chunked" ? Next.Size : throw new FormatException($"the coding {coding}");
                }
                else if (said is null)
                {
                    next = Next.Anything;
                }
                else if ((left = long.Parse(said, CultureInfo.InvariantCulture)) == 0)
                {
                    answer.End = PartsEnd.Whole;
                }
                else
                {
                    next = Next.Octets;
                }

                return length + 4;
            case Next.Size:
                if (line < 0)
                {
                    return -1;
                }

                string size = Encoding.Latin1.GetString(octets[..line]);
                left = long.Parse(size, NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture);
                if (size != left.ToString("x", CultureInfo.InvariantCulture))
                {
                    throw new FormatException($"a chunk of \"{size}\" octets");
                }

                if (left > 0)
                {
                    answer.Pieces.Add((int)left);
                }

                next = left == 0 ? Next.Last : Next.Octets;
                return line + 2;
            case Next.Octets:
                int n = (int)Math.Min(left, octets.Length);
                answer.Content.Write(octets[..n]);
                left -= n;
                if (left == 0)
                {
                    bool chunked = answer.Field("Transfer-Encoding") is not null;
                    next = chunked ? Next.LineEnd : Next.Head;
                    answer.End = chunked ? PartsEnd.None : PartsEnd.Whole;
                }

                return n;
            case Next.LineEnd or Next.Last:
                if (octets.Length < 2)
                {
                    return -1;
                }

                if (line != 0)
                {
                    throw new FormatException($"no line's end behind a chunk: {Convert.ToHexString(octets[..2])}");
                }

                answer.End = next == Next.Last ? PartsEnd.Whole : PartsEnd.None;
                next = next == Next.Last ? Next.Head : Next.Size;
                return 2;
            default:
                answer.Content.Write(octets);
                return octets.Length;
        }
    }

    // ---- HTTP/2 -----------------------------------------------------------------------------------------------

    /// <summary>Reads a frame.</summary>
    /// <returns>False: the connection ended, and with it what was still owed.</returns>
    /// <exception cref="TimeoutException">No octet came for as long as the socket waits.</exception>
    /// <exception cref="FormatException">It broke a rule.</exception>
    private bool Frame()
    {
        H2Frame? read;
        try
        {
            read = Two!.ReadFrame();
        }
        catch (SocketException e) when (e.SocketErrorCode is SocketError.TimedOut or SocketError.WouldBlock)
        {
            throw new TimeoutException($"no octet came: {string.Join("; ", answers)}", e);
        }
        catch (Exception e) when (e is IOException or SocketException && Two!.AnswerPings)
        {
            Two.AnswerPings = false;                                        // (the answer to a PING found nobody any more; what the server had sent before it went is still to be read)
            return true;
        }

        if (read is not H2Frame frame)
        {
            foreach (PartsAnswer one in answers.Where(a => a.End == PartsEnd.None))
            {
                one.End = Two.WasReset ? PartsEnd.Reset : PartsEnd.Cut;
            }

            return false;
        }

        PartsAnswer? answer = answers.Find(a => a.Stream == (ulong)frame.Stream);
        if (answer is null || frame.Type == H2Connection.WindowUpdate)
        {
            return true;
        }

        if (answer.End != PartsEnd.None)
        {
            // (A server may still reset a stream that it has answered: RFC 9113 8.1's NO_ERROR. Anything else is too much.)
            return frame.Type == H2Connection.RstStream ? true : throw new FormatException($"a frame of type {frame.Type} behind a stream's end: {answer}");
        }

        bool ends = frame.Type is H2Connection.Headers or H2Connection.Data && (frame.Flags & H2Connection.EndStream) != 0;
        switch (frame.Type)
        {
            case H2Connection.Headers or H2Connection.Continuation:
                endsBehind |= ends;
                if ((frame.Flags & H2Connection.EndHeaders) == 0)
                {
                    return true;
                }

                (ends, endsBehind) = (endsBehind, false);
                Took(answer, Two.Decoded[frame.Stream]);
                break;
            case H2Connection.Data:
                if (answer.Status == 0 || answer.Trailers is not null)
                {
                    throw new FormatException($"DATA outside a content: {answer}");
                }

                answer.Content.Write(frame.Payload);
                answer.Pieces.Add(frame.Payload.Length);
                if (Consumes && frame.Payload.Length > 0)
                {
                    try
                    {
                        Two.SendU32(H2Connection.WindowUpdate, 0, (uint)frame.Payload.Length);
                        if (!ends)
                        {
                            Two.SendU32(H2Connection.WindowUpdate, frame.Stream, (uint)frame.Payload.Length);
                        }
                    }
                    catch (Exception e) when (e is SocketException or IOException)
                    {
                        // (The server has ended the connection, which the next read says once what came before has been read.)
                    }
                }

                break;
            case H2Connection.RstStream:
                answer.End = PartsEnd.Reset;
                answer.Code = BinaryPrimitives.ReadUInt32BigEndian(frame.Payload);
                return true;
        }

        if (ends)
        {
            answer.End = PartsEnd.Whole;
        }
        else if (answer.Trailers is not null)
        {
            throw new FormatException("trailers that do not end their stream");
        }

        return true;
    }

    /// <summary>A section of fields came: the head, or the trailers.</summary>
    /// <param name="answer">The answer.</param>
    /// <param name="fields">The fields.</param>
    /// <exception cref="FormatException">It is neither.</exception>
    private static void Took(PartsAnswer answer, IReadOnlyList<HpackField> fields)
    {
        string? status = fields.FirstOrDefault(f => f.Name == ":status")?.Value;
        List<(string, string)> regular = [.. fields.Where(f => !f.Name.StartsWith(':')).Select(f => (f.Name, f.Value))];
        if (answer.Status == 0 && status is not null)
        {
            answer.Status = int.Parse(status, CultureInfo.InvariantCulture);
            answer.Fields = regular;
        }
        else if (answer.Status != 0 && status is null && answer.Trailers is null)
        {
            answer.Trailers = regular;
        }
        else
        {
            throw new FormatException($"a section that is neither head nor trailers: {answer}");
        }
    }

    // ---- HTTP/3 -----------------------------------------------------------------------------------------------

    /// <summary>Takes what came since the last look.</summary>
    /// <exception cref="FormatException">It broke a rule.</exception>
    private void Look()
    {
        List<QuicSeen> events = Three!.Quic.Connection.Events;
        for (; seen < events.Count; seen++)
        {
            QuicSeen e = events[seen];
            if (e.Kind == QuicApi.EventClosed)
            {
                foreach (PartsAnswer one in answers.Where(a => a.End == PartsEnd.None))
                {
                    one.End = PartsEnd.Cut;
                }

                continue;
            }

            if (!streams.TryGetValue(e.A, out H3Stream? stream) || answers.Find(a => a.Stream == e.A) is not { } answer)
            {
                continue;
            }

            if (e.Kind == QuicApi.EventStreamReset)
            {
                answer.End = PartsEnd.Reset;
                answer.Code = e.B;
            }
            else if (e.Kind == QuicApi.EventStream)
            {
                Feed(answer, stream, e.Data ?? []);
                if ((e.Flags & QuicApi.EfFin) != 0)
                {
                    answer.End = stream.Reader.End() == 0 && answer.Status != 0 ? PartsEnd.Whole : throw new FormatException($"a FIN inside a frame, or before the head: {answer}");
                }
            }
        }
    }

    /// <summary>Takes some octets of a stream.</summary>
    /// <param name="answer">The answer on it.</param>
    /// <param name="stream">How far it was read.</param>
    /// <param name="octets">The octets.</param>
    /// <exception cref="FormatException">They broke a rule.</exception>
    private void Feed(PartsAnswer answer, H3Stream stream, byte[] octets)
    {
        int ahead = Math.Min(stream.Ahead, octets.Length);
        stream.Ahead -= ahead;
        H3Outcome outcome = stream.Reader.Feed(octets[ahead..]);
        if (outcome.Error != 0)
        {
            throw new FormatException($"the reader's error {outcome.Error:x}: {answer}");
        }

        foreach (H3Seen e in outcome.Events)
        {
            if (e.Event == H3.EventFrame)
            {
                stream.Type = e.Type;
                if (e.Type == H3.Headers)
                {
                    stream.Missing = e.Value;
                    stream.Section.Clear();
                }
                else if (e.Type == H3.Data)
                {
                    answer.Pieces.Add((int)e.Value);
                }
            }
            else if (e.Event == H3.EventPayload && stream.Type == H3.Headers)
            {
                stream.Section.AddRange(Convert.FromHexString(e.Data));
            }
            else if (e.Event == H3.EventPayload && stream.Type == H3.Data)
            {
                answer.Content.Write(Convert.FromHexString(e.Data));
            }

            if (stream.Type == H3.Headers && (ulong)stream.Section.Count == stream.Missing && stream.Missing != 0)
            {
                HpackDecoded decoded = decoder!.Decode(answer.Stream, [.. stream.Section]);
                Assert.Equal(0, decoded.Result);
                stream.Missing = 0;
                Took(answer, decoded.Fields);
            }
        }
    }
}

/// <summary>A server whose program is the test itself: it takes each request, gives the parts of its answer one by one on the test's own thread, and hears of events where it asks for them.</summary>
internal sealed class PartsServer : IDisposable
{
    /// <summary>The server.</summary>
    private readonly LoanServer server;

    /// <summary>The requests that nobody took yet.</summary>
    private readonly BlockingCollection<Exchange> asked = [];

    /// <summary>The events that nobody heard yet, by their words.</summary>
    private readonly BlockingCollection<nint> heard = [];

    /// <summary>Starts it.</summary>
    /// <param name="over">What its clients speak.</param>
    /// <param name="by">How requests and events come: from a ring, or from a handler and its event function.</param>
    /// <param name="workers">Its workers.</param>
    /// <param name="edit">Changes its options last; null: nothing.</param>
    /// <param name="configure">Changes its QUIC configuration; null: nothing.</param>
    /// <param name="atOnce">Which targets are answered where they come, with "now", and never reach the test; null: none.</param>
    public PartsServer(LentOver over, LentBy by = LentBy.Ring, uint workers = 1, TestServer.OptionsEdit? edit = null, QuicConfigSetter? configure = null, Predicate<string>? atOnce = null)
    {
        Over = over;
        server = new LoanServer(over, by, x =>
        {
            if (atOnce?.Invoke(x.Target) == true)
            {
                x.Respond(200, "now");
                return;
            }

            if (by == LentBy.Handler)
            {
                Assert.Equal(0, x.Defer());
            }

            asked.Add(x);
        }, workers, edit: edit, configure: configure, hears: heard.Add);
    }

    /// <summary>What its clients speak.</summary>
    public LentOver Over { get; }

    /// <summary>Its port.</summary>
    public int Port => server.Port;

    /// <summary>The library's server.</summary>
    public nint Pointer => server.Pointer;

    /// <summary>Makes a client of its kind.</summary>
    /// <param name="receiveBuffer">As <see cref="PartsClient"/> has it.</param>
    /// <param name="window">Likewise.</param>
    /// <param name="consumes">Likewise.</param>
    /// <param name="fieldLimit">Likewise.</param>
    /// <returns>The client.</returns>
    public PartsClient Connect(int receiveBuffer = 0, uint window = 1 << 20, bool consumes = true, ulong fieldLimit = 0) => new(Over, Port, receiveBuffer, window, consumes, fieldLimit);

    /// <summary>The next request.</summary>
    /// <returns>It, deferred: this thread answers it.</returns>
    /// <exception cref="TimeoutException">None came in time.</exception>
    public Exchange Next() => asked.TryTake(out Exchange? x, 20_000) ? x : throw new TimeoutException($"no request came ({server.Failure})");

    /// <summary>The next request, however long it takes.</summary>
    /// <param name="ends">Ends the wait.</param>
    /// <returns>It; null: the wait was ended.</returns>
    public Exchange? TakeNext(CancellationToken ends) => Taken(asked, ends, out Exchange? x) ? x : null;

    /// <summary>The next event, however long it takes.</summary>
    /// <param name="ends">Ends the wait.</param>
    /// <returns>Its word; null: the wait was ended.</returns>
    public nint? HearsNext(CancellationToken ends) => Taken(heard, ends, out nint word) ? word : null;

    /// <summary>Takes from a queue until something is there.</summary>
    /// <typeparam name="T">What is in it.</typeparam>
    /// <param name="queue">The queue.</param>
    /// <param name="ends">Ends the wait.</param>
    /// <param name="what">What it took.</param>
    /// <returns>False: the wait was ended.</returns>
    private static bool Taken<T>(BlockingCollection<T> queue, CancellationToken ends, [System.Diagnostics.CodeAnalysis.MaybeNullWhen(false)] out T what)
    {
        try
        {
            return queue.TryTake(out what, Timeout.Infinite, ends);
        }
        catch (OperationCanceledException)
        {
            what = default;
            return false;
        }
    }

    /// <summary>Whether no request comes for a while.</summary>
    /// <param name="ms">How long to wait.</param>
    /// <returns>Whether none did.</returns>
    public bool NoneFor(int ms) => !asked.TryTake(out _, ms);

    /// <summary>Asks for events (httpasm_exchange_watch).</summary>
    /// <param name="x">The exchange.</param>
    /// <param name="events"><see cref="ExchangeEvents"/>.</param>
    /// <param name="room">How many octets may wait at the most for <see cref="ExchangeEvents.Room"/>.</param>
    /// <param name="word">What <see cref="Hears"/> gives when it comes.</param>
    /// <returns>Those that are so already, or <see cref="ExchangeEvents.Failed"/>.</returns>
    public uint Watch(Exchange x, uint events, int room = 0, nint word = 0) => server.Watch(x, events, room, word);

    /// <summary>The next event.</summary>
    /// <returns>Its word.</returns>
    /// <exception cref="TimeoutException">None came in time.</exception>
    public nint Hears() => heard.TryTake(out nint word, 20_000) ? word : throw new TimeoutException($"no event came ({server.Failure})");

    /// <summary>Whether no event comes for a while.</summary>
    /// <param name="ms">How long to wait.</param>
    /// <returns>Whether none did.</returns>
    public bool HearsNothingFor(int ms) => !heard.TryTake(out _, ms);

    /// <summary>Waits until an event is so: asks, and hears, as often as it takes, for an event may come for nothing.</summary>
    /// <param name="x">The exchange.</param>
    /// <param name="what">The event, one.</param>
    /// <param name="room">As <see cref="Watch"/> has it.</param>
    public void WaitFor(Exchange x, uint what, int room = 0)
    {
        while ((Watch(x, what, room) & what) == 0)
        {
            _ = Hears();
        }
    }

    /// <summary>Stops it: a grace of five seconds at the most.</summary>
    public void Stop() => server.Stop();

    /// <summary>Stops it, and has those who wait for the next request or event (<see cref="TakeNext"/>, <see cref="HearsNext"/>) come to an end once they have had what is there: nothing comes any more. What is under way is answered meanwhile, or its grace is over.</summary>
    public void StopForGood()
    {
        server.Stop();
        asked.CompleteAdding();
        heard.CompleteAdding();
    }

    /// <summary>Ends it.</summary>
    public void Dispose() => server.Dispose();
}
