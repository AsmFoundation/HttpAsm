using System.Buffers.Binary;
using System.Diagnostics;
using System.Globalization;
using System.Net.Sockets;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>What a client owes its server, and does not give: each is a thing that a server waits for with a clock of its own.</summary>
public enum Owed
{
    /// <summary>The rest of TLS's handshake.</summary>
    Handshake,

    /// <summary>A request, on a new connection.</summary>
    FirstRequest,

    /// <summary>The next one, behind an answer.</summary>
    NextRequest,

    /// <summary>The rest of a head.</summary>
    Head,

    /// <summary>The rest of a request's content.</summary>
    Content,

    /// <summary>To read its answer: the socket is full. Over HTTP/3: to acknowledge anything of it.</summary>
    Answer,

    /// <summary>To open the window of its answer's stream, over HTTP/2 and HTTP/3.</summary>
    Window,

    /// <summary>To open the window of its connection, over HTTP/2 and HTTP/3.</summary>
    ConnectionWindow,
}

/// <summary>
/// A client over HTTP/1.1, HTTP/2 or HTTP/3 that does everything up to what it owes, and then nothing, until it is asked what came of that, or told to make good on it.
/// </summary>
/// <remarks>Its server answers "/large" with more than it takes while nobody reads (<see cref="LargeOver"/>), and anything else with how many octets of content came, in letters. Every answer has to say its length.</remarks>
internal sealed class Debtor : IDisposable
{
    /// <summary>How long the large answer is at the least over TCP: a server's kernel has room for 4 MiB, and a client's for 6.</summary>
    public const int Large = 24 << 20;

    /// <summary>
    /// What a time may be shorter by, ms, for a client of HTTP/3 that looks at a clock as exact as its worker's for QUIC. For how long that worker was busy it knows by a kernel's tick alone, 4 ms: so much of a turn that took long may count for somebody who sent at its end. (Over TCP both look at
    /// the coarse clock, and no time is ever shorter.)
    /// </summary>
    public const int Moment = 5;

    /// <summary>What an HTTP/3 client lets its server send, on one stream or on the whole connection, where it will owe more.</summary>
    private const ulong SmallWindow = 20_000;

    /// <summary>As far as any window goes (RFC 9113 6.9.1).</summary>
    private const uint MostWindow = 0x7FFFFFFF;

    /// <summary>What a new connection lets a server send, whatever its SETTINGS say (RFC 9113 6.9.2).</summary>
    private const int FirstWindow = 65_535;

    /// <summary>SETTINGS_INITIAL_WINDOW_SIZE.</summary>
    private const int StreamWindow = 4;

    /// <summary>The content that it says it has.</summary>
    private const int ContentLength = 1_000;

    /// <summary>The stream of the request that asks whether an HTTP/2 connection goes on, where the one before it was reset.</summary>
    private const int Next = 3;

    /// <summary>What it owes.</summary>
    private readonly Owed _owed;

    /// <summary>Its connection over HTTP/1.1, or one that has not come that far; else null.</summary>
    private readonly RawConnection? _one;

    /// <summary>Its connection over HTTP/2, or null.</summary>
    private readonly H2Connection? _two;

    /// <summary>Its connection over HTTP/3, or null. It stands still while none of this class's methods runs: then it acknowledges nothing either.</summary>
    private readonly H3Client? _three;

    /// <summary>The rest of its field block over HTTP/2, for <see cref="Owed.Head"/>; over HTTP/3 whatever is left of its request.</summary>
    private readonly byte[] _rest = [];

    /// <summary>The stream whose request is under way, or is the next.</summary>
    private readonly int _stream = 1;

    /// <summary>The same of <see cref="_three"/>: the stream of its request, or null where there is none under way.</summary>
    private readonly ulong? _its;

    /// <summary>When what its server waits for began, by the clock that its workers read for QUIC (<see cref="Stopwatch.GetTimestamp"/>).</summary>
    private readonly long _since = Stopwatch.GetTimestamp();

    /// <summary>What a client of a version may owe.</summary>
    /// <param name="over">The version.</param>
    /// <returns>All of it.</returns>
    public static IEnumerable<Owed> MayOwe(LentOver over) => Enum.GetValues<Owed>()
        .Where(owed => owed != Owed.Handshake || over is LentOver.Http1Tls or LentOver.Http2Tls or LentOver.Http3)
        .Where(owed => owed < Owed.Window || over is LentOver.Http2 or LentOver.Http2Tls or LentOver.Http3);

    /// <summary>How long the large answer is at the least: over QUIC there is no kernel that takes any of it from the server, and what a client may be sent unacknowledged is a small part of this.</summary>
    /// <param name="over">The version.</param>
    /// <returns>The octets.</returns>
    public static int LargeOver(LentOver over) => over == LentOver.Http3 ? 2 << 20 : Large;

    /// <summary>Connects, and goes as far as it goes.</summary>
    /// <param name="over">The version.</param>
    /// <param name="port">The server's port.</param>
    /// <param name="owed">What it will owe.</param>
    /// <exception cref="IOException">The server ended the connection on the way there.</exception>
    /// <exception cref="SocketException">It did so with a reset, or nobody listens there.</exception>
    public unsafe Debtor(LentOver over, int port, Owed owed)
    {
        _owed = owed;
        long began = Since = Environment.TickCount64;
        if (over == LentOver.Http3)
        {
            _three = new H3Client(port, configure: c =>
            {
                c->Params.InitialMaxStreamDataBidiLocal = owed == Owed.Window ? SmallWindow : c->Params.InitialMaxStreamDataBidiLocal;
                c->Params.InitialMaxData = owed == Owed.ConnectionWindow ? SmallWindow : c->Params.InitialMaxData;
            });
            if (owed == Owed.Handshake)
            {
                _three.Quic.Flush();                                        // (its first flight, and nothing behind it)
                return;
            }

            if (!_three.Connect())
            {
                throw new IOException($"the connection ended in its handshake: {_three.Closed}");
            }

            _since = owed == Owed.FirstRequest ? _since : Stopwatch.GetTimestamp();
            _three.Quic.Connection.AutoConsume = owed < Owed.Window;        // (who consumes nothing opens no window)
            switch (owed)
            {
                case Owed.FirstRequest:
                    break;
                case Owed.NextRequest:
                    H3Answer first = _three.Exchange(H3Client.Request("GET", "/"));
                    if (_three.Closed is not null)
                    {
                        throw new IOException("the connection ended before its first answer");
                    }

                    Assert.Equal("0", first.Text);
                    break;
                case Owed.Head or Owed.Content:
                    _its = _three.NewStream();
                    byte[] head = _three.Headers(_its.Value, owed == Owed.Head ? H3Client.Request("GET", "/") : H3Client.Request("POST", "/", ("content-length", ContentLength.ToString(CultureInfo.InvariantCulture))));
                    _rest = owed == Owed.Head ? head[2..] : new byte[ContentLength / 2];
                    _three.Write(_its.Value, owed == Owed.Head ? head[..2] : [.. head, .. H3Wire.Head(H3.Data, ContentLength), .. _rest]);
                    break;
                default:
                    _its = _three.Send(H3Client.Request("GET", "/large"));
                    break;
            }

            _three.Quic.Flush();
            Began = Environment.TickCount64 - began;
            return;
        }

        if (owed == Owed.Handshake)
        {
            _one = new RawConnection(port);
            _one.Send("\x16\x03\x01");                                      // (so begins the record that a ClientHello comes in)
            return;
        }

        if (over is LentOver.Http1 or LentOver.Http1Tls)
        {
            _one = over == LentOver.Http1 ? new RawConnection(port) : TlsVisitor.Connect(port, protocols: "http/1.1").Http1();
            Since = owed == Owed.FirstRequest ? Since : Environment.TickCount64;
            _one.Send(owed switch
            {
                Owed.FirstRequest => "",
                Owed.NextRequest => "GET / HTTP/1.1\r\nHost: t\r\n\r\n",
                Owed.Head => "GET / HTTP/1.1\r\nHo",
                Owed.Content => $"POST / HTTP/1.1\r\nHost: t\r\nContent-Length: {ContentLength}\r\n\r\n{new string('x', ContentLength / 2)}",
                _ => "GET /large HTTP/1.1\r\nHost: t\r\n\r\n",
            });
            if (owed == Owed.NextRequest)
            {
                Assert.Equal("0", _one.ReadResponse().Text);
            }
        }
        else
        {
            (int, uint) window = (StreamWindow, owed == Owed.Window ? 1_000 : MostWindow);
            _two = over == LentOver.Http2 ? new H2Connection(port, true, window) : TlsVisitor.Connect(port).Http2(window);
            Since = owed == Owed.FirstRequest ? Since : Environment.TickCount64;
            switch (owed)
            {
                case Owed.FirstRequest:
                    break;
                case Owed.NextRequest:
                    _two.SendRequest(1);
                    Assert.Equal("0", Encoding.ASCII.GetString(_two.ReadResponse(1).Body));
                    _stream = 3;
                    break;
                case Owed.Head:
                    byte[] block = _two.RequestBlock();
                    _rest = block[2..];
                    _two.SendFrame(H2Connection.Headers, H2Connection.EndStream, 1, block.AsSpan(0, 2));
                    break;
                case Owed.Content:
                    _two.SendRequest(1, endStream: false, method: "POST", extra: ("content-length", ContentLength.ToString(CultureInfo.InvariantCulture)));
                    _two.SendFrame(H2Connection.Data, 0, 1, new byte[ContentLength / 2]);
                    break;
                default:
                    if (owed != Owed.ConnectionWindow)
                    {
                        _two.SendU32(H2Connection.WindowUpdate, 0, MostWindow - FirstWindow);
                    }

                    _two.SendRequest(1, path: "/large");
                    break;
            }
        }

        Began = Environment.TickCount64 - began;
    }

    /// <summary>When what its server waits for began, at the earliest: <see cref="Environment.TickCount64"/>.</summary>
    public long Since { get; }

    /// <summary>How long what it owes has been waited for, ms, by the clock that its server goes by: no less than the server has, but for <see cref="Moment"/>, which is in it.</summary>
    public long Took => _three is null ? Environment.TickCount64 - Since : (long)Stopwatch.GetElapsedTime(_since).TotalMilliseconds + Moment;

    /// <summary>How long it took until here, ms: where that is long, the machine held it up, and it may owe more than it meant to.</summary>
    public long Began { get; }

    /// <summary>Whether nothing comes for so long.</summary>
    /// <param name="ms">How long.</param>
    /// <returns>False where anything came, or the connection's end. Of an answer nobody can say so without reading it, and who reads it does not owe it: then this is true, and <see cref="Pays"/> tells.</returns>
    public bool Waits(int ms)
    {
        if (_three is not null && _owed is not (Owed.Handshake or Owed.Answer))
        {
            // (It acknowledges what comes, and opens no window for it.)
            _three.Quic.Run(ms);
            return _three.Closed is null && Goaways().Count == 0 && (_its is not { } stream || _three.ResetOf(stream) is null && (_owed >= Owed.Window || _three.Quic.Connection.DeliveredLength(stream) == 0));
        }

        if (_owed >= Owed.Answer || _three is not null)
        {
            Pause.AtLeast(ms);
            return true;
        }

        // (Read, and not only looked at: over TLS a session's ticket comes of its own accord, and is nothing that was said. Over HTTP/2 a window's update may come, which says nothing of this either. Behind the connection's end the socket is never quiet.)
        return _one is not null ? !_one.ServerClosed(ms) && _one.QuietFor(0) : _two!.FramesWithin(ms).All(static frame => frame.Type == H2Connection.WindowUpdate) && _two.QuietFor(0);
    }

    /// <summary>The GOAWAYs that came over HTTP/3.</summary>
    /// <returns>The stream that each names.</returns>
    private List<ulong> Goaways() => _three!.ServerStreams().Values.Any(static octets => octets.Length > 0 && octets[0] == H3.ControlStream)
        ? [.. _three.ServerControl().Events.Where(static e => e.Event == H3.EventFrame && e.Type == H3.Goaway).Select(static e => e.Value)] : [];

    /// <summary><see cref="End"/> over HTTP/3: it takes what comes from now on, and acknowledges it, but opens no window before there is an end. Who owes the handshake says nothing at all, or it would be over.</summary>
    /// <returns>In words.</returns>
    /// <exception cref="TimeoutException">Nothing came of it.</exception>
    private string EndOverHttp3()
    {
        QuicUdpClient quic = _three!.Quic;
        var said = new List<string>();
        if (_owed == Owed.Handshake)
        {
            quic.TakeUntil(() => _three.Closed is not null, 20_000, "the end of a handshake that gets no further");
        }

        quic.Pump(() => _three.Closed is not null || _its is { } stream && _three.Answered(stream) && (_owed >= Owed.Answer || _three.Answer(stream).Stopped is not null), 20_000, $"what comes of owing the {_owed}");
        said.AddRange(Goaways().Select(static id => $"GOAWAY {id}"));
        if (_its is { } its && _three.Closed is null)
        {
            H3Answer answer = _three.Answer(its);
            said.AddRange(answer.Code is not (0 or 200) ? [$"{answer.Code}"] : []);
            said.AddRange(answer.Stopped is { } stopped ? [$"STOP_SENDING 0x{stopped:x}"] : []);
            said.AddRange(answer.Reset is { } reset ? [$"RESET_STREAM 0x{reset:x}"] : []);
            quic.Connection.AutoConsume = true;                             // (the next answer needs room as well)
            _ = quic.Connection.Consumed(its, (ulong)quic.Connection.DeliveredLength(its));
            H3Answer next = _three.Exchange(H3Client.Request("GET", "/"));
            said.AddRange(next.Code == 200 ? ["goes on"] : []);
        }

        said.AddRange(_three.Closed is { } closed ? [$"closed 0x{closed.A:x}"] : []);
        return string.Join(", ", said);
    }

    /// <summary>Reads what the server has to say of it, to the connection's end, or that of its stream.</summary>
    /// <returns>In words: "408, closed", "GOAWAY 2, closed", "RST_STREAM 8, goes on" where the next request on the connection is served.</returns>
    /// <exception cref="TimeoutException">Over HTTP/3: nothing came of it.</exception>
    public string End()
    {
        if (_three is not null)
        {
            return EndOverHttp3();
        }

        if (_one is not null)
        {
            try
            {
                return _one.ServerClosed(20_000) ? "closed" : $"{_one.ReadResponse().Status}, {(_one.ServerClosed() ? "closed" : "open")}";
            }
            catch (SocketException e)
            {
                return e.SocketErrorCode == SocketError.ConnectionReset ? "reset" : e.SocketErrorCode.ToString();
            }
            catch (IOException)
            {
                return "closed in the middle";
            }
        }

        var said = new List<string>();
        while (_two!.ReadFrame() is { } frame)
        {
            switch (frame.Type)
            {
                case H2Connection.Headers when frame.Stream == Next:
                    said.Add("goes on");
                    return string.Join(", ", said);
                case H2Connection.Headers when _two.Decoded[frame.Stream].First(static field => field.Name == ":status").Value is var status && status != "200":
                    said.Add(status);
                    break;
                case H2Connection.GoAway:
                    said.Add($"GOAWAY {BinaryPrimitives.ReadUInt32BigEndian(frame.Payload.AsSpan(4))}");
                    break;
                case H2Connection.RstStream:
                    said.Add($"RST_STREAM {BinaryPrimitives.ReadUInt32BigEndian(frame.Payload)}");
                    _two.SendRequest(Next, method: "HEAD");                 // (its answer needs no window)
                    break;
            }
        }

        said.Add(_two.WasReset ? "reset" : "closed");
        return string.Join(", ", said);
    }

    /// <summary>Gives what it owes, and reads its answer.</summary>
    /// <returns>The answer's status and its content.</returns>
    /// <exception cref="IOException">The server ended the connection, or the stream, first.</exception>
    /// <exception cref="SocketException">It was silent, or it reset the connection.</exception>
    /// <exception cref="TimeoutException">Over HTTP/3: it was silent.</exception>
    public (int Status, byte[] Content) Pays()
    {
        if (_three is not null)
        {
            if (_owed == Owed.Handshake && !_three.Connect())
            {
                throw new IOException($"the connection ended in its handshake: {_three.Closed}");
            }

            ulong stream = _its ?? _three.Send(H3Client.Request("GET", "/"));
            if (_rest.Length > 0)
            {
                _three.Write(stream, _rest, fin: true);
            }

            if (_owed >= Owed.Window)
            {
                _three.Quic.Connection.AutoConsume = true;
                _ = _three.Quic.Connection.Consumed(stream, (ulong)_three.Quic.Connection.DeliveredLength(stream));
            }

            H3Answer three = _three.Await(stream, 60_000);
            return three.Fin ? (three.Code, three.Body) : throw new IOException($"the answer ended behind {three.Body.Length} octets: reset {three.Reset:x}, {_three.Closed}");
        }

        if (_one is not null)
        {
            _one.Send(_owed switch
            {
                Owed.FirstRequest or Owed.NextRequest => "GET / HTTP/1.1\r\nHost: t\r\n\r\n",
                Owed.Head => "st: t\r\n\r\n",
                Owed.Content => new string('x', ContentLength / 2),
                _ => "",
            });
            RawResponse answer = _one.ReadResponse();
            return (answer.Status, answer.Body);
        }

        switch (_owed)
        {
            case Owed.FirstRequest or Owed.NextRequest:
                _two!.SendRequest(_stream);
                break;
            case Owed.Head:
                _two!.SendFrame(H2Connection.Continuation, H2Connection.EndHeaders, 1, _rest);
                break;
            case Owed.Content:
                _two!.SendFrame(H2Connection.Data, H2Connection.EndStream, 1, new byte[ContentLength / 2]);
                break;
            case Owed.Window:
                _two!.SendU32(H2Connection.WindowUpdate, 1, MostWindow - 1_000);
                break;
            case Owed.ConnectionWindow:
                _two!.SendU32(H2Connection.WindowUpdate, 0, MostWindow);
                break;
        }

        H2Response two = _two!.ReadResponse(_stream);
        return (two.Status, two.Body);
    }

    /// <summary>What <see cref="Pays"/> has to give, of a server that waited: how long the content is that its answer says, or has.</summary>
    /// <param name="owed">What was owed.</param>
    /// <returns>The answer's text, or null for the large one.</returns>
    public static string? Served(Owed owed) => owed switch
    {
        Owed.Content => ContentLength.ToString(CultureInfo.InvariantCulture),
        >= Owed.Answer => null,
        _ => "0",
    };

    /// <summary>Closes its connection.</summary>
    public void Dispose()
    {
        _one?.Dispose();
        _two?.Dispose();
        _three?.Dispose();
    }
}
