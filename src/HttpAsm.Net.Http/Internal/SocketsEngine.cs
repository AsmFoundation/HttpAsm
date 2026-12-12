using System.Buffers;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using HttpAsm.Net.Http.Interop;

namespace HttpAsm.Net.Http.Internal;

/// <summary>
/// C0's second engine: .NET's own <see cref="Socket"/> does the I/O, asynchronously on its thread pool, and the
/// library's sans-I/O HTTP/1.1 code frames each buffer - httpasm_h1_write_request writes the head,
/// httpasm_h1_parse_response reads the answer's, httpasm_h1_chunked_decode undoes chunked framing. Connections are
/// pooled per origin; a request takes one for its whole exchange (HTTP/1.1, no pipelining).
/// </summary>
/// <remarks>
/// What it measures: the cost of keeping .NET's socket layer and moving only the protocol into assembly - the
/// managed share of SocketsHttpHandler that is HTTP rather than I/O.
/// </remarks>
internal sealed class SocketsEngine : IClientEngine
{
    /// <summary>Each origin's pool of connections.</summary>
    private readonly ConcurrentDictionary<Origin, ConnectionPool> _pools = new();

    /// <summary>The options, copied by the handler.</summary>
    private readonly HttpAsmClientOptions _options;

    /// <summary>An engine with these options.</summary>
    /// <param name="options">The handler's copy.</param>
    internal SocketsEngine(HttpAsmClientOptions options) => _options = options;

    /// <inheritdoc/>
    public async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, Origin origin, CancellationToken cancellationToken)
    {
        // The body is read before a connection is taken: a slow content stream must not hold a connection.
        var body = request.Content is null ? null : await request.Content.ReadAsByteArrayAsync(cancellationToken).ConfigureAwait(false);
        var pool = _pools.GetOrAdd(origin, static (o, options) => new ConnectionPool(o, options), _options);
        await pool.WaitForRoomAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            for (var attempt = 0; ; attempt++)
            {
                var (connection, reused) = await pool.RentAsync(cancellationToken).ConfigureAwait(false);
                try
                {
                    var response = await connection.ExchangeAsync(request, origin, body, cancellationToken).ConfigureAwait(false);
                    if (connection.KeepAlive)
                        pool.Return(connection);
                    else
                        connection.Dispose();
                    return response;
                }
                catch (StaleConnectionException e) when (reused && attempt == 0 && (e.BeforeSend || IsIdempotent(request.Method)))
                {
                    // A reused connection found unusable: before the request left, any request may go again on a new
                    // connection; after it left (the server closed before any octet of an answer), only an idempotent
                    // one may (RFC 9112 9.3.1, RFC 9110 9.2.2) - the server may have acted on it.
                    connection.Dispose();
                }
                catch
                {
                    connection.Dispose();
                    throw;
                }
            }
        }
        finally
        {
            pool.Release();
        }
    }

    /// <inheritdoc/>
    public void Dispose()
    {
        foreach (var pool in _pools.Values)
            pool.Dispose();
        _pools.Clear();
    }

    /// <summary>Whether a method is idempotent (RFC 9110 9.2.2): a request the server may have received can be sent
    /// again only then.</summary>
    /// <param name="method">The request's method.</param>
    /// <returns>True for GET, HEAD, OPTIONS, TRACE, PUT and DELETE.</returns>
    private static bool IsIdempotent(HttpMethod method) =>
        method == HttpMethod.Get || method == HttpMethod.Head || method == HttpMethod.Options
        || method == HttpMethod.Trace || method == HttpMethod.Put || method == HttpMethod.Delete;

    /// <summary>A reused connection turned out unusable: octets no request asked for were waiting on it before the
    /// request was sent, or the server closed it before any octet of an answer came.</summary>
    /// <param name="beforeSend">True when found before any octet of the request left: any request may go again.</param>
    private sealed class StaleConnectionException(bool beforeSend) : Exception
    {
        /// <summary>True when found before any octet of the request left; false when the server closed the connection
        /// after the request was sent, so only an idempotent request may go again.</summary>
        internal bool BeforeSend { get; } = beforeSend;
    }

    /// <summary>One origin's connections: idle ones to reuse, and room for at most the options' count at once.</summary>
    private sealed class ConnectionPool : IDisposable
    {
        private readonly ConcurrentBag<Connection> _idle = new();
        private readonly SemaphoreSlim _room;
        private readonly Origin _origin;
        private readonly TimeSpan _connectTimeout;

        /// <summary>A pool for one origin.</summary>
        /// <param name="origin">The origin.</param>
        /// <param name="options">The handler's options.</param>
        internal ConnectionPool(Origin origin, HttpAsmClientOptions options)
        {
            _origin = origin;
            _room = new SemaphoreSlim(options.MaxConnectionsPerOrigin, options.MaxConnectionsPerOrigin);
            _connectTimeout = options.ConnectTimeout;
        }

        /// <summary>Waits until a connection may be used.</summary>
        /// <param name="cancellationToken">Cancels the wait.</param>
        /// <returns>When room was taken.</returns>
        internal Task WaitForRoomAsync(CancellationToken cancellationToken) => _room.WaitAsync(cancellationToken);

        /// <summary>Gives back the room <see cref="WaitForRoomAsync"/> took.</summary>
        internal void Release() => _room.Release();

        /// <summary>An idle connection, or a new one.</summary>
        /// <param name="cancellationToken">Cancels the connect.</param>
        /// <returns>The connection, and whether it was reused.</returns>
        /// <exception cref="HttpRequestException">The connect failed or timed out.</exception>
        internal async ValueTask<(Connection Connection, bool Reused)> RentAsync(CancellationToken cancellationToken)
        {
            if (_idle.TryTake(out var idle))
                return (idle, true);
            var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
            using var timeout = _connectTimeout == Timeout.InfiniteTimeSpan ? null : CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout?.CancelAfter(_connectTimeout);
            try
            {
                await socket.ConnectAsync(new IPEndPoint(new IPAddress(_origin.Address), _origin.Port), timeout?.Token ?? cancellationToken).ConfigureAwait(false);
            }
            catch (Exception e) when (e is SocketException or OperationCanceledException && !cancellationToken.IsCancellationRequested)
            {
                socket.Dispose();
                throw new HttpRequestException($"HttpAsm's client could not connect to {_origin.Authority}: {e.Message}", e);
            }
            catch
            {
                socket.Dispose();
                throw;
            }
            return (new Connection(socket), false);
        }

        /// <summary>Keeps a connection that stays open for the next request.</summary>
        /// <param name="connection">The connection.</param>
        internal void Return(Connection connection) => _idle.Add(connection);

        /// <summary>Closes every idle connection; connections in use close as their requests end.</summary>
        public void Dispose()
        {
            while (_idle.TryTake(out var connection))
                connection.Dispose();
            _room.Dispose();
        }
    }

    /// <summary>
    /// One HTTP/1.1 connection over a .NET socket, with its buffers on the pinned object heap: a parsed head's field
    /// records keep pointing into the input buffer across the awaits that read the body, since a pinned array never
    /// moves.
    /// </summary>
    /// <remarks>
    /// Not an unsafe class: its exchange awaits, and an unsafe context may hold no await. The calls into the library
    /// are in small unsafe methods (WriteHead, ParseHead, DecodeChunks, ParseTrailers, BuildResponse), and the state
    /// they share with the awaiting code - the head and the parser's scan position - lives in fields, not locals.
    /// </remarks>
    private sealed class Connection : IDisposable
    {
        /// <summary>The largest response head taken, as the library's default limit (431 past it).</summary>
        private const int MaxHead = 65536;

        /// <summary>The field records a head may fill (the library's default of 128).</summary>
        private const int MaxFields = 128;

        private readonly Socket _socket;
        private readonly RequestScratch _scratch = new();
        private byte[] _output = GC.AllocateUninitializedArray<byte>(4096, pinned: true);
        private byte[] _input = GC.AllocateUninitializedArray<byte>(16384, pinned: true);
        private readonly HttpAsmField[] _fields = GC.AllocateUninitializedArray<HttpAsmField>(MaxFields, pinned: true);
        private bool _used;

        /// <summary>The response head being read; its field records are <see cref="_fields"/>, pointing into
        /// <see cref="_input"/>.</summary>
        private HttpAsmResponseHead _head;

        /// <summary>Where the head parser's search for the head's end resumes (0 before each head).</summary>
        private nuint _scan;

        /// <summary>Whether the last response left the connection reusable: it said keep-alive and no octet followed it.</summary>
        internal bool KeepAlive { get; private set; }

        /// <summary>A connection over a connected socket.</summary>
        /// <param name="socket">The socket, connected.</param>
        internal Connection(Socket socket) => _socket = socket;

        /// <summary>One request and its whole response.</summary>
        /// <param name="request">The request.</param>
        /// <param name="origin">Its origin (the Host field's value).</param>
        /// <param name="body">The body's octets, or null.</param>
        /// <param name="cancellationToken">Cancels the exchange (the connection is then closed by the caller).</param>
        /// <returns>The response.</returns>
        /// <exception cref="StaleConnectionException">A reused connection was closed or held unsolicited octets before
        /// the request was sent.</exception>
        /// <exception cref="HttpRequestException">The writer refused the request, the response broke HTTP/1.1's rules,
        /// or the server closed the connection before the response was whole.</exception>
        internal async Task<HttpResponseMessage> ExchangeAsync(HttpRequestMessage request, Origin origin, byte[]? body, CancellationToken cancellationToken)
        {
            // RFC 9112 9.2: octets that came while the connection was idle answer no request. One ioctl (FIONREAD)
            // finds them before anything is sent, so the request may go again elsewhere. A connection the server
            // closed while idle is found by the read after the send returning nothing (ReadResponseAsync), as .NET's
            // own handler finds it - a poll here too cost one more system call on every request (C0's strace).
            if (_used && _socket.Available > 0)
                throw new StaleConnectionException(beforeSend: true);
            _used = true;
            KeepAlive = false;
            _scratch.Encode(request, origin, body);
            var headLength = WriteHead();
            await _socket.SendAsync(_output.AsMemory(0, headLength), SocketFlags.None, cancellationToken).ConfigureAwait(false);
            if (body is { Length: > 0 })
                await _socket.SendAsync(body, SocketFlags.None, cancellationToken).ConfigureAwait(false);
            return await ReadResponseAsync(request, cancellationToken).ConfigureAwait(false);
        }

        /// <summary>Writes the request's head into the output buffer, growing it until the head fits.</summary>
        /// <returns>The head's length.</returns>
        /// <exception cref="HttpRequestException">The writer refused a field or the length (-HTTPASM_ERROR_*).</exception>
        private unsafe int WriteHead()
        {
            var fieldCount = _scratch.FieldCount;
            Span<HttpAsmField> fields = fieldCount <= 64 ? stackalloc HttpAsmField[fieldCount] : new HttpAsmField[fieldCount];
            while (true)
            {
                long written;
                HttpAsmRequest native;
                fixed (byte* text = _scratch.Text)
                fixed (HttpAsmField* f = fields)
                fixed (byte* output = _output)
                {
                    _scratch.Fill(&native, f, text, close: false);
                    written = Native.H1WriteRequest(output, (nuint)_output.Length, &native);
                }
                if (written > 0)
                    return (int)written;
                if (written < 0)
                    throw new HttpRequestException($"HttpAsm's request writer refused the request (HTTPASM_ERROR {-written}).");
                // 0: the head did not fit; the writer wrote nothing, so a larger buffer simply starts over.
                _output = GC.AllocateUninitializedArray<byte>(_output.Length * 2, pinned: true);
            }
        }

        /// <summary>
        /// Reads the final response: its head (1xx skipped), parsed in place in the input buffer, then its body by its
        /// framing - received straight into the response's own array when its length is known - and builds the
        /// message while the head's octets are still where its fields point.
        /// </summary>
        /// <param name="request">The request answered.</param>
        /// <param name="cancellationToken">Cancels the reads.</param>
        /// <returns>The response.</returns>
        /// <exception cref="StaleConnectionException">The server closed a reused connection before any octet of an
        /// answer: the request never reached it in a state it acted on (an idle close racing the send).</exception>
        /// <exception cref="HttpRequestException">The answer broke HTTP/1.1's rules or ended early.</exception>
        private async Task<HttpResponseMessage> ReadResponseAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var filled = 0;
            var methodId = _scratch.MethodId;
            _scan = 0;
            _head = default;
            long headLength;
            while (true)
            {
                headLength = ParseHead(filled, methodId);
                if (headLength > 0)
                {
                    // An interim answer (1xx but 101) is skipped: the final one follows it (RFC 9110 15.2).
                    if (_head.Status is >= 100 and < 200 && _head.Status != 101)
                    {
                        filled -= (int)headLength;
                        Buffer.BlockCopy(_input, (int)headLength, _input, 0, filled);
                        _scan = 0;
                        continue;
                    }
                    break;
                }
                if (headLength < 0)
                    throw new HttpRequestException($"HttpAsm's parser refused the response's head (status {-headLength}, HTTPASM_ERROR {_head.Error}).");
                if (filled == _input.Length)
                {
                    if (_input.Length >= MaxHead)
                        throw new HttpRequestException($"The response's head is larger than {MaxHead} octets.");
                    var larger = GC.AllocateUninitializedArray<byte>(_input.Length * 2, pinned: true);
                    Buffer.BlockCopy(_input, 0, larger, 0, filled);
                    _input = larger;
                }
                var n = await _socket.ReceiveAsync(_input.AsMemory(filled), SocketFlags.None, cancellationToken).ConfigureAwait(false);
                if (n == 0)
                {
                    if (filled == 0)
                        throw new StaleConnectionException(beforeSend: false);
                    throw new HttpRequestException("The server closed the connection before the response's head was whole.");
                }
                filled += n;
            }
            var start = (int)headLength;
            var extra = filled - start;
            byte[] body;
            var leftover = 0;
            if ((_head.Flags & (Native.HeadNoBody | Native.HeadTunnel)) != 0)
            {
                body = Array.Empty<byte>();
                leftover = extra;
            }
            else if ((_head.Flags & Native.HeadContentLength) != 0)
            {
                var length = checked((int)_head.ContentLength);
                body = length == 0 ? Array.Empty<byte>() : GC.AllocateUninitializedArray<byte>(length);
                var have = Math.Min(extra, length);
                Buffer.BlockCopy(_input, start, body, 0, have);
                leftover = extra - have;
                // The rest goes straight into the response's array: a large body is copied once, by the kernel.
                while (have < length)
                {
                    var n = await _socket.ReceiveAsync(body.AsMemory(have), SocketFlags.None, cancellationToken).ConfigureAwait(false);
                    if (n == 0)
                        throw new HttpRequestException($"The server closed the connection after {have} of the body's {length} octets.");
                    have += n;
                }
            }
            else if ((_head.Flags & Native.HeadChunked) != 0)
            {
                (body, leftover) = await ReadChunkedAsync(start, extra, cancellationToken).ConfigureAwait(false);
            }
            else
            {
                // Delimited by the close (RFC 9112 6.3, 8): everything until the server closes.
                var stream = new ArrayBufferWriter<byte>(Math.Max(extra, 4096));
                stream.Write(_input.AsSpan(start, extra));
                while (true)
                {
                    var memory = stream.GetMemory(16384);
                    var n = await _socket.ReceiveAsync(memory, SocketFlags.None, cancellationToken).ConfigureAwait(false);
                    if (n == 0)
                        break;
                    stream.Advance(n);
                }
                body = stream.WrittenSpan.ToArray();
            }
            // Octets past the answer answer nothing (RFC 9112 9.2): the connection is not reused.
            KeepAlive = (_head.Flags & Native.HeadKeepAlive) != 0 && leftover == 0
                        && (_head.Flags & (Native.HeadUntilClose | Native.HeadTunnel)) == 0;
            return BuildResponse(request, body);
        }

        /// <summary>The response from the parsed head and its body. The head's field records point into
        /// <see cref="_input"/>, which the chunked path left untouched (it decodes in a buffer of its own) and nothing
        /// has reallocated since the head was parsed.</summary>
        /// <param name="request">The request answered.</param>
        /// <param name="body">The body's octets.</param>
        /// <returns>The response.</returns>
        private unsafe HttpResponseMessage BuildResponse(HttpRequestMessage request, byte[] body)
        {
            fixed (HttpAsmResponseHead* head = &_head)
            fixed (HttpAsmField* fields = _fields)
            {
                head->Fields = fields;
                return ResponseBuilder.Build(request, head, body);
            }
        }

        /// <summary>Parses the response head in input[0..filled) into <see cref="_head"/>, resuming at
        /// <see cref="_scan"/>.</summary>
        /// <param name="filled">The octets received.</param>
        /// <param name="methodId">The request's HTTPASM_METHOD_*.</param>
        /// <returns>The head's length, 0 when incomplete, or below 0 for a refused head.</returns>
        private unsafe long ParseHead(int filled, ushort methodId)
        {
            fixed (byte* input = _input)
            fixed (HttpAsmField* fields = _fields)
            fixed (HttpAsmResponseHead* head = &_head)
            fixed (nuint* scan = &_scan)
                return Native.H1ParseResponse(input, (nuint)filled, scan, null, methodId, head, fields);
        }

        /// <summary>Decodes the chunked octets at the start of work in place.</summary>
        /// <param name="work">The work buffer, pinned.</param>
        /// <param name="pending">The octets in it.</param>
        /// <param name="state">The decoder's state.</param>
        /// <param name="produced">The data octets moved to work's start.</param>
        /// <returns>The octets consumed, or -400 for framing the decoder refused.</returns>
        private static unsafe long DecodeChunks(byte[] work, int pending, ref HttpAsmH1Chunked state, out nuint produced)
        {
            nuint made = 0;
            long consumed;
            fixed (byte* w = work)
            fixed (HttpAsmH1Chunked* s = &state)
                consumed = Native.H1ChunkedDecode(s, w, (nuint)pending, &made);
            produced = made;
            return consumed;
        }

        /// <summary>Parses the trailer section at the start of work (its fields passed over: C2 keeps them).</summary>
        /// <param name="work">The work buffer, pinned.</param>
        /// <param name="pending">The octets in it.</param>
        /// <param name="scan">Where the search resumes.</param>
        /// <returns>The section's length, 0 when incomplete, or below 0 for a refused section.</returns>
        private unsafe long ParseTrailers(byte[] work, int pending, ref nuint scan)
        {
            uint count;
            fixed (byte* w = work)
            fixed (HttpAsmField* f = _fields)
            fixed (nuint* s = &scan)
                return Native.H1ParseTrailers(w, (nuint)pending, s, null, f, &count);
        }

        /// <summary>
        /// A chunked body, decoded as it arrives: the octets after the head are copied to a work buffer of their own
        /// (so the head's octets stay where its fields point), decoded in place, the data gathered, more received
        /// until the last chunk; then the trailer section is read and passed over (C2 keeps trailers).
        /// </summary>
        /// <param name="start">Where the body's first octets are in the input buffer.</param>
        /// <param name="count">How many came with the head.</param>
        /// <param name="cancellationToken">Cancels the reads.</param>
        /// <returns>The body's data, and the octets received after the trailer section (which answer nothing).</returns>
        /// <exception cref="HttpRequestException">The framing broke RFC 9112 7.1's rules or the server closed first.</exception>
        private async Task<(byte[] Body, int Leftover)> ReadChunkedAsync(int start, int count, CancellationToken cancellationToken)
        {
            var work = GC.AllocateUninitializedArray<byte>(Math.Max(count, 16384), pinned: true);
            Buffer.BlockCopy(_input, start, work, 0, count);
            var pending = count;
            var data = new ArrayBufferWriter<byte>();
            var state = new HttpAsmH1Chunked();
            while (state.State != Native.ChunkedTrailers)
            {
                var consumed = DecodeChunks(work, pending, ref state, out var produced);
                if (consumed < 0)
                    throw new HttpRequestException("HttpAsm's decoder refused the response's chunked framing.");
                data.Write(work.AsSpan(0, (int)produced));
                // The undecoded rest moves to the front, then more octets are received after it.
                pending -= (int)consumed;
                Buffer.BlockCopy(work, (int)consumed, work, 0, pending);
                if (state.State == Native.ChunkedTrailers)
                    break;
                if (pending == work.Length)
                {
                    var larger = GC.AllocateUninitializedArray<byte>(work.Length * 2, pinned: true);
                    Buffer.BlockCopy(work, 0, larger, 0, pending);
                    work = larger;
                }
                var n = await _socket.ReceiveAsync(work.AsMemory(pending), SocketFlags.None, cancellationToken).ConfigureAwait(false);
                if (n == 0)
                    throw new HttpRequestException("The server closed the connection inside a chunked body.");
                pending += n;
            }
            nuint scan = 0;
            while (true)
            {
                var sectionLength = ParseTrailers(work, pending, ref scan);
                if (sectionLength > 0)
                    return (data.WrittenSpan.ToArray(), pending - (int)sectionLength);
                if (sectionLength < 0)
                    throw new HttpRequestException("HttpAsm's parser refused the response's trailer section.");
                if (pending == work.Length)
                {
                    var larger = GC.AllocateUninitializedArray<byte>(work.Length * 2, pinned: true);
                    Buffer.BlockCopy(work, 0, larger, 0, pending);
                    work = larger;
                }
                var n = await _socket.ReceiveAsync(work.AsMemory(pending), SocketFlags.None, cancellationToken).ConfigureAwait(false);
                if (n == 0)
                    throw new HttpRequestException("The server closed the connection inside the trailer section.");
                pending += n;
            }
        }

        /// <summary>Closes the socket.</summary>
        public void Dispose() => _socket.Dispose();
    }
}
