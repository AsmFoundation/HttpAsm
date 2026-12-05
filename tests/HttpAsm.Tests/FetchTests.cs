using System.Buffers.Binary;
using System.Net;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// Fetching what certificates name (M3 step 7d: fetch.asm's httpasm_fetch, httpasm_ocsp_fetch and httpasm_resolve,
/// over client.asm's httpasm_client_limit). Against a scripted loopback responder (<see cref="FetchResponder"/>), which
/// keeps every request so the fetcher's own output - its request line, Host, fields and body - is asserted as well as
/// its answers: the target a URI makes; RFC 9919 6's GET and POST forms of an OCSP request and the 255-octet line
/// between them; the address policy (every range of RFC 6890's registry, at its edges, against a reference written from
/// the registry; names, numeric forms and several addresses judged by the address connected to); the bounds in octets
/// and in time (a body past the room, a Content-Length past it, a server that drips or says nothing, a resolver that
/// takes the time); statuses and redirects; Cache-Control's and Age's guidance; the options' refusals; and the
/// resolvers, the caller's and getaddrinfo's.
/// </summary>
public sealed unsafe class FetchTests
{
    /// <summary>HTTPASM_FETCH_ALLOW_LOOPBACK.</summary>
    private const uint AllowLoopback = 0x01;

    /// <summary>HTTPASM_FETCH_ALLOW_PRIVATE.</summary>
    private const uint AllowPrivate = 0x02;

    /// <summary>HTTPASM_FETCH_ALLOW_LINK_LOCAL.</summary>
    private const uint AllowLinkLocal = 0x04;

    /// <summary>HTTPASM_FETCH_NO_CACHE.</summary>
    private const uint NoCache = 0x10;

    /// <summary>HTTPASM_FETCH_RESULT_NO_STORE, _NO_CACHE, _POST.</summary>
    private const uint ResultNoStore = 1, ResultNoCache = 2, ResultPost = 4;

    /// <summary>The fetch's own failures, negated (HTTPASM_ERROR_FETCH_*).</summary>
    private const long FetchUri = -0x2001, FetchUnsupported = -0x2002, FetchResolve = -0x2003, FetchRefused = -0x2004,
        FetchStatus = -0x2005;

    /// <summary>-EINVAL, -ETIMEDOUT, -EMSGSIZE, -ECONNREFUSED.</summary>
    private const long Einval = -22, Etimedout = -110, Emsgsize = -90, Econnrefused = -111;

    /// <summary>127.0.0.1 in network order (its first octet the lowest).</summary>
    private const uint Loopback = 0x0100007F;

    /// <summary>What a fetch answered: its return, the body copied out (its first <c>Code</c> octets), the result.</summary>
    /// <param name="Code">The return: the body's octets, or a negated failure.</param>
    /// <param name="Body">The body copied out (empty on failure).</param>
    /// <param name="Result">The result struct.</param>
    private sealed record Fetched(long Code, byte[] Body, FetchResult Result);

    /// <summary>A resolver's script and its record of the calls (native memory: the resolver gets its address).</summary>
    [StructLayout(LayoutKind.Sequential)]
    private struct ResolverScript
    {
        /// <summary>What the resolver returns: the count it claims (more than its room for the clamp's test), or a
        /// negative failure.</summary>
        public int Answer;

        /// <summary>The calls made.</summary>
        public int Calls;

        /// <summary>The capacity the last call was given.</summary>
        public uint Capacity;

        /// <summary>Milliseconds the resolver sleeps before answering.</summary>
        public int SleepMs;

        /// <summary>The addresses it answers (network order), its first min(Answer, capacity).</summary>
        public fixed uint Addresses[16];

        /// <summary>The name the last call was given, NUL-terminated.</summary>
        public fixed byte Name[300];
    }

    /// <summary>The scripted resolver (httpasm_resolver): records its call, sleeps when told, answers its script.</summary>
    /// <param name="context">The <see cref="ResolverScript"/>.</param>
    /// <param name="host">The NUL-terminated name.</param>
    /// <param name="addresses">The fetch's room for addresses.</param>
    /// <param name="capacity">Its count.</param>
    /// <returns>The script's answer.</returns>
    [UnmanagedCallersOnly]
    private static int Scripted(void* context, byte* host, uint* addresses, uint capacity)
    {
        var script = (ResolverScript*)context;
        script->Calls++;
        script->Capacity = capacity;
        int n = 0;
        for (; host[n] != 0 && n < 299; n++)
        {
            script->Name[n] = host[n];
        }

        script->Name[n] = 0;
        if (script->SleepMs > 0)
        {
            Pause.AtLeast(script->SleepMs);
        }

        int count = Math.Min(Math.Max(script->Answer, 0), (int)capacity);
        for (int i = 0; i < count; i++)
        {
            addresses[i] = script->Addresses[i];
        }

        return script->Answer;
    }

    /// <summary>A scripted resolver in native memory, freed with the scope.</summary>
    private sealed class Resolver : IDisposable
    {
        /// <summary>Allocates a script answering the addresses given.</summary>
        /// <param name="answer">What it returns (default: the addresses' count).</param>
        /// <param name="addresses">The addresses, network order.</param>
        public Resolver(int? answer, params uint[] addresses)
        {
            Script = (ResolverScript*)NativeMemory.AllocZeroed((nuint)sizeof(ResolverScript));
            Script->Answer = answer ?? addresses.Length;
            for (int i = 0; i < addresses.Length; i++)
            {
                Script->Addresses[i] = addresses[i];
            }
        }

        /// <summary>The script.</summary>
        public ResolverScript* Script { get; }

        /// <summary>The name the last call was given.</summary>
        public string Name => Marshal.PtrToStringAnsi((nint)Script->Name) ?? "";

        /// <summary>Options that resolve through it.</summary>
        /// <param name="flags">HTTPASM_FETCH_* bits.</param>
        /// <param name="timeoutMs">timeout_ms.</param>
        /// <param name="totalMs">total_ms.</param>
        /// <returns>The options.</returns>
        public FetchOptions Options(uint flags = AllowLoopback, uint timeoutMs = 2000, uint totalMs = 8000) => new()
        {
            Resolver = &Scripted, Context = Script, Flags = flags, TimeoutMs = timeoutMs, TotalMs = totalMs,
        };

        /// <summary>Frees the script.</summary>
        public void Dispose() => NativeMemory.Free(Script);
    }

    /// <summary>An IPv4 address in network order (its first octet the lowest) from dotted text.</summary>
    /// <param name="dotted">"a.b.c.d".</param>
    /// <returns>The address.</returns>
    private static uint Address(string dotted) => BitConverter.ToUInt32(IPAddress.Parse(dotted).GetAddressBytes());

    /// <summary>GETs a URI through httpasm_fetch: the URI at a page's end (a read past it faults), the room in native
    /// memory, the result checked to be whole.</summary>
    /// <param name="uri">The URI (Latin-1).</param>
    /// <param name="options">The options, or null for NULL.</param>
    /// <param name="capacity">The room for the body.</param>
    /// <param name="noOut">Pass a NULL out (with the capacity as given).</param>
    /// <param name="noResult">Pass a NULL result (the record's result is then all zeros).</param>
    /// <returns>What it answered.</returns>
    private static Fetched Get(string uri, FetchOptions? options, int capacity = 1 << 20, bool noOut = false, bool noResult = false) =>
        Run(uri, options, capacity, noOut, noResult, (o, u, n, output, room, result) => Native.Fetch(o, u, n, output, room, result));

    /// <summary>Sends an OCSP request through httpasm_ocsp_fetch, as <see cref="Get"/> does a GET.</summary>
    /// <param name="uri">The responder URI.</param>
    /// <param name="request">The request (null: a NULL pointer).</param>
    /// <param name="options">The options, or null for NULL.</param>
    /// <param name="capacity">The room for the response.</param>
    /// <param name="noResult">Pass a NULL result (the record's result is then all zeros).</param>
    /// <returns>What it answered.</returns>
    private static Fetched Ocsp(string uri, byte[]? request, FetchOptions? options, int capacity = 1 << 20, bool noResult = false)
    {
        byte* copy = request is null ? null : (byte*)NativeMemory.Alloc((nuint)Math.Max(1, request.Length));
        try
        {
            request?.CopyTo(new Span<byte>(copy, request.Length));
            return Run(uri, options, capacity, false, noResult,
                (o, u, n, output, room, result) => Native.OcspFetch(o, u, n, copy, (nuint)(request?.Length ?? 0), output, room, result));
        }
        finally
        {
            NativeMemory.Free(copy);
        }
    }

    /// <summary>A fetch call's shape, so <see cref="Run"/> drives httpasm_fetch and httpasm_ocsp_fetch (its request bound
    /// in by a lambda) alike.</summary>
    /// <param name="options">The options, or null.</param>
    /// <param name="uri">The URI's octets.</param>
    /// <param name="length">Their count.</param>
    /// <param name="output">The room for the body, or null.</param>
    /// <param name="capacity">Its octets.</param>
    /// <param name="result">The result, or null.</param>
    /// <returns>The call's return: the body's octets, or a negated failure.</returns>
    private delegate long FetchCall(FetchOptions* options, byte* uri, nuint length, byte* output, nuint capacity, FetchResult* result);

    /// <summary>Runs a fetch with the URI at a page's end (native memory past a page) and checks the result's shape.</summary>
    /// <param name="uri">The URI.</param>
    /// <param name="options">The options, or null.</param>
    /// <param name="capacity">The room.</param>
    /// <param name="noOut">Pass NULL as out.</param>
    /// <param name="noResult">Pass NULL as the result.</param>
    /// <param name="call">The call.</param>
    /// <returns>What it answered.</returns>
    private static Fetched Run(string uri, FetchOptions? options, int capacity, bool noOut, bool noResult, FetchCall call)
    {
        byte[] u = Encoding.Latin1.GetBytes(uri);
        byte* output = noOut ? null : (byte*)NativeMemory.Alloc((nuint)Math.Max(1, capacity));
        byte* far = u.Length > GuardedBuffer.PageSize ? (byte*)NativeMemory.Alloc((nuint)u.Length) : null;
        using var guard = new GuardedBuffer();
        try
        {
            byte* at = far;
            if (far is null)
            {
                at = guard.AtPageEnd(u);
            }
            else
            {
                u.CopyTo(new Span<byte>(far, u.Length));
            }

            FetchOptions o = options ?? default;
            FetchResult result;
            new Span<byte>(&result, sizeof(FetchResult)).Fill(0xA5);    // a field left unwritten shows
            long code = call(options is null ? null : &o, at, (nuint)u.Length, output, (nuint)capacity, noResult ? null : &result);
            if (noResult)
            {
                result = default;
            }
            else
            {
                Assert.Equal(0u, result.Reserved);
                Assert.True(code >= 0 || result.Length == 0, "a failure with a length");
                Assert.True(code < 0 || (ulong)code == result.Length, "the length differs from the return");
            }

            byte[] body = code > 0 ? new ReadOnlySpan<byte>(output, (int)code).ToArray() : [];
            return new Fetched(code, body, result);
        }
        finally
        {
            NativeMemory.Free(output);
            NativeMemory.Free(far);
        }
    }

    /// <summary>Options opening loopback (the responder's), with timeouts short enough for a test.</summary>
    /// <param name="flags">More HTTPASM_FETCH_* bits.</param>
    /// <param name="timeoutMs">timeout_ms.</param>
    /// <param name="totalMs">total_ms.</param>
    /// <returns>The options.</returns>
    private static FetchOptions Local(uint flags = 0, uint timeoutMs = 3000, uint totalMs = 8000) =>
        new() { Flags = AllowLoopback | flags, TimeoutMs = timeoutMs, TotalMs = totalMs };

    // ---- the structures -----------------------------------------------------------------------------------------

    /// <summary>The two structures are the sizes the header gives them, in .NET's copies too (httpasm_struct_size 73,
    /// 74), and the size table ends after them.</summary>
    [Fact]
    public void SizesItsStructuresAsTheHeaderSays()
    {
        Platform.RequireLinuxX64();
        Assert.Equal(32u, Native.StructSize(73));
        Assert.Equal((uint)Unsafe.SizeOf<FetchOptions>(), Native.StructSize(73));
        Assert.Equal(32u, Native.StructSize(74));
        Assert.Equal((uint)Unsafe.SizeOf<FetchResult>(), Native.StructSize(74));
        // (the table's end, 0 past its last id, is OnlineTests' to check since 7d's online structs, 75 and 76)
    }

    // ---- a GET and its target -----------------------------------------------------------------------------------

    /// <summary>
    /// A 200's body comes back whole, the result says where and what (the address and port connected to, 200, no
    /// cache guidance), and the request was one GET with the URI's target - the fragment left out, an empty path sent
    /// as "/", a scheme in capitals read as http - Host the URI's authority octet for octet (RFC 9112 3.2: a port with
    /// a leading zero, a name in capitals, as written - never rebuilt from what was read), and Connection: close; no
    /// Cache-Control or Pragma (RFC 9919 7.2: a client asks no cache to step aside unless a response was stale).
    /// </summary>
    /// <param name="shape">The URI, "{0}" the responder's port.</param>
    /// <param name="target">The request-target expected.</param>
    /// <param name="host">Host's value expected, "{0}" the port.</param>
    [Theory]
    [InlineData("http://127.0.0.1:{0}/ca.crl", "/ca.crl", "127.0.0.1:{0}")]
    [InlineData("http://127.0.0.1:{0}", "/", "127.0.0.1:{0}")]
    [InlineData("http://127.0.0.1:{0}/", "/", "127.0.0.1:{0}")]
    [InlineData("http://127.0.0.1:{0}?x=1", "/?x=1", "127.0.0.1:{0}")]
    [InlineData("http://127.0.0.1:{0}#frag", "/", "127.0.0.1:{0}")]
    [InlineData("http://127.0.0.1:{0}/a/b?c=d/e#f/g", "/a/b?c=d/e", "127.0.0.1:{0}")]
    [InlineData("HTTP://127.0.0.1:{0}/X%2Fy", "/X%2Fy", "127.0.0.1:{0}")]
    [InlineData("http://127.0.0.1:0{0}/leading-zero", "/leading-zero", "127.0.0.1:0{0}")]
    [InlineData("http://LocalHost:{0}/by-name", "/by-name", "LocalHost:{0}")]
    [Requirement("RFC9110-4.2.1-2", "RFC9919-7.2-9#1", "RFC9112-3.2-5#2")]
    public void GetsTheBodyOfA200(string shape, string target, string host)
    {
        Platform.RequireLinuxX64();
        byte[] body = [.. Enumerable.Range(0, 3000).Select(i => (byte)(i * 7))];
        using var responder = new FetchResponder(_ => FetchResponder.Reply.Ok(body, "Content-Type: application/pkix-crl", "X-Unknown: ignored"));
        Fetched f = Get(string.Format(shape, responder.Port), Local());
        Assert.Equal(body.Length, f.Code);
        Assert.Equal(body, f.Body);
        Assert.Equal(Loopback, f.Result.Address);
        Assert.Equal(responder.Port, f.Result.Port);
        Assert.Equal(200, f.Result.Status);
        Assert.Equal(-1, f.Result.MaxAge);
        Assert.Equal(0u, f.Result.Flags);
        FetchResponder.Received request = Assert.Single(responder.Requests);
        Assert.Equal($"GET {target} HTTP/1.1", request.RequestLine);
        Assert.Equal(string.Format(host, responder.Port), request.Field("Host"));
        Assert.Equal("close", request.Field("Connection"));
        Assert.Null(request.Field("Cache-Control"));
        Assert.Null(request.Field("Pragma"));
        Assert.Null(request.Field("Content-Length"));
        Assert.Empty(request.Body);
    }

    /// <summary>
    /// An empty path with a query too long for the fetch's own frame (255 octets and up) still goes as "/" and the
    /// query: the target is built on the heap then, at the lengths around the frame's edge.
    /// </summary>
    /// <param name="query">The query's octets after "?".</param>
    [Theory]
    [InlineData(252)]
    [InlineData(253)]
    [InlineData(254)]
    [InlineData(255)]
    [InlineData(256)]
    [InlineData(4000)]
    public void SendsAnEmptyPathAsASlashBeforeALongQuery(int query)
    {
        Platform.RequireLinuxX64();
        using var responder = new FetchResponder(_ => FetchResponder.Reply.Ok("ok"u8.ToArray()));
        string q = "?" + new string('q', query - 1);
        Fetched f = Get($"http://127.0.0.1:{responder.Port}{q}", Local());
        Assert.Equal(2, f.Code);
        Assert.Equal($"GET /{q} HTTP/1.1", Assert.Single(responder.Requests).RequestLine);
    }

    /// <summary>
    /// Every framing a response can take gives the same body: Content-Length, chunked (its trailer kept apart, never
    /// in the body), and a body that runs until the server closes.
    /// </summary>
    /// <param name="framing">"length", "chunked" or "close".</param>
    [Theory]
    [InlineData("length")]
    [InlineData("chunked")]
    [InlineData("close")]
    public void ReadsTheBodyWhateverItsFraming(string framing)
    {
        Platform.RequireLinuxX64();
        string body = string.Concat(Enumerable.Range(0, 500).Select(i => (char)('a' + (i % 26))));
        string answer = framing switch
        {
            "length" => $"HTTP/1.1 200 OK\r\nContent-Length: {body.Length}\r\n\r\n{body}",
            "chunked" => $"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n64\r\n{body[..100]}\r\n190\r\n{body[100..]}\r\n0\r\nX-Trailer: t\r\n\r\n",
            _ => $"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{body}",
        };
        using var responder = new FetchResponder(_ => FetchResponder.Reply.Of(answer));
        Fetched f = Get($"http://127.0.0.1:{responder.Port}/x", Local());
        Assert.Equal(body.Length, f.Code);
        Assert.Equal(body, Encoding.Latin1.GetString(f.Body));
    }

    // ---- statuses -----------------------------------------------------------------------------------------------

    /// <summary>
    /// Only a 200 gives a body: any other status - a 204 with nothing, a 404, a 500, and a redirect, which is not
    /// followed (each hop would need the address policy again, and RFC 5280 asks for none) - fails with
    /// HTTPASM_ERROR_FETCH_STATUS, the result naming the status, and exactly one request made.
    /// </summary>
    /// <param name="status">The status-line's code and reason.</param>
    [Theory]
    [InlineData("204 No Content")]
    [InlineData("301 Moved Permanently\r\nLocation: http://127.0.0.1:1/elsewhere")]
    [InlineData("302 Found\r\nLocation: /other")]
    [InlineData("404 Not Found")]
    [InlineData("500 Internal Server Error")]
    [InlineData("299 Unknown Success")]
    public void FailsOnAnyStatusBut200AndFollowsNoRedirect(string status)
    {
        Platform.RequireLinuxX64();
        using var responder = new FetchResponder(_ => FetchResponder.Reply.Of($"HTTP/1.1 {status}\r\nContent-Length: 4\r\n\r\nbody"));
        Fetched f = Get($"http://127.0.0.1:{responder.Port}/x", Local());
        Assert.Equal(FetchStatus, f.Code);
        Assert.Equal(int.Parse(status[..3], System.Globalization.CultureInfo.InvariantCulture), f.Result.Status);
        Assert.Single(responder.Requests);
    }

    /// <summary>An invalid response fails with the client's rule code (a bare LF: HTTPASM_ERROR_BARE_LF), the result
    /// naming no status.</summary>
    [Fact]
    public void FailsOnAnInvalidResponseWithItsRule()
    {
        Platform.RequireLinuxX64();
        using var responder = new FetchResponder(_ => FetchResponder.Reply.Of("HTTP/1.1 200 OK\nContent-Length: 1\r\n\r\nx"));
        Fetched f = Get($"http://127.0.0.1:{responder.Port}/x", Local());
        Assert.Equal(ErrorRule.Of(ParseError.BareLf), f.Code);
        Assert.Equal(0, f.Result.Status);
        Assert.Equal(Loopback, f.Result.Address);
    }

    // ---- bounds: octets ------------------------------------------------------------------------------------------

    /// <summary>
    /// The body fills the room exactly and is taken; one octet more is -EMSGSIZE whatever the framing - a
    /// Content-Length past the room fails before the body is read (the client's bound: it reads no more than the room
    /// and a head's), chunked and close-delimited bodies when they pass it - and a huge Content-Length with no body
    /// behind it costs nothing (the answer comes at once). A room said to hold as much as size_t can count - the
    /// client's bound, the room and a head's, then past 2^64 - saturates (nothing past it bounded) instead of wrapping
    /// to a small bound, and its one-octet body is read.
    /// </summary>
    [Fact]
    public void ReadsNoMoreThanTheRoom()
    {
        Platform.RequireLinuxX64();
        byte[] body = new byte[1000];
        Random.Shared.NextBytes(body);
        using (var exact = new FetchResponder(_ => FetchResponder.Reply.Ok(body)))
        {
            Assert.Equal(1000, Get($"http://127.0.0.1:{exact.Port}/", Local(), capacity: 1000).Code);
            Assert.Equal(Emsgsize, Get($"http://127.0.0.1:{exact.Port}/", Local(), capacity: 999).Code);
        }

        string chunked = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3e8\r\n" + new string('c', 1000) + "\r\n0\r\n\r\n";
        using (var c = new FetchResponder(_ => FetchResponder.Reply.Of(chunked)))
        {
            Assert.Equal(Emsgsize, Get($"http://127.0.0.1:{c.Port}/", Local(), capacity: 999).Code);
        }

        string close = "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n" + new string('k', 1000);
        using (var k = new FetchResponder(_ => FetchResponder.Reply.Of(close)))
        {
            Assert.Equal(Emsgsize, Get($"http://127.0.0.1:{k.Port}/", Local(), capacity: 999).Code);
        }

        // a Content-Length of a terabyte, the connection then held open: refused at the head, not waited out
        using var huge = new FetchResponder(_ => new FetchResponder.Reply([Encoding.Latin1.GetBytes("HTTP/1.1 200 OK\r\nContent-Length: 1000000000000\r\n\r\nx")], 0, Hold: true));
        long start = Environment.TickCount64;
        Assert.Equal(Emsgsize, Get($"http://127.0.0.1:{huge.Port}/", Local(timeoutMs: 5000), capacity: 1 << 16).Code);
        Assert.True(Environment.TickCount64 - start < 2000, "the bound waited for octets it refuses");

        // a room of nuint.MaxValue octets (one real octet behind it: the body is one): the bound saturates, the body read
        using var one = new FetchResponder(_ => FetchResponder.Reply.Ok([7]));
        byte[] uri = Encoding.Latin1.GetBytes($"http://127.0.0.1:{one.Port}/");
        byte room = 0;
        FetchOptions options = Local();
        FetchResult result;
        fixed (byte* u = uri)
        {
            Assert.Equal(1, Native.Fetch(&options, u, (nuint)uri.Length, &room, nuint.MaxValue, &result));
        }

        Assert.Equal(7, room);
    }

    /// <summary>
    /// A close-delimited body far past the room, sent as fast as loopback takes it, is cut off at the client's bound:
    /// the fetch reads about the room and a head's, never the 64 MiB the server would send.
    /// </summary>
    [Fact]
    public void StopsAnEndlessBodyAtTheBound()
    {
        Platform.RequireLinuxX64();
        byte[] block = new byte[1 << 20];
        var pieces = new List<byte[]> { Encoding.Latin1.GetBytes("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n") };
        pieces.AddRange(Enumerable.Repeat(block, 64));
        using var responder = new FetchResponder(_ => new FetchResponder.Reply(pieces));
        Assert.Equal(Emsgsize, Get($"http://127.0.0.1:{responder.Port}/", Local(), capacity: 4096).Code);
    }

    /// <summary>
    /// Room for nothing takes an empty 200 (NULL out with capacity 0: returns 0), refuses any body (-EMSGSIZE), and out
    /// NULL with room claimed is the caller's error (-EINVAL), nothing fetched.
    /// </summary>
    [Fact]
    public void TakesNoRoomForAnEmptyBody()
    {
        Platform.RequireLinuxX64();
        using var empty = new FetchResponder(_ => FetchResponder.Reply.Ok([]));
        Assert.Equal(0, Get($"http://127.0.0.1:{empty.Port}/", Local(), capacity: 0, noOut: true).Code);
        using var one = new FetchResponder(_ => FetchResponder.Reply.Ok([1]));
        Assert.Equal(Emsgsize, Get($"http://127.0.0.1:{one.Port}/", Local(), capacity: 0, noOut: true).Code);
        Assert.Equal(Einval, Get($"http://127.0.0.1:{one.Port}/", Local(), capacity: 10, noOut: true).Code);
        Assert.Equal(1, one.Connections);
    }

    // ---- bounds: time -------------------------------------------------------------------------------------------

    /// <summary>
    /// A server that drips its body one octet every 50 ms - each wait well inside timeout_ms - is cut off by total_ms
    /// (-ETIMEDOUT) at about its 400 ms: the per-wait timeout alone would let it go on for ever.
    /// </summary>
    [Fact]
    public void EndsADrippingServerByTheTotal()
    {
        Platform.RequireLinuxX64();
        var pieces = new List<byte[]> { Encoding.Latin1.GetBytes("HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n") };
        pieces.AddRange(Enumerable.Repeat(new byte[] { (byte)'d' }, 1000));
        using var responder = new FetchResponder(_ => new FetchResponder.Reply(pieces, PauseMs: 50));
        long start = Environment.TickCount64;
        Fetched f = Get($"http://127.0.0.1:{responder.Port}/", Local(timeoutMs: 5000, totalMs: 400));
        long took = Environment.TickCount64 - start;
        Assert.Equal(Etimedout, f.Code);
        Assert.True(took >= 350 && took < 3000, $"took {took} ms");
    }

    /// <summary>A server that accepts and says nothing fails the fetch by timeout_ms (-ETIMEDOUT), well before
    /// total_ms.</summary>
    [Fact]
    public void EndsASilentServerByTheTimeout()
    {
        Platform.RequireLinuxX64();
        using var responder = new FetchResponder(_ => FetchResponder.Reply.Silence);
        long start = Environment.TickCount64;
        Assert.Equal(Etimedout, Get($"http://127.0.0.1:{responder.Port}/", Local(timeoutMs: 300, totalMs: 20000)).Code);
        long took = Environment.TickCount64 - start;
        Assert.True(took >= 250 && took < 5000, $"took {took} ms");
    }

    /// <summary>A resolver that takes longer than total_ms leaves no time to connect in: -ETIMEDOUT, no connection
    /// made - whether its answer is an address the policy allows or only ones it refuses (the time is judged once
    /// the resolver returns, before any address is).</summary>
    [Fact]
    public void CountsTheResolutionsTimeInTheTotal()
    {
        Platform.RequireLinuxX64();
        using var responder = new FetchResponder(_ => FetchResponder.Reply.Ok([1]));
        using var resolver = new Resolver(null, Loopback);
        resolver.Script->SleepMs = 300;
        Fetched f = Get($"http://responder.test:{responder.Port}/", resolver.Options(totalMs: 100));
        Assert.Equal(Etimedout, f.Code);
        Assert.Equal(1, resolver.Script->Calls);
        using var refused = new Resolver(null, Address("10.0.0.1"));
        refused.Script->SleepMs = 300;
        Assert.Equal(Etimedout, Get($"http://responder.test:{responder.Port}/", refused.Options(totalMs: 100)).Code);
        Assert.Equal(0, responder.Connections);
    }

    // ---- the address policy -------------------------------------------------------------------------------------

    /// <summary>RFC 6890's IPv4 Special-Purpose Address Registry's ranges that are not globally reachable, and the
    /// multicast and reserved space, each with the flag that opens it (0: none), written from the registry.</summary>
    private static readonly (string Cidr, uint Flag)[] SpecialPurpose =
    [
        ("0.0.0.0/8", 0), ("10.0.0.0/8", AllowPrivate), ("100.64.0.0/10", AllowPrivate), ("127.0.0.0/8", AllowLoopback),
        ("169.254.0.0/16", AllowLinkLocal), ("172.16.0.0/12", AllowPrivate), ("192.0.0.0/24", AllowPrivate),
        ("192.0.2.0/24", AllowPrivate), ("192.88.99.0/24", AllowPrivate), ("192.168.0.0/16", AllowPrivate),
        ("198.18.0.0/15", AllowPrivate), ("198.51.100.0/24", AllowPrivate), ("203.0.113.0/24", AllowPrivate),
        ("224.0.0.0/4", 0), ("240.0.0.0/4", 0),
    ];

    /// <summary>The policy as the registry says it: an address in a range is allowed when its flag is given (never
    /// for a range without one), any other address always.</summary>
    /// <param name="hostOrder">The address, its first octet highest.</param>
    /// <param name="flags">HTTPASM_FETCH_ALLOW_* bits.</param>
    /// <returns>Whether it is allowed.</returns>
    private static bool ReferenceAllowed(uint hostOrder, uint flags)
    {
        foreach ((string cidr, uint flag) in SpecialPurpose)
        {
            string[] p = cidr.Split('/');
            uint prefix = BinaryPrimitives.ReadUInt32BigEndian(IPAddress.Parse(p[0]).GetAddressBytes());
            int bits = int.Parse(p[1], System.Globalization.CultureInfo.InvariantCulture);
            uint mask = uint.MaxValue << (32 - bits);
            if ((hostOrder & mask) == prefix)
            {
                return flag != 0 && (flags & flag) != 0;
            }
        }

        return true;
    }

    /// <summary>
    /// The policy at every range's edges - its first and last address and the ones just outside - under no flag, each
    /// flag alone and all of them, then for a hundred thousand random addresses: always the registry's answer. And
    /// the addresses an attacker would reach for, by name: loopback, the cloud metadata service, the private nets,
    /// 0.0.0.0 (which reaches the local host on Linux), broadcast and multicast - refused by default.
    /// </summary>
    [Fact]
    public void AllowsOnlyWhatTheRegistryCallsGloballyReachable()
    {
        Platform.RequireLinuxX64();
        uint[] flagSets = [0, AllowLoopback, AllowPrivate, AllowLinkLocal, AllowLoopback | AllowPrivate | AllowLinkLocal, NoCache];
        var addresses = new List<uint>();
        foreach ((string cidr, _) in SpecialPurpose)
        {
            string[] p = cidr.Split('/');
            uint prefix = BinaryPrimitives.ReadUInt32BigEndian(IPAddress.Parse(p[0]).GetAddressBytes());
            uint last = prefix | ~(uint.MaxValue << (32 - int.Parse(p[1], System.Globalization.CultureInfo.InvariantCulture)));
            addresses.AddRange([prefix, last, prefix - 1, last + 1]);
        }

        var random = new Random(7_0421);
        for (int i = 0; i < 100_000; i++)
        {
            addresses.Add((uint)random.NextInt64(0, 1L << 32));
        }

        var differences = new List<string>();
        foreach (uint hostOrder in addresses)
        {
            foreach (uint flags in flagSets)
            {
                bool expected = ReferenceAllowed(hostOrder, flags);
                bool actual = Native.FetchAddressAllowed(BinaryPrimitives.ReverseEndianness(hostOrder), flags) == 1;
                if (expected != actual)
                {
                    differences.Add($"{new IPAddress(BinaryPrimitives.ReverseEndianness(hostOrder))} flags {flags}: expected {expected}");
                }
            }
        }

        Assert.True(differences.Count == 0, string.Join("\n", differences.Take(40)));
        foreach (string refused in new[] { "127.0.0.1", "169.254.169.254", "10.0.0.1", "172.31.255.255", "192.168.1.1", "100.100.100.200",
                     "0.0.0.0", "255.255.255.255", "224.0.0.1", "240.0.0.1" })
        {
            Assert.Equal(0, Native.FetchAddressAllowed(Address(refused), 0));
        }

        foreach (string allowed in new[] { "8.8.8.8", "1.1.1.1", "172.32.0.1", "100.128.0.1", "198.20.0.1", "223.255.255.255" })
        {
            Assert.Equal(1, Native.FetchAddressAllowed(Address(allowed), 0));
        }

        Assert.Equal(0, Native.FetchAddressAllowed(Address("0.0.0.0"), AllowLoopback | AllowPrivate | AllowLinkLocal));
    }

    /// <summary>
    /// The fetch holds the address it connects to to the policy, however the URI names it: 127.0.0.1 written out,
    /// "localhost" and "2130706433" through getaddrinfo, a scripted name - each refused without
    /// HTTPASM_FETCH_ALLOW_LOOPBACK (HTTPASM_ERROR_FETCH_REFUSED, nothing connected, no address in the result) and
    /// fetched with it. Default options (NULL) are the policy's defaults: loopback refused.
    /// </summary>
    [Fact]
    public void JudgesTheAddressItConnectsToWhateverTheName()
    {
        Platform.RequireLinuxX64();
        using var responder = new FetchResponder(_ => FetchResponder.Reply.Ok("crl"u8.ToArray()));
        using var resolver = new Resolver(null, Loopback);
        foreach (string host in new[] { "127.0.0.1", "localhost", "2130706433", "127.1" })
        {
            string uri = $"http://{host}:{responder.Port}/";
            Fetched refused = Get(uri, new FetchOptions { TimeoutMs = 2000, TotalMs = 8000 });
            Assert.True(refused.Code == FetchRefused, $"{host}: {refused.Code}");
            Assert.Equal(0u, refused.Result.Address);
            Assert.Equal(3, Get(uri, Local()).Code);
        }

        Assert.Equal(FetchRefused, Get($"http://127.0.0.1:{responder.Port}/", null).Code);
        Assert.Equal(FetchRefused, Get($"http://scripted.test:{responder.Port}/", resolver.Options(flags: AllowPrivate | AllowLinkLocal)).Code);
        Assert.Equal(3, Get($"http://scripted.test:{responder.Port}/", resolver.Options()).Code);
        Assert.Equal(5, responder.Connections);
    }

    /// <summary>
    /// A name with several addresses is tried in its order: a refused address is skipped without a connect, an
    /// address nobody listens on (127.0.0.2: the responder holds 127.0.0.1 alone) fails its connect and the next is
    /// tried, and the result names the address that answered. When every allowed address fails, the last connect's
    /// error is the answer (-ECONNREFUSED) with that address in the result; when none is allowed, nothing is tried.
    /// A resolver claiming more addresses than its room is held to the room (8).
    /// </summary>
    [Fact]
    public void TriesANamesAddressesInTurn()
    {
        Platform.RequireLinuxX64();
        using var responder = new FetchResponder(_ => FetchResponder.Reply.Ok("x"u8.ToArray()));
        string uri = $"http://several.test:{responder.Port}/";
        using (var r = new Resolver(null, Address("10.1.2.3"), Address("169.254.169.254"), Address("127.0.0.2"), Loopback))
        {
            Fetched f = Get(uri, r.Options());
            Assert.Equal(1, f.Code);
            Assert.Equal(Loopback, f.Result.Address);
            Assert.Equal(8u, r.Script->Capacity);
            Assert.Equal("several.test", r.Name);
        }

        using (var r = new Resolver(null, Address("127.0.0.2"), Address("127.0.0.3")))
        {
            Fetched f = Get(uri, r.Options());
            Assert.Equal(Econnrefused, f.Code);
            Assert.Equal(Address("127.0.0.3"), f.Result.Address);
            Assert.Equal(responder.Port, f.Result.Port);
        }

        using (var r = new Resolver(null, Address("10.0.0.1"), Address("0.0.0.0")))
        {
            Assert.Equal(FetchRefused, Get(uri, r.Options()).Code);
        }

        // nine addresses claimed (100 said): the eighth is the last tried, the ninth never
        uint[] nine = [.. Enumerable.Range(2, 8).Select(i => Address($"127.0.0.{i}")), Loopback];
        using (var r = new Resolver(100, nine))
        {
            Fetched f = Get(uri, r.Options());
            Assert.Equal(Econnrefused, f.Code);
            Assert.Equal(Address("127.0.0.9"), f.Result.Address);
        }

        Assert.Equal(1, responder.Connections);
    }

    // ---- resolvers ----------------------------------------------------------------------------------------------

    /// <summary>
    /// The caller's resolver gets the host NUL-terminated, as the URI wrote it (case kept), and room for 8 addresses;
    /// a failure or no address is HTTPASM_ERROR_FETCH_RESOLVE; an IPv4address host never reaches it; a host longer than
    /// any name (255 octets) fails without a call.
    /// </summary>
    [Fact]
    public void AsksTheResolverForNamesOnly()
    {
        Platform.RequireLinuxX64();
        using var responder = new FetchResponder(_ => FetchResponder.Reply.Ok("x"u8.ToArray()));
        using (var failing = new Resolver(-3))
        {
            Assert.Equal(FetchResolve, Get($"http://No-Such.Example:{responder.Port}/", failing.Options()).Code);
            Assert.Equal("No-Such.Example", failing.Name);
        }

        using (var none = new Resolver(0))
        {
            Assert.Equal(FetchResolve, Get($"http://empty.example:{responder.Port}/", none.Options()).Code);
        }

        using (var unused = new Resolver(null, Address("10.9.9.9")))
        {
            Assert.Equal(1, Get($"http://127.0.0.1:{responder.Port}/", unused.Options()).Code);
            Assert.Equal(0, unused.Script->Calls);
            string longest = new('a', 255), longer = new('a', 256);
            Assert.Equal(FetchRefused, Get($"http://{longest}:{responder.Port}/", unused.Options()).Code);
            Assert.Equal(longest, unused.Name);
            Assert.Equal(1, unused.Script->Calls);
            Assert.Equal(FetchResolve, Get($"http://{longer}:{responder.Port}/", unused.Options()).Code);
            Assert.Equal(1, unused.Script->Calls);
        }
    }

    /// <summary>
    /// httpasm_resolve, getaddrinfo's: "localhost" holds 127.0.0.1 (/etc/hosts); a dotted quad is itself; each address
    /// comes once; room for none answers 0; a name under ".invalid" (RFC 6761: never resolves) answers getaddrinfo's
    /// negative EAI_* code.
    /// </summary>
    [Fact]
    public void ResolvesThroughGetaddrinfo()
    {
        Platform.RequireLinuxX64();
        uint[] room = new uint[8];
        int Resolve(string name, uint capacity)
        {
            byte[] host = Encoding.ASCII.GetBytes(name + "\0");
            fixed (byte* h = host)
            fixed (uint* a = room)
            {
                return Native.Resolve(null, h, a, capacity);
            }
        }

        int n = Resolve("localhost", 8);
        Assert.True(n >= 1, $"localhost: {n}");
        Assert.Contains(Loopback, room.Take(n));
        Assert.Equal(n, room.Take(n).Distinct().Count());
        Assert.Equal(1, Resolve("127.0.0.1", 8));
        Assert.Equal(Loopback, room[0]);
        Assert.Equal(1, Resolve("2130706433", 8));
        Assert.Equal(Loopback, room[0]);
        Assert.Equal(0, Resolve("127.0.0.1", 0));
        Assert.True(Resolve("no-such-name.invalid", 8) < 0);
    }

    // ---- the URI and the options --------------------------------------------------------------------------------

    /// <summary>
    /// A URI that is no http URI fails with HTTPASM_ERROR_FETCH_URI, one the library does not fetch (https, ldap, an
    /// IP-literal, a pct-encoded host) with HTTPASM_ERROR_FETCH_UNSUPPORTED - each before anything is resolved or
    /// connected, the result all clear.
    /// </summary>
    /// <param name="uri">The URI.</param>
    /// <param name="expected">The answer.</param>
    [Theory]
    [InlineData("", FetchUri)]
    [InlineData("not a uri", FetchUri)]
    [InlineData("http://", FetchUri)]
    [InlineData("http://user@127.0.0.1/", FetchUri)]
    [InlineData("http://127.0.0.1:0/", FetchUri)]
    [InlineData("http://127.0.0.1/a b", FetchUri)]
    [InlineData("https://127.0.0.1/", FetchUnsupported)]
    [InlineData("ldap://ldap.example/cn=ca?certificateRevocationList", FetchUnsupported)]
    [InlineData("http://[::1]/", FetchUnsupported)]
    [InlineData("http://ex%61mple.test/", FetchUnsupported)]
    public void RefusesUrisItDoesNotFetch(string uri, long expected)
    {
        Platform.RequireLinuxX64();
        using var resolver = new Resolver(null, Loopback);
        Fetched f = Get(uri, resolver.Options());
        Assert.Equal(expected, f.Code);
        Assert.Equal(0, resolver.Script->Calls);
        Assert.Equal(0u, f.Result.Address);
        Assert.Equal(-1, f.Result.MaxAge);
    }

    /// <summary>
    /// Options the library cannot honour are refused (-EINVAL) before anything is done: a flag it does not know, the
    /// reserved field set. A NULL result is allowed (nothing written), as are NULL options (the defaults).
    /// </summary>
    [Fact]
    public void RefusesOptionsItCannotHonour()
    {
        Platform.RequireLinuxX64();
        using var responder = new FetchResponder(_ => FetchResponder.Reply.Ok("x"u8.ToArray()));
        string uri = $"http://127.0.0.1:{responder.Port}/";
        foreach (uint flag in new uint[] { 0x08, 0x20, 0x100, 0x8000_0000 })
        {
            Assert.Equal(Einval, Get(uri, Local(flag)).Code);
        }

        FetchOptions reserved = Local();
        reserved.Reserved = 1;
        Assert.Equal(Einval, Get(uri, reserved).Code);
        Assert.Equal(0, responder.Connections);
        Assert.Equal(1, Get(uri, Local(), noResult: true).Code);
    }

    /// <summary>
    /// Zero timeouts take the defaults (HTTPASM_FETCH_TIMEOUT_MS, 5 s a wait; HTTPASM_FETCH_TOTAL_MS, 10 s in all), not
    /// "no time": a responder that waits 400 ms before its answer is fetched whole.
    /// </summary>
    [Fact]
    public void TakesTheDefaultsForZeroTimeouts()
    {
        Platform.RequireLinuxX64();
        using var responder = new FetchResponder(_ => new FetchResponder.Reply(
            [[], Encoding.Latin1.GetBytes("HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nlate")], PauseMs: 400));
        long start = Environment.TickCount64;
        Fetched f = Get($"http://127.0.0.1:{responder.Port}/", new FetchOptions { Flags = AllowLoopback });
        Assert.Equal(4, f.Code);
        Assert.Equal("late", Encoding.Latin1.GetString(f.Body));
        Assert.True(Environment.TickCount64 - start >= 350, "the answer came before its pause");
    }

    /// <summary>A port nobody listens on fails with the connect's error (-ECONNREFUSED), the address and port tried
    /// in the result. The port is held for the test's length by a socket bound to it that never listens - the kernel
    /// refuses a connect there, and no test running beside this one can take the port in between (a port merely freed
    /// was once taken by a parallel test's server, whose reset made the error ECONNRESET: the coverage gate's run of
    /// 2026-12-04).</summary>
    [Fact]
    public void ReportsTheConnectsError()
    {
        Platform.RequireLinuxX64();
        using var held = new System.Net.Sockets.Socket(System.Net.Sockets.AddressFamily.InterNetwork, System.Net.Sockets.SocketType.Stream,
            System.Net.Sockets.ProtocolType.Tcp);
        held.Bind(new System.Net.IPEndPoint(System.Net.IPAddress.Loopback, 0));
        int port = ((System.Net.IPEndPoint)held.LocalEndPoint!).Port;

        Fetched f = Get($"http://127.0.0.1:{port}/", Local());
        Assert.Equal(Econnrefused, f.Code);
        Assert.Equal(Loopback, f.Result.Address);
        Assert.Equal(port, f.Result.Port);
        Assert.Equal(0, f.Result.Status);
    }

    // ---- Cache-Control and Age ----------------------------------------------------------------------------------

    /// <summary>
    /// What a 200's Cache-Control and Age say about keeping its body (RFC 9111 5.2, 5.1, 4.2.1, 1.2.2): max-age less Age
    /// (0 at least), -1 without max-age; directive names in any case; token and quoted-string arguments; the first
    /// max-age; an invalid one stale (0); a value past 2^31 as 2^31; an invalid Age ignored, the first valid one used;
    /// no-store and no-cache (qualified too) as flags; list members empty, quoted (a "," inside a quoted-string is no
    /// separator, nor an escaped quote its end), unknown, or near-misses of the names passed over.
    /// </summary>
    /// <param name="headers">The header lines, "|"-separated.</param>
    /// <param name="maxAge">The max_age expected.</param>
    /// <param name="flags">The result flags expected.</param>
    [Theory]
    [InlineData("", -1L, 0u)]
    [InlineData("Cache-Control: max-age=60", 60L, 0u)]
    [InlineData("Cache-Control: MAX-AGE=60", 60L, 0u)]
    [InlineData("Cache-Control: public, max-age=3600, must-revalidate", 3600L, 0u)]
    [InlineData("Cache-Control: max-age=\"60\"", 60L, 0u)]
    [InlineData("Cache-Control: max-age=60, max-age=10", 60L, 0u)]
    [InlineData("Cache-Control: max-age=60|Cache-Control: max-age=10", 60L, 0u)]
    [InlineData("Cache-Control: max-age=abc", 0L, 0u)]
    [InlineData("Cache-Control: max-age=", 0L, 0u)]
    [InlineData("Cache-Control: max-age", 0L, 0u)]
    [InlineData("Cache-Control: max-age=60x", 0L, 0u)]
    [InlineData("Cache-Control: max-age=\"6\\0\"", 0L, 0u)]
    [InlineData("Cache-Control: max-age=\"60", 0L, 0u)]
    [InlineData("Cache-Control: max-age =60", 0L, 0u)]
    [InlineData("Cache-Control: max-age=0", 0L, 0u)]
    [InlineData("Cache-Control: max-age=2147483648", 2147483648L, 0u)]
    [InlineData("Cache-Control: max-age=99999999999999999999999", 2147483648L, 0u)]
    [InlineData("Cache-Control: max-age=60|Age: 10", 50L, 0u)]
    [InlineData("Age: 10|Cache-Control: max-age=60", 50L, 0u)]
    [InlineData("Cache-Control: max-age=60|Age: 100", 0L, 0u)]
    [InlineData("Cache-Control: max-age=60|Age: x", 60L, 0u)]
    [InlineData("Cache-Control: max-age=60|Age: 5x", 60L, 0u)]
    [InlineData("Cache-Control: max-age=60|Age: |Age: 7", 53L, 0u)]
    [InlineData("Cache-Control: max-age=60|Age: 5|Age: 7", 55L, 0u)]
    [InlineData("Age: 10", -1L, 0u)]
    [InlineData("Cache-Control: no-store", -1L, ResultNoStore)]
    [InlineData("Cache-Control: No-Cache", -1L, ResultNoCache)]
    [InlineData("Cache-Control: no-cache=\"set-cookie, x\"", -1L, ResultNoCache)]
    [InlineData("Cache-Control: no-store, no-cache, max-age=0", 0L, ResultNoStore | ResultNoCache)]
    [InlineData("Cache-Control: no-store|Cache-Control: max-age=5", 5L, ResultNoStore)]
    [InlineData("Cache-Control: ,, max-age=5 ,,", 5L, 0u)]
    [InlineData("Cache-Control: foo=\"a,max-age=9\", max-age=5", 5L, 0u)]
    [InlineData("Cache-Control: foo=\"a\\\"b, max-age=9\", max-age=5", 5L, 0u)]
    [InlineData("Cache-Control: foo=\"a\\", -1L, 0u)]
    [InlineData("Cache-Control: foo=\"unclosed, max-age=9", -1L, 0u)]
    [InlineData("Cache-Control: @bad, max-age=7", 7L, 0u)]
    [InlineData("Cache-Control: x-max-age=5, max-agex=6, s-maxage=7, no-storex, no-cach", -1L, 0u)]
    [InlineData("Cache-Control: private,no-store", -1L, ResultNoStore)]
    [InlineData("Cache-Control: \tmax-age=8\t", 8L, 0u)]
    [Requirement("RFC9919-8.5-1#1")]
    public void ReadsCacheControlAsGuidance(string headers, long maxAge, uint flags)
    {
        Platform.RequireLinuxX64();
        string[] lines = headers.Length == 0 ? [] : headers.Split('|');
        using var responder = new FetchResponder(_ => FetchResponder.Reply.Ok("body"u8.ToArray(), lines));
        Fetched f = Get($"http://127.0.0.1:{responder.Port}/", Local());
        Assert.Equal(4, f.Code);
        Assert.Equal(maxAge, f.Result.MaxAge);
        Assert.Equal(flags, f.Result.Flags);
    }

    // ---- OCSP -------------------------------------------------------------------------------------------------------

    /// <summary>What RFC 9919 6 makes of a request for a GET's path: base64 (RFC 4648 4), "+", "/" and "=" percent-
    /// encoded - written here from the RFCs, independently of the fetch.</summary>
    /// <param name="request">The request's octets.</param>
    /// <returns>The encoding.</returns>
    private static string GetEncoding(byte[] request) =>
        Convert.ToBase64String(request).Replace("+", "%2B", StringComparison.Ordinal).Replace("/", "%2F", StringComparison.Ordinal)
            .Replace("=", "%3D", StringComparison.Ordinal);

    /// <summary>
    /// A small request goes as GET (RFC 9919 6: a whole URL of 255 octets or fewer), its base64 percent-encoded after
    /// the URI's path and a "/" (none added when the path ends in one; "/" for an empty path), no body and no
    /// Content-Type; the responder decodes it back to the request's octets exactly. Requests of every length class
    /// (a multiple of three, one and two left over: "==", "=" and no padding) and of octets whose base64 holds "+"
    /// and "/" are each sent and decoded.
    /// </summary>
    /// <param name="path">The responder URI's path ("" for none).</param>
    /// <param name="prefix">The GET target's part before the encoding.</param>
    [Theory]
    [InlineData("", "/")]
    [InlineData("/", "/")]
    [InlineData("/ocsp", "/ocsp/")]
    [InlineData("/ocsp/", "/ocsp/")]
    [InlineData("/a/b", "/a/b/")]
    [Requirement("RFC9919-6-1#2", "RFC9919-6-1#4", "RFC9919-6-2#1", "RFC9919-6-2#2", "RFC9919-6-2#3", "RFC9919-6-2#4",
        "RFC9919-A-3.3.1", "RFC6960-A.1-p1#1")]
    public void SendsASmallRequestAsGet(string path, string prefix)
    {
        Platform.RequireLinuxX64();
        using var responder = new FetchResponder(r => FetchResponder.Reply.Ok(r.Body.Length == 0 ? "resp"u8.ToArray() : [], "Content-Type: application/ocsp-response"));
        byte[][] requests = [[0xFB, 0xFF, 0xBF], [0xFB, 0xFF], [0xFB], [.. Enumerable.Range(0, 100).Select(i => (byte)(i * 37 + 251))]];
        foreach (byte[] request in requests)
        {
            Fetched f = Ocsp($"http://127.0.0.1:{responder.Port}{path}", request, Local());
            Assert.Equal(4, f.Code);
            Assert.Equal(0u, f.Result.Flags);
            FetchResponder.Received got = responder.Requests[^1];
            Assert.Equal("GET", got.Method);
            Assert.Equal(prefix + GetEncoding(request), got.Target);
            Assert.Equal(request, Convert.FromBase64String(Uri.UnescapeDataString(got.Target[prefix.Length..])));
            Assert.Null(got.Field("Content-Type"));
            Assert.Empty(got.Body);
        }

        Assert.Contains("%2B", responder.Requests[0].Target, StringComparison.Ordinal);
        Assert.Contains("%2F", responder.Requests[0].Target, StringComparison.Ordinal);
        Assert.EndsWith("%3D%3D", responder.Requests[2].Target, StringComparison.Ordinal);
    }

    /// <summary>
    /// RFC 9919 6's line, octet for octet: with a request whose whole GET URL - "http://", the authority as the URI
    /// writes it, the path, "/" and the encoding - is exactly 255 octets, GET; one octet more (a longer path), POST
    /// with Content-Type: application/ocsp-request, the request as the body, the target the URI's own; the result
    /// says which. The URL's start is counted as the URI writes it: "HTTP://" in capitals and a port with leading
    /// zeros count their octets.
    /// </summary>
    /// <param name="scheme">The scheme as written.</param>
    /// <param name="zeros">Leading zeros before the port.</param>
    /// <param name="octets">The request's octets: 120 (its encoding ends in a plain character), 119 and 118 (in
    /// "%3D", and in "%3D%3D": the line falls on a three-octet write too).</param>
    [Theory]
    [InlineData("http", 0, 120)]
    [InlineData("HTTP", 3, 120)]
    [InlineData("http", 0, 119)]
    [InlineData("http", 0, 118)]
    [Requirement("RFC9919-6-1#2", "RFC9919-6-1#3", "RFC6960-A.1-p1#2")]
    public void PostsARequestPast255OctetsOfUrl(string scheme, int zeros, int octets)
    {
        Platform.RequireLinuxX64();
        using var responder = new FetchResponder(_ => FetchResponder.Reply.Ok("resp"u8.ToArray()));
        byte[] request = [.. Enumerable.Range(0, octets).Select(i => (byte)i)];
        string encoding = GetEncoding(request);
        string start = $"{scheme}://127.0.0.1:{new string('0', zeros)}{responder.Port}";
        // the path "/p...p" and the "/" the fetch adds before the encoding: 255 octets in all
        int pathLength = 255 - start.Length - 1 - encoding.Length;
        Assert.True(pathLength > 1, $"no room for a path: {pathLength}");
        string fits = "/" + new string('p', pathLength - 1), over = fits + "p";

        Fetched get = Ocsp(start + fits, request, Local());
        Assert.Equal(4, get.Code);
        Assert.Equal(0u, get.Result.Flags);
        Assert.Equal(255, start.Length + responder.Requests[0].Target.Length);
        Assert.Equal("GET", responder.Requests[0].Method);

        Fetched post = Ocsp(start + over, request, Local());
        Assert.Equal(4, post.Code);
        Assert.Equal(ResultPost, post.Result.Flags);
        FetchResponder.Received posted = responder.Requests[1];
        Assert.Equal($"POST {over} HTTP/1.1", posted.RequestLine);
        Assert.Equal("application/ocsp-request", posted.Field("Content-Type"));
        Assert.Equal(request.Length.ToString(System.Globalization.CultureInfo.InvariantCulture), posted.Field("Content-Length"));
        Assert.Equal(request, posted.Body);
    }

    /// <summary>
    /// The other ways to POST: a responder URI with a query (RFC 6960 A.1's template appends to the path, which a
    /// query would swallow), with an empty path ("/" then the query); a URL whose start alone passes 255 octets; and a
    /// request whose encoding alone does. Each POST carries the request's octets as they are.
    /// </summary>
    [Fact]
    public void PostsWhenGetCannotCarryTheRequest()
    {
        Platform.RequireLinuxX64();
        using var responder = new FetchResponder(_ => FetchResponder.Reply.Ok("resp"u8.ToArray()));
        byte[] small = [0x30, 0x03, 0x02, 0x01, 0x05];
        using var resolver = new Resolver(null, Loopback);
        string longName = new('n', 250);
        (string Uri, string Target, FetchOptions Options)[] cases =
        [
            ($"http://127.0.0.1:{responder.Port}/ocsp?tenant=1", "/ocsp?tenant=1", Local()),
            ($"http://127.0.0.1:{responder.Port}?tenant=1", "/?tenant=1", Local()),
            ($"http://{longName}:{responder.Port}/", "/", resolver.Options()),
            ($"http://127.0.0.1:{responder.Port}/", "/", Local()),
        ];
        for (int i = 0; i < cases.Length; i++)
        {
            byte[] request = i == 3 ? [.. Enumerable.Range(0, 400).Select(b => (byte)b)] : small;
            Fetched f = Ocsp(cases[i].Uri, request, cases[i].Options);
            Assert.Equal(4, f.Code);
            Assert.Equal(ResultPost, f.Result.Flags);
            FetchResponder.Received got = responder.Requests[^1];
            Assert.Equal($"POST {cases[i].Target} HTTP/1.1", got.RequestLine);
            Assert.Equal(request, got.Body);
        }
    }

    /// <summary>
    /// HTTPASM_FETCH_NO_CACHE asks caches to step aside - Cache-Control: no-cache and Pragma: no-cache, on a GET, an OCSP
    /// GET and an OCSP POST alike (RFC 9919 7.2: after a stale response) - and nothing else changes.
    /// </summary>
    [Fact]
    [Requirement("RFC9919-7.2-9#2")]
    public void AsksCachesToStepAsideWhenTold()
    {
        Platform.RequireLinuxX64();
        using var responder = new FetchResponder(_ => FetchResponder.Reply.Ok("r"u8.ToArray()));
        string uri = $"http://127.0.0.1:{responder.Port}/";
        Assert.Equal(1, Get(uri, Local(NoCache)).Code);
        Assert.Equal(1, Ocsp(uri, [1, 2, 3], Local(NoCache)).Code);
        Assert.Equal(1, Ocsp(uri + "?q", [1, 2, 3], Local(NoCache)).Code);
        Assert.Equal(3, responder.Requests.Count);
        Assert.Equal("POST", responder.Requests[2].Method);
        Assert.All(responder.Requests, r =>
        {
            Assert.Equal("no-cache", r.Field("Cache-Control"));
            Assert.Equal("no-cache", r.Field("Pragma"));
        });
    }

    /// <summary>A request that is NULL or empty is refused (-EINVAL) before anything is done, the result written whole
    /// all the same - and a NULL result, which has no fields to write, left alone with the same answer.</summary>
    [Fact]
    public void RefusesAnEmptyOcspRequest()
    {
        Platform.RequireLinuxX64();
        using var responder = new FetchResponder(_ => FetchResponder.Reply.Ok("r"u8.ToArray()));
        string uri = $"http://127.0.0.1:{responder.Port}/";
        foreach (byte[]? request in new[] { null, Array.Empty<byte>() })
        {
            Fetched f = Ocsp(uri, request, Local());
            Assert.Equal(Einval, f.Code);
            Assert.Equal(-1, f.Result.MaxAge);
            Assert.Equal(0u, f.Result.Address);
            Assert.Equal(Einval, Ocsp(uri, request, Local(), noResult: true).Code);
        }

        Assert.Equal(0, responder.Connections);
    }

    /// <summary>
    /// Against OpenSSL's own responder (`openssl ocsp -index -port`), each way: our request (httpasm_ocsp_request_write)
    /// sent as GET to its root and as POST (a URI with a query), OpenSSL decodes it, answers, and our reader takes the
    /// answer - a successful response whose one single response says good for the leaf asked about. The PATH's
    /// openssl (3.0 in the WSL image), and 3.5.9 when HTTPASM_OPENSSL35 names it.
    /// </summary>
    /// <param name="post">Send as POST (a query on the URI) rather than GET.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    [Requirement("RFC9919-6-1#1", "RFC6960-A.2-p1#2", "RFC6960-A.2-p1#3")]
    public void AsksOpenSslsResponder(bool post)
    {
        Platform.RequireLinuxX64();
        foreach (string openssl in new[] { "openssl", Environment.GetEnvironmentVariable("HTTPASM_OPENSSL35") }.OfType<string>().Where(o => o.Length > 0).Distinct())
        {
            using var pki = new OcspResponderPki(openssl);
            byte[] request = pki.Request();
            using OcspResponderPki.Running running = pki.Serve();
            Fetched f = Ocsp($"http://127.0.0.1:{running.Port}/{(post ? "?via=post" : "")}", request, Local(totalMs: 15000), capacity: 1 << 16);
            Assert.True(f.Code > 0, $"{openssl}: {f.Code}");
            Assert.Equal(post ? ResultPost : 0u, f.Result.Flags);
            Assert.Equal(0, OcspResponderPki.ReadStatus(f.Body));
        }
    }
}
