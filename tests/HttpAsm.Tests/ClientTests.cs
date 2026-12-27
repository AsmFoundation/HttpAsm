using System.Net;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Text;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace HttpAsm.Tests;

/// <summary>What one httpasm_client_send reported, copied out of the client's buffers.</summary>
/// <param name="Result">0, -(HTTPASM_ERROR_RULE + HTTPASM_ERROR_*) (<see cref="ErrorRule"/>), a TLS code, or -errno.</param>
/// <param name="Status">The status (0 when the call failed).</param>
/// <param name="Fields">The header fields.</param>
/// <param name="Body">The decoded body.</param>
/// <param name="Trailers">A chunked body's trailer fields.</param>
/// <param name="Flags">HTTPASM_RESPONSE_HEAD_*.</param>
internal sealed record ClientResult(int Result, int Status, IReadOnlyList<ParsedField> Fields, byte[] Body, IReadOnlyList<ParsedField> Trailers, uint Flags)
{
    /// <summary>(M4 step 12c) The head's version: 30 for HTTP/3, 9 for hq-interop's HTTP/0.9 (httpasm_response_head's
    /// version; 0 when the call failed).</summary>
    public byte Version { get; init; }

    /// <summary>The body as UTF-8 text.</summary>
    public string Text => Encoding.UTF8.GetString(Body);

    /// <summary>The first header field with this name (case-insensitive), or null.</summary>
    /// <param name="name">The name.</param>
    /// <returns>Its value, or null.</returns>
    public string? Field(string name) => Fields.FirstOrDefault(f => string.Equals(f.Name, name, StringComparison.OrdinalIgnoreCase))?.Value;
}

/// <summary>An httpasm_client on 127.0.0.1, owned by a test.</summary>
internal sealed unsafe class AsmClient : IDisposable
{
    /// <summary>The native client.</summary>
    private nint client;

    /// <summary>(M4 step 9d) The calls in the client now, from any thread - a send and the copying of its answer out of the
    /// client's buffers. <see cref="Dispose"/> waits for them: a test whose assertion failed while a send it started on
    /// another thread (Task.Run) was still waiting once freed the client under that call, and the use after free took
    /// the whole test process down (CI run 48292673837: SIGSEGV after H3ClientEdgesTests.WaitsForEachPieceOfASlowAnswer
    /// failed).</summary>
    private int calls;

    /// <summary>(C5) Set as <see cref="Dispose"/> begins: a call that comes later is refused (<see cref="Enter"/>).</summary>
    private volatile bool disposed;

    /// <summary>Connects to the loopback address of a family.</summary>
    /// <param name="port">The server's port.</param>
    /// <param name="timeoutMs">The connect and I/O timeout.</param>
    /// <param name="ipv6">(2026-12-18, one address type everywhere) ::1 rather than 127.0.0.1.</param>
    /// <exception cref="IOException">The connection failed (the message has the -errno).</exception>
    public AsmClient(int port, uint timeoutMs = 10000, bool ipv6 = false)
    {
        int error = 0;
        var address = ipv6 ? HttpAsmAddress.Loopback6(port) : HttpAsmAddress.Loopback(port);
        client = Native.ClientConnect(&address, timeoutMs, &error);
        if (client == 0)
        {
            throw new IOException($"httpasm_client_connect: {error}");
        }
    }

    /// <summary>Takes over a client a connect made.</summary>
    /// <param name="handle">The native client (not 0).</param>
    private AsmClient(nint handle) => client = handle;

    /// <summary>(C5) A call enters the client: from here to its end <see cref="Dispose"/> waits for it, or it finds the client gone and is refused. A
    /// test may have started it on the thread pool, where it waited until the test had failed and unwound: the library would have read through
    /// NULL then, and the process with every other test in it was over (CI run 52104823098: the same test as at <see cref="calls"/>, whose send
    /// had not begun after five seconds).</summary>
    /// <exception cref="ObjectDisposedException">The client is freed, or is about to be.</exception>
    private void Enter()
    {
        Interlocked.Increment(ref calls);           // (a full fence, as in Dispose: either this call sees that it is disposed, or Dispose sees the call)
        if (disposed)
        {
            Interlocked.Decrement(ref calls);
            throw new ObjectDisposedException(nameof(AsmClient));
        }
    }

    /// <summary>(M5's client, C5) httpasm_client_create: a client without a connection, for <see cref="Open"/>.</summary>
    /// <returns>The client.</returns>
    /// <exception cref="OutOfMemoryException">The library had no memory for one.</exception>
    public static AsmClient Make()
    {
        nint made = Native.ClientCreate();
        return made != 0 ? new AsmClient(made) : throw new OutOfMemoryException("httpasm_client_create");
    }

    /// <summary>(M5's client, C5) httpasm_client_open: the client's one connection, to 127.0.0.1.</summary>
    /// <param name="port">The server's port.</param>
    /// <param name="config">The configuration of a TLS client (it must outlive the client), which asks for "localhost"; null: in the clear.</param>
    /// <param name="timeoutMs">The connect's and every I/O's timeout.</param>
    /// <returns>What the call reported.</returns>
    /// <exception cref="ObjectDisposedException">The client is disposed.</exception>
    public int Open(int port, HttpsClientConfig? config = null, uint timeoutMs = 10000)
    {
        Enter();
        try
        {
            var address = HttpAsmAddress.Loopback(port);
            fixed (byte* name = "localhost"u8)
            {
                var options = new TlsClientOptions { ServerName = name, ServerNameLength = 9 };
                return Native.ClientOpen(client, &address, timeoutMs, config is null ? null : config.Pointer, config is null ? null : &options);
            }
        }
        finally
        {
            Interlocked.Decrement(ref calls);
        }
    }

    /// <summary>(M5's client, C5) httpasm_client_cancel, from any thread: what another one waits for in <see cref="Open"/> or a send ends. Never beside <see cref="Dispose"/>.</summary>
    /// <returns>What the call reported.</returns>
    public int Cancel() => Native.ClientCancel(client);

    /// <summary>The native client, for the calls the wrapper does not make (httpasm_client_tls,
    /// httpasm_client_session). 0 once disposed.</summary>
    public nint Handle => client;

    /// <summary>White-box: the client's QUIC block, whose first member is its connection (client_quic.asm's struc qclient) - what
    /// <see cref="QuicKeys"/>, <see cref="QuicCc"/> and <see cref="QuicLoss"/> read; null for a client over TCP. Only between the
    /// client's calls, when nothing runs in it. Its address stands in driver.inc's struc client, at .quic: client.asm has the assembler
    /// check that this is where.</summary>
    public byte* QuicBlock => *(byte**)((byte*)client + 0x90);

    /// <summary>Every request's authority (HTTP/1.1's Host, HTTP/3's :authority): 127.0.0.1 by default; null sends none
    /// (NULL, length 0) - (M4 step 9) a QUIC client then names the connect's server_name. (M4 step 9d) "" sends a pointer
    /// with length 0 - not NULL: the C ABI's other way of giving none, which the client must read the same.</summary>
    public string? Authority { get; set; } = "127.0.0.1";

    /// <summary>(M4 step 9d) Every request's scheme (httpasm_request.scheme: HTTP/3's :scheme): null sends none (NULL) -
    /// the client's default, https; "" a pointer with length 0, which must mean the same.</summary>
    public string? Scheme { get; set; }

    /// <summary>(M5's client, C5) Every request's own content_length (httpasm_request), which a send does not go by: the length is its argument.</summary>
    public ulong Claimed { get; set; }

    /// <summary>
    /// HTTPS (M2 step 5): httpasm_client_connect_tls to 127.0.0.1 - the connect and the whole
    /// handshake - reported rather than thrown, so the tests of its refusals use it too.
    /// </summary>
    /// <param name="port">The server's port.</param>
    /// <param name="config">The client configuration (it must outlive the client).</param>
    /// <param name="serverName">The options' server_name (null: none).</param>
    /// <param name="session">A session to offer (null: none).</param>
    /// <param name="flags">The options' flags (HTTPASM_TLS_RESUME_EARLY_DATA is refused).</param>
    /// <param name="timeoutMs">The connect's and every I/O's timeout.</param>
    /// <param name="noOptions">Pass NULL options (the other option parameters then unused).</param>
    /// <param name="identity">(6f) The options' identity - the reference identity a validating
    /// configuration holds the server to (null: none, the server_name is the reference).</param>
    /// <param name="ipv6">(2026-12-18, one address type everywhere) ::1 rather than 127.0.0.1.</param>
    /// <returns>The client (null on failure) and the error the call reported (0 on success).</returns>
    public static (AsmClient? Client, int Error) ConnectTls(int port, HttpsClientConfig config, string? serverName = "localhost", byte[]? session = null,
        uint flags = 0, uint timeoutMs = 10000, bool noOptions = false, string? identity = null, bool ipv6 = false)
    {
        byte[] name = serverName is null ? [] : Encoding.ASCII.GetBytes(serverName);
        byte[] saved = session ?? [];
        byte[] reference = identity is null ? [] : Encoding.ASCII.GetBytes(identity);
        fixed (byte* n = name)
        fixed (byte* s = saved)
        fixed (byte* r = reference)
        {
            // the options and what they point at live through the call only: the client reads
            // them during its handshake, which ends before it returns
            var options = new TlsClientOptions
            {
                Session = session is null ? null : s,
                SessionLength = (nuint)saved.Length,
                ServerName = serverName is null ? null : n,
                ServerNameLength = (nuint)name.Length,
                Flags = flags,
                Identity = identity is null ? null : r,
                IdentityLength = (nuint)reference.Length,
            };
            int error = 0;
            var address = ipv6 ? HttpAsmAddress.Loopback6(port) : HttpAsmAddress.Loopback(port);
            nint handle = Native.ClientConnectTls(&address, timeoutMs, config.Pointer, noOptions ? null : &options, &error);
            return (handle == 0 ? null : new AsmClient(handle), error);
        }
    }

    /// <summary>
    /// (M4 step 9) HTTP/3 over QUIC: httpasm_client_connect_quic to the loopback address of a family - the handshake and
    /// the control stream - reported rather than thrown, so the tests of its refusals use it too.
    /// </summary>
    /// <param name="port">The server's UDP port.</param>
    /// <param name="config">The client configuration: HTTPASM_TLS_QUIC, offering "h3" (it must outlive the client); null
    /// passes NULL.</param>
    /// <param name="serverName">The server name (null: none; NUL-terminated here).</param>
    /// <param name="session">A session to offer (null: none).</param>
    /// <param name="timeoutMs">The handshake's bound and each later wait's.</param>
    /// <param name="ipv6">Over ::1 (else 127.0.0.1).</param>
    /// <param name="family">The address's family as given (null: the one <paramref name="ipv6"/> names) - a refusal
    /// test's.</param>
    /// <param name="noAddress">Pass a NULL address (the other address parameters then unused).</param>
    /// <returns>The client (null on failure) and the error the call reported (0 on success).</returns>
    public static (AsmClient? Client, int Error) ConnectQuic(int port, HttpsClientConfig? config, string? serverName = "localhost",
        byte[]? session = null, uint timeoutMs = 10000, bool ipv6 = false, ushort? family = null, bool noAddress = false)
    {
        var address = new HttpAsmAddress { Family = family ?? (ushort)(ipv6 ? 10 : 2), Port = (ushort)port };
        byte[] loopback = (ipv6 ? IPAddress.IPv6Loopback : IPAddress.Loopback).GetAddressBytes();
        loopback.CopyTo(new Span<byte>(address.Address, 16));
        byte[] name = serverName is null ? [] : [.. Encoding.ASCII.GetBytes(serverName), 0];
        byte[] saved = session ?? [];
        fixed (byte* n = name)
        fixed (byte* s = saved)
        {
            // the name and the session live through the call only: the client copies the name, and its handshake - the
            // one reader of the session - ends before it returns
            int error = 0;
            nint handle = Native.ClientConnectQuic(noAddress ? null : &address, timeoutMs, config is null ? null : config.Pointer,
                serverName is null ? null : n, session is null ? null : s, (nuint)saved.Length, &error);
            return (handle == 0 ? null : new AsmClient(handle), error);
        }
    }

    /// <summary>Sends a request and reads its response.</summary>
    /// <param name="method">The method.</param>
    /// <param name="target">The request-target.</param>
    /// <param name="body">The body (UTF-8).</param>
    /// <param name="flags">HTTPASM_REQUEST_CLOSE or _EXPECT_CONTINUE.</param>
    /// <param name="fields">The fields.</param>
    /// <returns>What the call reported.</returns>
    /// <exception cref="ObjectDisposedException">The client is disposed.</exception>
    public ClientResult Send(string method, string target, string body = "", uint flags = 0, params (string, string)[] fields) =>
        Send(method, target, Encoding.UTF8.GetBytes(body), flags, fields);

    /// <summary>Sends a request with a binary body.</summary>
    /// <param name="method">The method.</param>
    /// <param name="target">The request-target.</param>
    /// <param name="body">The body.</param>
    /// <param name="flags">HTTPASM_REQUEST_CLOSE or _EXPECT_CONTINUE.</param>
    /// <param name="fields">The fields.</param>
    /// <returns>What the call reported.</returns>
    /// <exception cref="ObjectDisposedException">The client is disposed.</exception>
    public ClientResult Send(string method, string target, byte[] body, uint flags = 0, params (string, string)[] fields)
    {
        using var native = new NativeFields(fields);
        byte[] m = Encoding.Latin1.GetBytes(method), t = Encoding.Latin1.GetBytes(target);
        // (M4 step 9d) The authority and the scheme in memory of their own, which is never NULL (one octet of room at
        // least): an empty string must reach the client as a pointer with length 0, and fixed over an empty array would
        // give NULL.
        using NativeOctets? a = Authority is null ? null : new NativeOctets(Encoding.Latin1.GetBytes(Authority));
        using NativeOctets? s = Scheme is null ? null : new NativeOctets(Encoding.Latin1.GetBytes(Scheme));
        fixed (byte* mp = m)
        fixed (byte* tp = t)
        fixed (byte* bp = body)
        {
            var request = new HttpRequest
            {
                Method = mp, MethodLength = (uint)m.Length, Target = tp, TargetLength = (uint)t.Length,
                Authority = a is null ? null : a.Pointer, AuthorityLength = (uint)(a?.Length ?? 0), Fields = native.Pointer,
                FieldCount = native.Count, Flags = flags, Scheme = s is null ? null : s.Pointer, SchemeLength = (uint)(s?.Length ?? 0),
                ContentLength = Claimed,
            };
            ClientResponse response;
            // (9d) Counted in until the answer is copied out: the response points into the client's buffers, which a
            // Dispose on another thread would free.
            Enter();
            try
            {
                int result = Native.ClientSend(client, &request, bp, (nuint)body.Length, &response);
                if (result != 0)
                {
                    return new ClientResult(result, 0, [], [], [], 0);
                }

                var head = new List<ParsedField>();
                for (int i = 0; i < response.Head.FieldCount; i++)
                {
                    head.Add(Copy(response.Head.Fields[i]));
                }

                var trailers = new List<ParsedField>();
                for (int i = 0; i < response.TrailerCount; i++)
                {
                    trailers.Add(Copy(response.Trailers[i]));
                }

                return new ClientResult(0, response.Head.Status, head, new ReadOnlySpan<byte>(response.Body, (int)response.BodyLength).ToArray(), trailers, response.Head.Flags)
                {
                    Version = response.Head.Version,
                };
            }
            finally
            {
                Interlocked.Decrement(ref calls);
            }
        }
    }

    /// <summary>
    /// (M4 step 9b) httpasm_client_send_many: the requests at once (no bodies), each response copied out of the client's
    /// buffers as <see cref="Send(string, string, byte[], uint, (string, string)[])"/> copies one - a failed request's
    /// as its result alone (status 0, nothing else).
    /// </summary>
    /// <param name="requests">Each request's method, target, flags and fields (every one with <see cref="Authority"/>).</param>
    /// <returns>The call's answer, and each request's result in order.</returns>
    /// <exception cref="ObjectDisposedException">The client is disposed.</exception>
    public (int Result, ClientResult[] Responses) SendMany(IReadOnlyList<(string Method, string Target, uint Flags, (string, string)[] Fields)> requests)
    {
        var strings = new List<NativeOctets>();
        var fields = new List<NativeFields>();
        var native = new HttpRequest[Math.Max(requests.Count, 1)];
        var responses = new ClientResponse[Math.Max(requests.Count, 1)];
        // (9d) Counted in for the whole call, the answers' copying included (they point into the client's buffers): a
        // Dispose on another thread waits for it.
        Enter();
        try
        {
            NativeOctets Keep(string s)
            {
                var o = new NativeOctets(Encoding.Latin1.GetBytes(s));
                strings.Add(o);
                return o;
            }

            for (int i = 0; i < requests.Count; i++)
            {
                NativeOctets m = Keep(requests[i].Method), t = Keep(requests[i].Target);
                NativeOctets? a = Authority is null ? null : Keep(Authority);
                NativeOctets? s = Scheme is null ? null : Keep(Scheme);     // (9d) never NULL when given, as above
                var f = new NativeFields(requests[i].Fields);
                fields.Add(f);
                native[i] = new HttpRequest
                {
                    Method = m.Pointer, MethodLength = (uint)m.Length, Target = t.Pointer, TargetLength = (uint)t.Length,
                    Authority = a is null ? null : a.Pointer, AuthorityLength = (uint)(a?.Length ?? 0), Fields = f.Pointer,
                    FieldCount = f.Count, Flags = requests[i].Flags, Scheme = s is null ? null : s.Pointer,
                    SchemeLength = (uint)(s?.Length ?? 0),
                };
            }

            int result;
            fixed (HttpRequest* r = native)
            fixed (ClientResponse* p = responses)
            {
                result = Native.ClientSendMany(client, r, (nuint)requests.Count, p);
            }

            var copied = new ClientResult[requests.Count];
            for (int i = 0; i < requests.Count; i++)
            {
                ClientResponse response = responses[i];
                if (response.Result != 0)
                {
                    copied[i] = new ClientResult(response.Result, 0, [], [], [], 0);
                    continue;
                }

                var head = new List<ParsedField>();
                for (int j = 0; j < response.Head.FieldCount; j++)
                {
                    head.Add(Copy(response.Head.Fields[j]));
                }

                var trailers = new List<ParsedField>();
                for (int j = 0; j < response.TrailerCount; j++)
                {
                    trailers.Add(Copy(response.Trailers[j]));
                }

                copied[i] = new ClientResult(0, response.Head.Status, head,
                    new ReadOnlySpan<byte>(response.Body, (int)response.BodyLength).ToArray(), trailers, response.Head.Flags)
                {
                    Version = response.Head.Version,
                };
            }

            return (result, copied);
        }
        finally
        {
            strings.ForEach(s => s.Dispose());
            fields.ForEach(f => f.Dispose());
            Interlocked.Decrement(ref calls);
        }
    }

    /// <summary>httpasm_client_limit (M3 step 7d): bounds each later send - the response's octets as they arrive
    /// (-EMSGSIZE past them) and the send's whole time (-ETIMEDOUT past it).</summary>
    /// <param name="maxResponse">The octets of input, at most (0: no bound).</param>
    /// <param name="totalMs">Each send's milliseconds (0: none).</param>
    public void Limit(nuint maxResponse, uint totalMs) => Native.ClientLimit(client, maxResponse, totalMs);

    /// <summary>(M5's client, C5) Bounds each later wait anew (httpasm_client_timeout).</summary>
    /// <param name="timeoutMs">The milliseconds; 0: none.</param>
    /// <returns>0, or -ENOTCONN.</returns>
    public int Timeout(uint timeoutMs) => Native.ClientTimeout(client, timeoutMs);

    /// <summary>(M4 step 12c) httpasm_client_update_keys: a QUIC client's key update, its next packets under the next
    /// generation of keys.</summary>
    /// <returns>0, or the call's -errno.</returns>
    public int UpdateKeys() => Native.ClientUpdateKeys(client);

    /// <summary>
    /// Closes the client - once no call is in it (<see cref="calls"/>): a test that failed while a send of its own was
    /// still waiting on another thread disposes the client as it unwinds, and that send ends by itself within its
    /// timeout_ms of silence. One still in after a minute never ends; the client is then left unfreed rather than freed
    /// under the call, which would take the whole test process down with the failure unreported. (C5) No other one comes
    /// in from here on (<see cref="Enter"/>).
    /// </summary>
    public void Dispose()
    {
        disposed = true;
        Interlocked.MemoryBarrier();
        long giveUp = Environment.TickCount64 + 60_000;
        while (Volatile.Read(ref calls) != 0)
        {
            if (Environment.TickCount64 > giveUp)
            {
                client = 0;
                return;
            }

            Pause.AtLeast(5);
        }

        Native.ClientClose(client);
        client = 0;
    }

    /// <summary>Copies a field record.</summary>
    /// <param name="f">The record.</param>
    /// <returns>The copy.</returns>
    private static ParsedField Copy(HttpField f) =>
        new(Encoding.Latin1.GetString(f.Name, (int)f.NameLength), Encoding.Latin1.GetString(f.Value, (int)f.ValueLength), f.Id, f.Flags);
}

/// <summary>
/// A canned server: each connection gets the octets a test scripts, exactly, so the client can be
/// tried on what well-behaved servers never send (interim responses, trailers, obs-fold, a body
/// that ends at the close, a close in the middle of a body, silence).
/// </summary>
internal sealed class CannedServer : IDisposable
{
    /// <summary>
    /// Inside an answer, a pause: the octets before it are sent, then 100 ms pass (or the
    /// constructor's <c>pauseMs</c>) before the rest, so the client reads them apart (U+0001
    /// never occurs in a canned answer otherwise).
    /// </summary>
    public const string Pause = "\u0001";

    /// <summary>The listener on 127.0.0.1.</summary>
    private readonly TcpListener listener = new(IPAddress.Loopback, 0);

    /// <summary>Serves one connection.</summary>
    private readonly Task serving;

    /// <summary>Accepts one connection, reads one request head, sends each answer in turn (one
    /// per request), and closes when told to.</summary>
    /// <param name="answers">The octets for each request, in order.</param>
    /// <param name="close">Close after the last answer (true) or keep the connection open.</param>
    /// <param name="after">Octets sent 200 ms after the last answer, when no request is
    /// outstanding (null or empty: none): what a client must never take for a response.</param>
    /// <param name="pauseMs">The milliseconds each <see cref="Pause"/> waits (default 100: a
    /// client blocked in its read has long taken the octets before it). A few milliseconds still
    /// part the pieces on loopback - each Send leaves at once, and the client is back in its read
    /// within microseconds - which lets a test send dozens of pieces without waiting seconds; a
    /// piece that does land with the next only means one read fewer, never a different answer.</param>
    /// <remarks>
    /// An answer may hold <see cref="Pause"/>s: it is sent in pieces, <c>pauseMs</c> apart.
    /// The server runs on a thread of its own (LongRunning), not the thread pool: under load
    /// (the coverage run's instrumented build, tests in parallel) a pool task started after the
    /// test had ended and Dispose had stopped the listener, and its AcceptSocket then threw
    /// "Not listening" (CI, 2026-11-26). A listener stopped before any client was accepted ends
    /// the server quietly: the client never needed the accept (the kernel completes the
    /// handshake from the backlog), so there was nothing to serve.
    /// Its socket sends without Nagle's delay (NoDelay), and <see cref="Settled"/> says when its
    /// last act is done. A test that waited a fixed time for the later octets lost the race now
    /// and then (1 run in 6, WSL, 2026-11-26): the client took them for the next answer.
    /// </remarks>
    public CannedServer(IReadOnlyList<string> answers, bool close, string? after = null, int pauseMs = 100)
    {
        listener.Start();
        serving = Task.Factory.StartNew(() =>
        {
            Socket accepted;
            try
            {
                accepted = listener.AcceptSocket();
            }
            catch (Exception e) when (e is InvalidOperationException or SocketException or ObjectDisposedException)
            {
                Settled.Set();
                return;                                                 // stopped before a client came
            }

            using (Socket socket = accepted)
            {
                socket.NoDelay = true;                                  // each Send leaves at once
                byte[] buffer = new byte[65536];
                try
                {
                    foreach (string answer in answers)
                    {
                        ReadHead(socket, buffer);
                        string[] pieces = answer.Split(Pause);
                        for (int i = 0; i < pieces.Length; i++)
                        {
                            if (i > 0)
                            {
                                Tests.Pause.AtLeast(pauseMs);                  // the client reads what came so far
                            }

                            socket.Send(Encoding.Latin1.GetBytes(pieces[i]));
                        }
                    }

                    if (!string.IsNullOrEmpty(after))
                    {
                        Tests.Pause.AtLeast(200);
                        socket.Send(Encoding.Latin1.GetBytes(after));
                    }
                }
                catch (SocketException)
                {
                    // The client went away before the script's end (a test that failed, or one
                    // whose client closes on purpose): nothing more to serve. Throwing here would
                    // fault the task, and Dispose's wait would hide the test's own failure.
                    Settled.Set();
                    return;
                }

                if (!close)
                {
                    Settled.Set();                                      // all sent; the connection stays
                    Tests.Pause.AtLeast(3000);
                }
            }

            Settled.Set();                                              // closed (a second Set is harmless)
        }, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
    }

    /// <summary>The port.</summary>
    public int Port => ((IPEndPoint)listener.LocalEndpoint).Port;

    /// <summary>
    /// Set once the server's last act is done: the later octets sent (the connection kept), or
    /// the connection closed. A test waits on it instead of guessing how long that takes.
    /// </summary>
    public ManualResetEventSlim Settled { get; } = new();

    /// <summary>Stops listening, and waits for the server to finish (5 s at most).</summary>
    public void Dispose()
    {
        listener.Stop();
        if (serving.Wait(TimeSpan.FromSeconds(5)))
        {
            Settled.Dispose();                                          // only once nothing can Set it
        }
    }

    /// <summary>Reads until a request head's end (CRLF CRLF), and the body its Content-Length names.</summary>
    /// <param name="socket">The connection.</param>
    /// <param name="buffer">Scratch.</param>
    private static void ReadHead(Socket socket, byte[] buffer)
    {
        int length = 0;
        int end;
        while ((end = buffer.AsSpan(0, length).IndexOf("\r\n\r\n"u8)) < 0)
        {
            int n = socket.Receive(buffer, length, buffer.Length - length, SocketFlags.None);
            if (n == 0)
            {
                return;
            }

            length += n;
        }

        string head = Encoding.Latin1.GetString(buffer, 0, end);
        int at = head.IndexOf("Content-Length: ", StringComparison.OrdinalIgnoreCase);
        int body = at < 0 ? 0 : int.Parse(head.AsSpan(at + 16).ToString().Split('\r')[0], System.Globalization.CultureInfo.InvariantCulture);
        for (int have = length - end - 4; have < body;)
        {
            have += socket.Receive(buffer, 0, buffer.Length, SocketFlags.None);
        }
    }
}

/// <summary>
/// The C ABI's client: one blocking HTTP/1.1 connection, against HttpAsm's own server, against
/// a canned server's unusual answers, and against Kestrel (ASP.NET Core), an independent
/// implementation.
/// </summary>
public sealed class ClientTests
{
    /// <summary>The response structure has the library's size.</summary>
    [Fact]
    public void ResponseMatchesTheLibrary()
    {
        Platform.RequireLinuxX64();
        Assert.Equal(96, Unsafe.SizeOf<ClientResponse>());
        Assert.Equal((uint)Unsafe.SizeOf<ClientResponse>(), Native.StructSize(9));
    }

    /// <summary>
    /// (C5) A call of the tests' own client that comes behind its disposal is refused with ObjectDisposedException, whichever it is: it never
    /// reaches the library, which reads through the pointer that it is given.
    /// </summary>
    [Fact]
    public void RefusesACallOnceDisposed()
    {
        Platform.RequireLinuxX64();
        using var server = new TestServer(x => x.Respond(200, "ok"));
        var client = new AsmClient(server.Port);
        Assert.Equal("ok", client.Send("GET", "/").Text);
        client.Dispose();
        Assert.Throws<ObjectDisposedException>(() => client.Send("GET", "/"));
        Assert.Throws<ObjectDisposedException>(() => client.SendMany([("GET", "/", 0, [])]));
        Assert.Throws<ObjectDisposedException>(() => client.Open(server.Port));
        client.Dispose();                                                   // (a second time: nothing)
    }

    /// <summary>
    /// Requests on one connection to HttpAsm's server, answered in order: a GET, a POST whose body
    /// comes back, a HEAD (no body read, though Content-Length names one: the client keeps the
    /// request in mind while it reads the answer), a 300 KB answer (the client's input grows and
    /// moves under a parsed head); then Connection: close ends it and the next call says
    /// -ENOTCONN. On the way the client shows its manners: one persistent connection (it never
    /// needs to say close), each answer read whole before the next request, every body framed
    /// by a valid Content-Length (never chunked, never a Transfer-Encoding), a final CRLF counted
    /// in it, and no more requests after the server's close.
    /// </summary>
    [Fact]
    [Requirement("RFC9112-9.3-6", "RFC9112-9.6-5#1", "RFC9112-9.6-5#2", "RFC9110-8.6-5#1", "RFC9110-8.6-5#2", "RFC9110-6-6",
        "RFC9112-9.3-4", "RFC9112-9.3-7#2", "RFC9112-9.6-8#1", "RFC9112-6.3-6", "RFC9112-6.1-13#1", "RFC9112-6.3-7#2", "RFC9112-2.2-5#2",
        "RFC9112-6-2")]
    public void TalksToHttpAsm()
    {
        Platform.RequireLinuxX64();
        byte[] big = new byte[300_000];
        new Random(3).NextBytes(big);
        using var server = new TestServer(x => x.Respond(200, x.Target == "/big" ? big : Encoding.UTF8.GetBytes(x.Method + " " + x.Target + " " + Encoding.UTF8.GetString(x.Body) + " " + (x.Field("Content-Length") ?? "-"))));
        using var client = new AsmClient(server.Port);

        Assert.Equal("GET /a  -", client.Send("GET", "/a").Text);
        Assert.Equal("POST /b hello 5", client.Send("POST", "/b", "hello").Text);
        Assert.Equal("POST /c  0", client.Send("POST", "/c").Text);           // a POST names its empty body
        Assert.Equal("PUT /p  0", client.Send("PUT", "/p").Text);             // so do PUT and PATCH (RFC9110-8.6-5#1)
        Assert.Equal("PATCH /q  0", client.Send("PATCH", "/q").Text);
        Assert.Equal("DELETE /r  -", client.Send("DELETE", "/r").Text);         // no other does by itself (8.6-5#2),
        Assert.Equal("DELETE /r  0", client.Send("DELETE", "/r", "", Abi.RequestContentLength).Text);   // but at its caller's word: there is content, of no octets
        Assert.Equal("REPORT /s  0", client.Send("REPORT", "/s", "", Abi.RequestContentLength).Text);
        client.Claimed = 5;                                                     // (what the request says of its own is not gone by: the server would wait for 5)
        Assert.Equal("REPORT /s xy 2", client.Send("REPORT", "/s", "xy", Abi.RequestContentLength).Text);
        Assert.Equal("DELETE /r  0", client.Send("DELETE", "/r", "", Abi.RequestContentLength).Text);
        client.Claimed = 0;
        Assert.Equal("POST /g line\r\n 6", client.Send("POST", "/g", "line\r\n").Text);   // a final CRLF counts in the length
        ClientResult head = client.Send("HEAD", "/d");
        Assert.Equal(200, head.Status);
        Assert.Empty(head.Body);
        Assert.Equal("10", head.Field("Content-Length"));                       // what GET would have sent
        ClientResult large = client.Send("GET", "/big");
        Assert.True(big.AsSpan().SequenceEqual(large.Body));
        ClientResult closing = client.Send("GET", "/e", "", 0x0080);           // HTTPASM_REQUEST_CLOSE
        Assert.Equal("GET /e  -", closing.Text);
        Assert.Equal("close", closing.Field("Connection"));
        Assert.Equal(-107, client.Send("GET", "/f").Result);                   // -ENOTCONN
    }

    /// <summary>
    /// (2026-12-18, the owner's "one address type everywhere": an IPv4 address and a port before) The cleartext client
    /// connects to an httpasm_address of either family: a server listening on ::1 alone is reached over IPv6, one on
    /// 127.0.0.1 over IPv4.
    /// </summary>
    [Fact]
    public void ConnectsToEitherFamily()
    {
        Platform.RequireLinuxX64();
        using var six = new TestServer(x => x.Respond(200, "six"), workers: 1, edit: PeerTests.OnlyIpv6Loopback);
        using (var client = new AsmClient(six.Port, ipv6: true))
        {
            Assert.Equal("six", client.Send("GET", "/").Text);
        }

        using var four = new TestServer(x => x.Respond(200, "four"), workers: 1);
        using var v4 = new AsmClient(four.Port);
        Assert.Equal("four", v4.Send("GET", "/").Text);
    }

    /// <summary>
    /// (2026-12-18) Both TCP clients refuse an address they cannot use, before any socket: none (-EINVAL), and a family
    /// other than AF_INET and AF_INET6 (-EAFNOSUPPORT) - none, AF_UNIX's 1, 3, and 11.
    /// </summary>
    [Fact]
    public unsafe void RefusesAnAddressItCannotUse()
    {
        Platform.RequireLinuxX64();
        int error = 0;
        Assert.Equal(0, Native.ClientConnect(null, 1000, &error));
        Assert.Equal(-22, error);
        foreach (ushort family in new ushort[] { 0, 1, 3, 11 })
        {
            var address = HttpAsmAddress.Loopback(9);
            address.Family = family;
            error = 0;
            Assert.Equal(0, Native.ClientConnect(&address, 1000, &error));
            Assert.Equal(-97, error);                                          // -EAFNOSUPPORT
        }

        using var config = new HttpsClientConfig(["http/1.1"]);
        error = 0;
        Assert.Equal(0, Native.ClientConnectTls(null, 1000, config.Pointer, null, &error));
        Assert.Equal(-22, error);
        var unknown = HttpAsmAddress.Loopback(9);
        unknown.Family = 3;
        error = 0;
        Assert.Equal(0, Native.ClientConnectTls(&unknown, 1000, config.Pointer, null, &error));
        Assert.Equal(-97, error);
    }

    /// <summary>
    /// What a canned server sends: an interim 100 is skipped for the final answer; a chunked body
    /// is decoded with its trailers kept apart; an HTTP/1.0 answer without a length ends at the
    /// close (and ends the connection); an obs-folded field is joined with a space, a framing field
    /// before it frames anything, and one among the trailers; and sizes that a server pads with blanks are read (M5's client, C5).
    /// </summary>
    [Fact]
    [Requirement("RFC9110-15.2-3#1", "RFC9112-7.1-4", "RFC9112-7.1.2-3#2", "RFC9112-5.2-6", "RFC9110-15.2-3#2", "RFC9110-10.1.1-11.3#1",
        "RFC9110-10.1.1-11.3#2", "RFC9112-7.1.2-3#1", "RFC9110-15-4", "RFC9110-15-6", "RFC9112-4-9#1")]
    public void ReadsEveryFraming()
    {
        Platform.RequireLinuxX64();
        string[] answers =
        [
            "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 199 Unknown Interim\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5;x=1\r\nhello\r\n6\r\n world\r\n0\r\nX-Sum: 42\r\n\r\n",
            "HTTP/1.1 200 OK\r\nX-Folded: a\r\n  b\r\nContent-Length: 0\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length:\r\n\t6\r\n\r\nfolded",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding:\r\n chunked\r\n\r\n5   \r\nhello\r\n1 \t\r\n!\r\n0   \r\nX-Sum: 4\r\n 2\r\n\r\n",
            "HTTP/1.1 299 \r\nContent-Length: 3\r\n\r\n299",
            "HTTP/1.1 600 Beyond\r\nContent-Length: 3\r\n\r\n600",
            "HTTP/1.1 099 Below\r\nContent-Length: 3\r\n\r\n099",
            "HTTP/1.1 200 Not\tOK at all, café\r\nContent-Length: 4\r\n\r\nsame",
            "HTTP/1.0 200 OK\r\n\r\nto the close",
        ];
        using var server = new CannedServer(answers, close: true);
        using var client = new AsmClient(server.Port);

        // Expect: 100-continue, yet the body goes at once (the client does not wait for the 100),
        // and every 1xx before the final answer, known or not, is passed over.
        Assert.Equal("ok", client.Send("POST", "/", "x", 0x0008).Text);        // HTTPASM_REQUEST_EXPECT_CONTINUE
        ClientResult chunked = client.Send("GET", "/");
        Assert.Equal("hello world", chunked.Text);
        Assert.Equal("42", Assert.Single(chunked.Trailers).Value);            // trailers kept, apart
        Assert.Null(chunked.Field("X-Sum"));
        Assert.Equal("a    b", client.Send("GET", "/").Field("X-Folded"));    // CR LF become SP SP (RFC 9112 5.2)
        Assert.Equal("folded", client.Send("GET", "/").Text);
        ClientResult padded = client.Send("GET", "/");
        Assert.Equal(("hello!", "4   2"), (padded.Text, Assert.Single(padded.Trailers).Value));  // (a trailer field over two lines, too)
        // Codes the client does not know are taken by their class (299: a 2xx), and invalid ones
        // (600, 099) as final answers framed like a 5xx's; the reason phrase changes nothing.
        ClientResult unknown = client.Send("GET", "/");
        Assert.Equal((299, "299"), (unknown.Status, unknown.Text));
        ClientResult beyond = client.Send("GET", "/");
        Assert.Equal((600, "600"), (beyond.Status, beyond.Text));
        ClientResult below = client.Send("GET", "/");
        Assert.Equal((99, "099"), (below.Status, below.Text));
        Assert.Equal("same", client.Send("GET", "/").Text);
        Assert.Equal("to the close", client.Send("GET", "/").Text);
        Assert.Equal(-107, client.Send("GET", "/").Result);
    }

    /// <summary>
    /// (M5's client, C5) A server that says how long it keeps an idle connection ("Keep-Alive: timeout=3") is believed, less a second: a request that comes sooner goes over it, one that comes
    /// later is not sent there and hears -ENOTCONN, as of a connection found closed, for the server's close may be on its way by then. The time runs from the last answer on; what the server
    /// said last counts, and an answer that says nothing takes nothing back. The five connections wait side by side.
    /// </summary>
    /// <returns>Once all are done.</returns>
    [Fact]
    public async Task LeavesAnIdleConnectionBeforeItsServerDoes()
    {
        Platform.RequireLinuxX64();
        await Task.WhenAll(
            Visit(["timeout=3, max=9", "timeout=3, max=8"], 2_050, goesOn: false),
            Visit(["timeout=2", ""], 1_050, goesOn: false),
            Visit(["timeout=60", "timeout=2"], 1_050, goesOn: false),
            Visit(["timeout=2", "timeout=60"], 1_050, goesOn: true),
            Visit(["timeout=4", null, "", null], 1_800, goesOn: true));

        // One request for each answer's Keep-Alive ("": none), and a last one after a pause; null: a pause between two answers.
        static Task Visit(string?[] said, int pauseMs, bool goesOn) => OwnThread.Run(() =>
        {
            string[] answers = [.. said.OfType<string>().Append("").Select((word, i) => $"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n{(word.Length == 0 ? "" : $"Keep-Alive: {word}\r\n")}\r\n{i}")];
            using var server = new CannedServer(answers, close: true);
            using var client = new AsmClient(server.Port);
            int answered = 0;
            foreach (string? word in said)
            {
                if (word is null)
                {
                    Pause.AtLeast(pauseMs);
                    continue;
                }

                ClientResult one = client.Send("GET", "/");
                Assert.Equal((0, $"{answered++}", Abi.HeadKeepAlive), (one.Result, one.Text, one.Flags & Abi.HeadKeepAlive));
            }

            if (said[^1] is not null)
            {
                Pause.AtLeast(pauseMs);
            }

            ClientResult last = client.Send("GET", "/");
            Assert.Equal(goesOn ? (0, $"{answered}") : (-107, ""), (last.Result, last.Text));
        });
    }

    /// <summary>
    /// (M5's client, C5) An answer behind which its server closes, by its Keep-Alive, is the connection's last: no request goes after it, and its flags say so. A timeout of one second is none, less the
    /// second that the client keeps clear of the server's close.
    /// </summary>
    /// <param name="said">What the server says.</param>
    [Theory]
    [InlineData("timeout=1")]
    [InlineData("timeout=0")]
    [InlineData("max=0")]
    [InlineData("timeout=60, max=0")]
    public void ClosesWhereItsServerSaysThatItWill(string said)
    {
        Platform.RequireLinuxX64();
        using var server = new CannedServer([$"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nKeep-Alive: {said}\r\n\r\nok", "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nno"], close: true);
        using var client = new AsmClient(server.Port);
        ClientResult only = client.Send("GET", "/");
        Assert.Equal((0, "ok", 0u), (only.Result, only.Text, only.Flags & Abi.HeadKeepAlive));
        Assert.Equal(-107, client.Send("GET", "/").Result);
    }

    /// <summary>
    /// (M5's client, C5) The interim answers before one final answer have a head's bound together, 64 KiB: that many pass, for each request on the connection anew, and with one octet more the
    /// call ends (HEAD_TOO_LARGE), its connection closed. A server that sent nothing else had held the call for as long as it liked, since the connect's timeout bounds a wait for octets alone.
    /// </summary>
    [Fact]
    public void BoundsInterimAnswersTogether()
    {
        Platform.RequireLinuxX64();
        const string final = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nfinal";
        string whole = Encoding.Latin1.GetString(UpstreamPathTests.Interim(65_536, 8)), past = Encoding.Latin1.GetString(UpstreamPathTests.Interim(65_537, 3));
        using var server = new CannedServer([whole + final, whole + final, past + final], close: true);
        using var client = new AsmClient(server.Port);
        Assert.Equal("final", client.Send("GET", "/").Text);
        Assert.Equal("final", client.Send("GET", "/").Text);
        Assert.Equal(ErrorRule.Of(ParseError.HeadTooLarge), client.Send("GET", "/").Result);
        Assert.Equal(-107, client.Send("GET", "/").Result);
    }

    /// <summary>
    /// (M5's client, C5) The connect's bound holds for every later wait until the client is given another: none, and an answer that comes after twice the connect's time is read; 100 ms, and the
    /// same answer comes too late (-ETIMEDOUT), the connection closed. Under a deadline of the whole send (httpasm_client_limit) the nearer of the two counts, there too.
    /// </summary>
    /// <param name="total">A deadline of the whole send, far away, or 0 for none: the waits are the socket's own then, and polls otherwise.</param>
    [Theory]
    [InlineData(0u)]
    [InlineData(20_000u)]
    public unsafe void WaitsAsLongAsItIsTold(uint total)
    {
        Platform.RequireLinuxX64();
        const string late = CannedServer.Pause + "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nlate";
        using var server = new CannedServer([late, late], close: false, pauseMs: 400);
        using var client = new AsmClient(server.Port, timeoutMs: 200);
        client.Limit(0, total);
        Assert.Equal(0, client.Timeout(0));
        Assert.Equal("late", client.Send("GET", "/").Text);
        Assert.Equal(0, client.Timeout(100));
        Assert.Equal(-110, client.Send("GET", "/").Result);
        Assert.Equal(-107, client.Timeout(0));
        Assert.Equal(-22, Native.ClientTimeout(0, 0));
    }

    /// <summary>
    /// (M5's client, C5) The bound is the sends' too: a server that reads nothing for seven times the connect's time has all of a request larger than the sockets hold once the client has none. (Not for twice
    /// that time: a send whose bound passes still returns what the socket had taken, and goes on, so the first two or three of them end well.)
    /// </summary>
    [Fact]
    public void SendsAsLongAsItIsTold()
    {
        Platform.RequireLinuxX64();
        const int octets = 32 << 20;
        using var origin = new RawUpstream((socket, _) =>
        {
            Pause.AtLeast(1500);
            (string _, List<byte> rest) = RawUpstream.ReadHead(socket);
            byte[] buffer = new byte[1 << 20];
            for (int came = rest.Count; came < octets;)
            {
                int read = socket.Receive(buffer);
                if (read == 0)
                {
                    return;                                                 // the client gave up
                }

                came += read;
            }

            socket.Send("HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nall"u8);
        });
        using var client = new AsmClient(origin.Port, timeoutMs: 200);
        Assert.Equal(0, client.Timeout(0));
        ClientResult sent = client.Send("POST", "/", new byte[octets]);
        Assert.Equal((0, "all"), (sent.Result, sent.Text));
    }

    /// <summary>
    /// A chunked answer's trailers take the client's field records the head left
    /// (HTTPASM_CLIENT_FIELDS, 256): after a head of one field, 255 trailer fields are read whole
    /// and 256 are refused with TOO_MANY_FIELDS. A malformed trailer line is refused with its own
    /// rule - each answered -(HTTPASM_ERROR_RULE + the rule), apart from every errno: a bare CR
    /// in a value (FIELD_VALUE, 12) was -12 until M3 step 7d, ENOMEM's number too. The client
    /// returned a parser's status there (-431, -400) until 2026-11-27, against its contract:
    /// tests/fuzz/client's 10-minute campaign found its oracle allowing the trailers only the
    /// head's 128 records, and the oracle also took any result below -37 for I/O.
    /// </summary>
    /// <param name="trailers">How many trailer fields the answer carries.</param>
    /// <param name="extra">A last trailer line, or empty.</param>
    /// <param name="result">0, or the -(HTTPASM_ERROR_RULE + HTTPASM_ERROR_*) expected.</param>
    [Theory]
    [InlineData(255, "", 0)]
    [InlineData(256, "", -(ErrorRule.Base + (int)ParseError.TooManyFields))]
    [InlineData(1, "Bad Name: x\r\n", -(ErrorRule.Base + (int)ParseError.WhitespaceBeforeColon))]
    [InlineData(0, " X-Folded: a\r\n", -(ErrorRule.Base + (int)ParseError.ObsFold))]   // (behind a field's line it is joined: ReadsEveryFraming)
    [InlineData(1, "X-Bare: a\n", -(ErrorRule.Base + (int)ParseError.BareLf))]
    [InlineData(1, "X-Cr: a\rb\r\n", -(ErrorRule.Base + (int)ParseError.FieldValue))]   // once -12: ENOMEM's number too
    public void BoundsTrailersByTheClientsRecords(int trailers, string extra, int result)
    {
        Platform.RequireLinuxX64();
        string answer = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n"
            + string.Concat(Enumerable.Range(0, trailers).Select(i => $"X-T{i}: {i}\r\n")) + extra + "\r\n";
        using var server = new CannedServer([answer], close: true);
        using var client = new AsmClient(server.Port);
        ClientResult r = client.Send("GET", "/");
        Assert.Equal(result, r.Result);
        if (result == 0)
        {
            Assert.Equal("ok", r.Text);
            Assert.Equal(trailers, r.Trailers.Count);
            Assert.Equal("254", r.Trailers[^1].Value);
        }
    }

    /// <summary>
    /// Failures close the connection: an invalid status-line, a server that closes in the middle
    /// of a body (incomplete: RFC9112-6.3-2.6, reported as a failure, never as a response that
    /// looks complete), a server that never answers (the timeout), and a 101 (Switching
    /// Protocols) to a request that asked for no upgrade. A 101 is no interim answer to skip:
    /// after it the connection speaks another protocol (RFC 9110 15.2.2), one a server must not
    /// switch to unasked (RFC9110-7.8-5#3), so the octets after it are not this client's to read
    /// as HTTP/1.1 (STATUS's rule code, -(HTTPASM_ERROR_RULE + 25)). The fuzzer's oracle once skipped it as an
    /// interim answer, and CI's fuzzing caught the difference (2026-11-26, the seed
    /// tests/fuzz/seeds/client/switching-protocols). A Content-Length of 5.7 GB followed by five
    /// octets and the close is that close in a body: the client grows its input as octets
    /// arrive, and never asks for the named size up front (it did: tests/fuzz/client's CI run
    /// of 2026-11-26 reported "malloc(5777777824)"; the seed huge-content-length keeps the
    /// fuzzer's memory limit on it). A chunk-size that is no hexadecimal number is the chunked
    /// coding's rule broken (CHUNK's code, -(HTTPASM_ERROR_RULE + 26): no case judged the code
    /// until the rule codes' mutations found its conversion untested). And a server that stalls
    /// inside each framing - a length, a chunk, the trailers, a body delimited by the close -
    /// fails it with the timeout.
    /// </summary>
    /// <param name="answer">The canned server's answer.</param>
    /// <param name="close">Whether it closes after it.</param>
    /// <param name="result">The result expected.</param>
    [Theory]
    [InlineData("HTTP/1.1 2000 OK\r\n\r\n", true, -400)]
    [InlineData("HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nshort", true, -104)]
    [InlineData("", false, -110)]
    [InlineData("HTTP/1.1 101 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", true, -(ErrorRule.Base + (int)ParseError.Status))]
    [InlineData("HTTP/1.1 200 OK\r\nContent-Length: 5777777777\r\n\r\nhello", true, -104)]
    [InlineData("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\nok\r\n0\r\n\r\n", true, -(ErrorRule.Base + (int)ParseError.Chunk))]
    [InlineData("HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nshort", false, -110)]
    [InlineData("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhel", false, -110)]
    [InlineData("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX-T: 1\r\n", false, -110)]
    [InlineData("HTTP/1.0 200 OK\r\n\r\nto the close, which never comes", false, -110)]
    [Requirement("RFC9112-6.3-2.6", "RFC9112-6.3-2.5#4", "RFC9112-8-2", "RFC9110-7.8-5#3")]
    public void ClosesOnFailures(string answer, bool close, int result)
    {
        Platform.RequireLinuxX64();
        using var server = new CannedServer([answer], close);
        using var client = new AsmClient(server.Port, timeoutMs: 500);

        int got = client.Send("GET", "/").Result;

        Assert.True(got == result || (result == -400 && got < 0), $"expected {result}, got {got}");
        Assert.Equal(-107, client.Send("GET", "/").Result);
    }

    /// <summary>
    /// A Content-Length is the server's word, not its octets: the client's input grows only once
    /// the octets that arrived fill it (to twice its size at most), never because the named end
    /// lies past it. A head naming 2^62 octets, then 64 octets sent one at a time 5 ms apart
    /// (each its own segment, so each its own read), then the close: the client must answer
    /// -ECONNRESET (closed before the body's end), never -ENOMEM. Until 2026-12-02 the input
    /// doubled on every read while the named end lay past it, full or not: 34 one-octet reads
    /// asked realloc for 2^48 octets, past any machine's address space (and fewer past its memory
    /// under the kernel's overcommit heuristic), so the answer was -ENOMEM - and before that the
    /// client held a reservation of up to 2^47 octets for a few dozen that came.
    /// tests/fuzz/client_tls found it as "malloc(2147483648)" after about twenty one-octet TLS
    /// records (CI run 46750084387; the seed huge-content-length-records keeps the fuzzer's
    /// memory limit on it). A piece that lands with the next only costs this test a read, and
    /// 64 leave room for 30 such: the old code fails it whatever the timing.
    /// </summary>
    [Fact]
    [Requirement("RFC9112-6.3-2.6")]
    public void GrowsItsInputOnlyAsOctetsArrive()
    {
        Platform.RequireLinuxX64();
        string answer = "HTTP/1.1 200 OK\r\nContent-Length: 4611686018427387904\r\n\r\n"
            + string.Concat(Enumerable.Repeat("x" + CannedServer.Pause, 64));
        using var server = new CannedServer([answer], close: true, pauseMs: 5);
        using var client = new AsmClient(server.Port, timeoutMs: 2000);

        Assert.Equal(-104, client.Send("GET", "/").Result);          // -ECONNRESET, not -ENOMEM (-12)
        Assert.Equal(-107, client.Send("GET", "/").Result);
    }

    /// <summary>
    /// Octets no request asked for are never taken for a response: with one request outstanding
    /// at a time, nothing the server sends outside a response answers anything. Octets right
    /// after a response close the connection once that response is returned (they are
    /// discarded); octets that come while the client is idle fail the next send with -EPROTO,
    /// before it is sent; and an idle connection the server closed, or reset, fails it with -ENOTCONN,
    /// also before it is sent (so it may be retried elsewhere). The connection is closed after
    /// each (-ENOTCONN).
    /// </summary>
    /// <param name="answer">The canned answer to the first request.</param>
    /// <param name="later">Sent 200 ms after it ("": nothing; null: the server closes instead).</param>
    /// <param name="second">The second send's result.</param>
    [Theory]
    [InlineData("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nokHTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nbad", "", -107)]
    [InlineData("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nbad", -71)]
    [InlineData("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", null, -107)]
    [Requirement("RFC9112-9.2-3#1", "RFC9112-9.2-3#2", "RFC9112-6.3-8#1", "RFC9112-6.3-8#2")]
    public void NeverTakesUnsolicitedOctetsForAResponse(string answer, string? later, int second)
    {
        Platform.RequireLinuxX64();
        using var server = new CannedServer([answer], close: later is null, after: later);
        using var client = new AsmClient(server.Port, timeoutMs: 2000);

        ClientResult first = client.Send("GET", "/");
        Assert.Equal((0, 200, "ok"), (first.Result, first.Status, first.Text));
        Assert.True(server.Settled.Wait(5000, TestContext.Current.CancellationToken), "the canned server did not finish");
        Pause.AtLeast(50);                                           // loopback delivery: what came has arrived

        Assert.Equal(second, client.Send("GET", "/").Result);
        Assert.Equal(-107, client.Send("GET", "/").Result);
    }

    /// <summary>
    /// Kestrel (ASP.NET Core) as the server: a fixed-length answer, a chunked one written in
    /// pieces (its length unknown to Kestrel), and an echoed POST body, on one connection.
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task TalksToKestrel()
    {
        Platform.RequireLinuxX64();
        var ct = TestContext.Current.CancellationToken;
        var builder = WebApplication.CreateSlimBuilder();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Logging.ClearProviders();
        await using var app = builder.Build();
        app.MapGet("/fixed", () => "fixed answer");
        app.MapGet("/chunked", async (HttpContext context) =>
        {
            for (int i = 0; i < 5; i++)
            {
                await context.Response.WriteAsync(FormattableString.Invariant($"part{i};"), context.RequestAborted);
                await context.Response.Body.FlushAsync(context.RequestAborted);
            }
        });
        app.MapPost("/echo", async (HttpContext context) =>
        {
            using var reader = new StreamReader(context.Request.Body);
            await context.Response.WriteAsync("echo:" + await reader.ReadToEndAsync(context.RequestAborted), context.RequestAborted);
        });
        await app.StartAsync(ct);
        int port = new Uri(app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.First()).Port;

        using var client = new AsmClient(port);
        Assert.Equal("fixed answer", client.Send("GET", "/fixed").Text);
        ClientResult chunked = client.Send("GET", "/chunked");
        Assert.Equal("part0;part1;part2;part3;part4;", chunked.Text);
        Assert.NotEqual(0u, chunked.Flags & 0x0002);                            // HTTPASM_RESPONSE_HEAD_CHUNKED
        Assert.Equal("echo:hello kestrel", client.Send("POST", "/echo", "hello kestrel").Text);

        await app.StopAsync(ct);
    }

    /// <summary>
    /// Answers that arrive in pieces are read across reads, whatever the framing: a body
    /// delimited by the close, a chunk's data split between two reads (the second read is all
    /// data, no framing), and a trailer section that comes after a pause. And a chunked body of
    /// 300 KB with a trailer, longer than the client's first input buffer (16 KiB): the input
    /// grows while the length is unknown, and the head's and the trailers' pointers follow it
    /// when it moves.
    /// </summary>
    [Fact]
    [Requirement("RFC9112-7.1-4", "RFC9112-7.1.2-3#2")]
    public void ReadsAnswersThatArriveInPieces()
    {
        Platform.RequireLinuxX64();
        string big = string.Concat(Enumerable.Range(0, 300).Select(i => new string((char)('a' + i % 26), 1000)));
        string[] answers =
        [
            $"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n10\r\n01234567{CannedServer.Pause}89abcdef\r\n0\r\n\r\n",
            $"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n{CannedServer.Pause}X-Late: 1\r\n\r\n",
            $"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{big.Length:x}\r\n{big}\r\n0\r\nX-Sum: 300\r\n\r\n",
            $"HTTP/1.0 200 OK\r\nX-Kept: yes\r\n\r\nfirst{CannedServer.Pause} second",
        ];
        using var server = new CannedServer(answers, close: true);
        using var client = new AsmClient(server.Port);

        Assert.Equal("0123456789abcdef", client.Send("GET", "/").Text);
        ClientResult late = client.Send("GET", "/");
        Assert.Equal(("hello", "1"), (late.Text, Assert.Single(late.Trailers).Value));
        ClientResult large = client.Send("GET", "/");
        Assert.Equal(big, large.Text);
        Assert.Equal("300", Assert.Single(large.Trailers).Value);
        Assert.Equal("chunked", large.Field("Transfer-Encoding"));             // the head, re-parsed after the move
        ClientResult closing = client.Send("GET", "/");
        Assert.Equal(("first second", "yes"), (closing.Text, closing.Field("X-Kept")));
        Assert.Equal(-107, client.Send("GET", "/").Result);
    }

    /// <summary>
    /// A 2xx to CONNECT makes the connection a tunnel (RFC 9110 9.3.6): the answer is returned
    /// with no body, its Content-Length ignored (RFC9110-9.3.6-12#2: what follows is the
    /// tunnel's), and the connection is no longer the client's to use for HTTP (-ENOTCONN),
    /// whether the tunnel's first octets came with the head or not yet. Without them the client
    /// used to keep the connection as an idle HTTP/1.1 one (the head also says NO_BODY, which it
    /// checked first), and the next request went into the tunnel.
    /// </summary>
    /// <param name="answer">The canned answer: the head, with or without tunnel octets after it.</param>
    [Theory]
    [InlineData("HTTP/1.1 200 Connection Established\r\nContent-Length: 5\r\n\r\ntunnel octets")]
    [InlineData("HTTP/1.1 200 Connection Established\r\n\r\n")]
    [Requirement("RFC9110-9.3.6-12#2", "RFC9112-6.3-2.2")]
    public void HandsOverATunnel(string answer)
    {
        Platform.RequireLinuxX64();
        using var server = new CannedServer([answer], close: false);
        using var client = new AsmClient(server.Port);

        ClientResult tunnel = client.Send("CONNECT", "example.com:443");

        Assert.Equal((0, 200, ""), (tunnel.Result, tunnel.Status, tunnel.Text));
        Assert.Equal(-107, client.Send("GET", "/").Result);
    }

    /// <summary>
    /// A client that asked to close (HTTPASM_REQUEST_CLOSE) closes after the answer even when
    /// the server's answer would keep the connection (RFC9112-9.6-5#2: it sends no further
    /// request on it).
    /// </summary>
    [Fact]
    [Requirement("RFC9112-9.6-5#2")]
    public void ClosesAfterAskingToEvenWhenTheServerWouldKeepIt()
    {
        Platform.RequireLinuxX64();
        using var server = new CannedServer(["HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"], close: false);
        using var client = new AsmClient(server.Port);

        Assert.Equal("ok", client.Send("GET", "/", "", 0x0080).Text);          // HTTPASM_REQUEST_CLOSE
        Assert.Equal(-107, client.Send("GET", "/").Result);
    }

    /// <summary>
    /// A request the writer refuses (a method with a space) is -HTTPASM_ERROR_METHOD with
    /// nothing sent, and the connection stays usable; a head larger than the client's first
    /// output buffer (4 KiB; fields of 8 KB here) is written whole, the buffer grown.
    /// </summary>
    [Fact]
    public void RefusesWhatItCannotWriteAndGrowsForWhatItCan()
    {
        Platform.RequireLinuxX64();
        using var server = new TestServer(x => x.Respond(200, x.Fields.Count.ToString(System.Globalization.CultureInfo.InvariantCulture)));
        using var client = new AsmClient(server.Port);

        Assert.Equal(ErrorRule.Of(ParseError.Method), client.Send("G T", "/").Result);
        (string, string)[] fields = [.. Enumerable.Range(0, 8).Select(i => ($"X-Large-{i}", new string('v', 1000)))];
        Assert.Equal("9", client.Send("GET", "/", "", 0, fields).Text);         // Host and the eight
    }

    /// <summary>
    /// A request larger than the socket takes at once is sent across several sendmsg calls:
    /// a head of one field, 4 MiB more than the client's send buffer can ever hold (tcp_wmem's
    /// maximum: 8 MiB with Linux's default 4 MiB), to a server reading at most 16 KiB every 20 ms
    /// for its first 3 s, with a 2 s timeout, so the first call times out having sent part of the
    /// head and the next one goes on from there; the server then reads the rest at full speed and
    /// answers. A server that reads nothing fails the send with -ETIMEDOUT once the timeout passes
    /// with nothing sent.
    /// </summary>
    /// <remarks>
    /// The first call is cut short by arithmetic, not by luck: to take the whole head it must
    /// hand the kernel all of it, which needs the server to have read the head less the send
    /// buffer (at most tcp_wmem's maximum) and the receive buffer (the listener's 64 KiB, doubled
    /// by the kernel: accepted sockets inherit it) - 3.9 MiB at least - while in 2 s the slow
    /// reader takes at most 100 reads of 16 KiB, 1.6 MiB. Until 2026-12-02 the slow phase was the
    /// first 7 MiB read at up to 64 KiB a read, which drains 3.9 MiB in 1.2 s: the first call
    /// timed out only while the send buffer's autotuning lagged, and CI run 46802811919's coverage
    /// gate saw a run where it had not (client.asm's .partial_head never ran). The listener's
    /// buffer is held small because loopback otherwise autotunes both ends' buffers to megabytes,
    /// enough to take most of the head with the server reading nothing. The timeout was 500 ms
    /// over a 4 MiB slow phase until 2026-12-01: twice, under the coverage gate's six instrumented
    /// processes, the slow reader's thread stalled a whole timeout with the socket's buffers
    /// full, the call moved nothing, and the huge request failed with -ETIMEDOUT - the client
    /// right, the test's margin too thin. A stall must last 2 s to do that.
    /// </remarks>
    /// <returns>A task.</returns>
    [Fact]
    public async Task SendsWhatTheSocketTakesAndTimesOutOnWhatItWillNot()
    {
        Platform.RequireLinuxX64();
        // tcp_wmem's third value: the most the client's send buffer autotunes to (a socket that
        // never set SO_SNDBUF); the head is 4 MiB more, so no send buffer takes it whole
        long sendMax = long.Parse(File.ReadAllText("/proc/sys/net/ipv4/tcp_wmem").Split((char[])['\t', ' ', '\n'],
            StringSplitOptions.RemoveEmptyEntries)[2], System.Globalization.CultureInfo.InvariantCulture);
        int hugeLength = checked((int)(sendMax + (4 << 20)));
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Server.ReceiveBufferSize = 64 << 10;
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        long headLength = 0;
        using var stalledDone = new ManualResetEventSlim();        // the silent connection's end
        Task serving = Task.Factory.StartNew(() =>
        {
            using Socket slow = listener.AcceptSocket();
            var since = System.Diagnostics.Stopwatch.StartNew();   // the slow phase's clock
            byte[] buffer = new byte[256 << 10];
            var tail = new List<byte>();
            while (true)
            {
                // the slow phase: 16 KiB a read for the first 3 s (past the client's 2 s timeout,
                // which must find its first call unfinished), then whatever has arrived
                bool slowly = since.ElapsedMilliseconds < 3000;
                int n = slow.Receive(buffer, 0, slowly ? 16 << 10 : buffer.Length, SocketFlags.None);
                if (n == 0)
                {
                    return;
                }

                Interlocked.Add(ref headLength, n);                     // read by the test's thread
                tail.AddRange(buffer.AsSpan(0, n).ToArray());
                if (tail.Count > 4)
                {
                    tail.RemoveRange(0, tail.Count - 4);
                }

                if (tail.SequenceEqual("\r\n\r\n"u8.ToArray()))
                {
                    slow.Send("HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nsent"u8);
                    using Socket silent = listener.AcceptSocket();     // the second client: never read
                    stalledDone.Wait(TimeSpan.FromSeconds(10));        // open until its send has failed
                    return;
                }

                // Slowly for the first 3 s (at most 16 KiB per 20 ms: the first send call times out
                // at 2 s with part of the head sent), then at full speed, so what the buffers hold
                // at the end drains well within the client's receive timeout.
                if (slowly)
                {
                    Pause.AtLeast(20);
                }
            }
        }, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);

        using (var client = new AsmClient(port, timeoutMs: 2000))
        {
            ClientResult huge = client.Send("GET", "/", "", 0, ("X-Huge", new string('h', hugeLength)));
            Assert.Equal((0, "sent"), (huge.Result, huge.Text));
            Assert.True(Interlocked.Read(ref headLength) > hugeLength);
        }

        using (var stalled = new AsmClient(port, timeoutMs: 300))
        {
            Assert.Equal(-110, stalled.Send("POST", "/", new byte[64 << 20]).Result);   // -ETIMEDOUT
        }

        stalledDone.Set();
        listener.Stop();
        await serving.WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken);
    }

    /// <summary>
    /// httpasm_client_limit's octets (M3 step 7d): a response within the bound is read as ever; one past it fails
    /// with -EMSGSIZE and closes the connection, whatever its framing - a Content-Length past it at its head, before
    /// any body is waited for (the server held the connection open: the answer comes at once all the same); a chunked
    /// body and a close-delimited one when their octets pass it. A bound of 0 is none.
    /// </summary>
    [Fact]
    public void BoundsAResponseInOctets()
    {
        Platform.RequireLinuxX64();
        string body = new('x', 5000);
        (string Answer, nuint Bound, int Expected)[] cases =
        [
            ($"HTTP/1.1 200 OK\r\nContent-Length: 5000\r\n\r\n{body}", 8000, 0),
            ($"HTTP/1.1 200 OK\r\nContent-Length: 5000\r\n\r\n{body}", 0, 0),
            ($"HTTP/1.1 200 OK\r\nContent-Length: 5000\r\n\r\n{body}", 1000, -90),
            ($"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1388\r\n{body}\r\n0\r\n\r\n", 8000, 0),
            ($"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1388\r\n{body}\r\n0\r\n\r\n", 3000, -90),
            ($"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{body}", 8000, 0),
            ($"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{body}", 3000, -90),
            ("HTTP/1.1 200 OK\r\nContent-Length: 1000000000000\r\n\r\nx", 1 << 20, -90),
        ];
        foreach ((string answer, nuint bound, int expected) in cases)
        {
            using var server = new CannedServer([answer], close: expected == 0);
            using var client = new AsmClient(server.Port, timeoutMs: 5000);
            client.Limit(bound, 0);
            long start = Environment.TickCount64;
            ClientResult r = client.Send("GET", "/");
            Assert.True(r.Result == expected, $"bound {bound}: {r.Result} for {answer[..40]}");
            Assert.True(Environment.TickCount64 - start < 3000, "a bound that waited for the octets it refuses");
            if (expected == 0)
            {
                Assert.Equal(body, r.Text);
            }
            else
            {
                Assert.Equal(-107, client.Send("GET", "/").Result);              // -ENOTCONN: closed
            }
        }
    }

    /// <summary>
    /// httpasm_client_limit's time (M3 step 7d): a server dripping its body one octet every 50 ms - each wait far
    /// inside the connect's timeout - is cut off by the send's total (-ETIMEDOUT at about 300 ms, the connection
    /// closed); a server that never reads a 64 MiB upload is cut off the same way while the client waits to write
    /// (the deadline's poll for room); and a silent server still meets the connect's own timeout first when it is
    /// nearer than the total - or the total alone, for a client connected with no timeout of its own (0). A total of 0
    /// is none.
    /// </summary>
    /// <returns>A task.</returns>
    [Fact]
    public async Task BoundsASendInTime()
    {
        Platform.RequireLinuxX64();
        string drip = "HTTP/1.1 200 OK\r\nContent-Length: 200\r\n\r\n" + string.Join(CannedServer.Pause, Enumerable.Repeat("d", 200));
        using (var server = new CannedServer([drip], close: true, pauseMs: 50))
        using (var client = new AsmClient(server.Port, timeoutMs: 5000))
        {
            client.Limit(0, 300);
            long start = Environment.TickCount64;
            Assert.Equal(-110, client.Send("GET", "/").Result);
            long took = Environment.TickCount64 - start;
            Assert.True(took >= 250 && took < 3000, $"took {took} ms");
            Assert.Equal(-107, client.Send("GET", "/").Result);
        }

        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var done = new ManualResetEventSlim();
        Task deaf = Task.Factory.StartNew(() =>
        {
            using Socket s = listener.AcceptSocket();                            // accepted, never read
            done.Wait(TimeSpan.FromSeconds(20));
        }, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
        try
        {
            using var client = new AsmClient(((IPEndPoint)listener.LocalEndpoint).Port, timeoutMs: 10000);
            client.Limit(0, 400);
            long start = Environment.TickCount64;
            Assert.Equal(-110, client.Send("POST", "/", new byte[64 << 20]).Result);
            long took = Environment.TickCount64 - start;
            Assert.True(took >= 350 && took < 5000, $"took {took} ms");
        }
        finally
        {
            done.Set();
            listener.Stop();
            await deaf.WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken);
        }

        using (var silent = new CannedServer([CannedServer.Pause + "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"], close: true, pauseMs: 3000))
        using (var client = new AsmClient(silent.Port, timeoutMs: 300))
        {
            client.Limit(0, 20000);
            long start = Environment.TickCount64;
            Assert.Equal(-110, client.Send("GET", "/").Result);
            long took = Environment.TickCount64 - start;
            Assert.True(took >= 250 && took < 2500, $"took {took} ms: the wait's own timeout, not the total");
        }

        using (var silent = new CannedServer([CannedServer.Pause + "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"], close: true, pauseMs: 3000))
        using (var client = new AsmClient(silent.Port, timeoutMs: 0))
        {
            client.Limit(0, 300);
            long start = Environment.TickCount64;
            Assert.Equal(-110, client.Send("GET", "/").Result);
            long took = Environment.TickCount64 - start;
            Assert.True(took >= 250 && took < 2500, $"took {took} ms: no timeout of the connect's, the total alone");
        }
    }
}
