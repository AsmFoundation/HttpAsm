using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// One message of an exchange that authenticates a connection, or any other request a test posts beside it: what goes into httpasm_request, and
/// which of the posts carries it.
/// </summary>
/// <param name="Authorization">Its Authorization value, or null: none.</param>
/// <param name="Connection">httpasm_request.connection: the pinned connection it names, or 0.</param>
/// <param name="Mode">How it is posted, and its body handed over.</param>
internal sealed record PinMessage(string? Authorization = null, ulong Connection = 0, UpstreamExpectTests.Mode Mode = UpstreamExpectTests.Mode.Copied)
{
    /// <summary>The request's HTTPASM_REQUEST_* flags: it may pin its connection, unless a test says otherwise.</summary>
    public uint Flags { get; init; } = Abi.RequestPin;

    /// <summary>The method; null: GET without a body, POST with one.</summary>
    public string? Method { get; init; }

    /// <summary>The target.</summary>
    public string Target { get; init; } = "/";

    /// <summary>The body, or null. An upload has one.</summary>
    public byte[]? Body { get; init; }

    /// <summary>The field that carries <see cref="Authorization"/>.</summary>
    public string Field { get; init; } = "Authorization";

    /// <summary>Runs on the worker inside done() or head(), once the answer is recorded: a test's hold on that moment.</summary>
    public Action<StreamCall>? OnAnswer { get; init; }

    /// <summary>Runs on the worker inside the last callback of all: done(), a head() that has the whole answer or a failure, or a streamed body's last on_body.</summary>
    public Action<StreamCall>? OnEnd { get; init; }

    /// <summary>A streamed answer's body is read by the caller; false: it is pushed.</summary>
    public bool Pull { get; init; } = true;
}

/// <summary>(M5's client, C5) What the streamed posts' engine has for pinned connections.</summary>
internal sealed unsafe partial class StreamEngine
{
    /// <summary>Posts a message, its body in whichever way it says. An upload's pieces are not sent: <see cref="Message"/> does that.</summary>
    /// <param name="server">The server: this engine's, or 0 for a NULL.</param>
    /// <param name="upstream">The upstream.</param>
    /// <param name="message">It.</param>
    /// <param name="call">The call, kept by the engine; released already where the post was refused.</param>
    /// <returns>The post's result.</returns>
    public int TryMessage(nint server, nint upstream, PinMessage message, out StreamCall call)
    {
        call = new StreamCall(this, message.Pull)
        {
            OnAnswer = message.OnEnd is null ? message.OnAnswer : answered =>
            {
                message.OnAnswer?.Invoke(answered);
                if (answered.Stream == 0)
                {
                    message.OnEnd(answered);
                }
            },
            OnFinal = message.OnEnd,
        };
        byte[] body = message.Body ?? [];
        string method = message.Method ?? (message.Body is null ? "GET" : "POST");
        const string authority = "post.test";
        using var fields = new NativeFields(message.Authorization is null ? [] : [(message.Field, message.Authorization)]);
        byte[] text = Encoding.Latin1.GetBytes(method + message.Target + authority);
        nint stream = 0;
        int result;
        fixed (byte* t = text)
        fixed (byte* b = body)
        {
            var request = new HttpRequest
            {
                Method = t, MethodLength = (uint)method.Length,
                Target = t + method.Length, TargetLength = (uint)message.Target.Length,
                Authority = t + method.Length + message.Target.Length, AuthorityLength = (uint)authority.Length,
                Fields = fields.Pointer, FieldCount = fields.Count, Flags = message.Flags, Connection = message.Connection,
            };
            byte* lent = body.Length > 0 && message.Mode is UpstreamExpectTests.Mode.Borrowed or UpstreamExpectTests.Mode.Lent ? call.Own(body) : null;
            nuint length = (nuint)body.Length;
            nint head = StreamCall.HeadCallback, each = StreamCall.BodyCallback;
            uint pull = message.Pull ? StreamAbi.Pull : 0;
            result = message.Mode switch
            {
                UpstreamExpectTests.Mode.Copied => Native.UpstreamPost(server, upstream, &request, b, length, head, call.Context),
                UpstreamExpectTests.Mode.Borrowed => Native.UpstreamPostBorrowed(server, upstream, &request, lent, length, head, call.Context),
                UpstreamExpectTests.Mode.Streamed =>
                    Native.UpstreamPostStreamed(server, upstream, &request, b, length, pull, head, each, call.Context),
                UpstreamExpectTests.Mode.Lent =>
                    Native.UpstreamPostStreamed(server, upstream, &request, lent, length, pull | StreamAbi.Lent, head, each, call.Context),
                _ => Native.UpstreamPostUpload(server, upstream, &request, message.Mode == UpstreamExpectTests.Mode.Upload ? length : UploadAbi.LengthUnknown,
                    pull, head, each, StreamCall.SentCallback, call.Context, &stream),
            };
        }

        call.Upload = stream;
        if (result != 0)
        {
            Forget(call);
        }

        return result;
    }

    /// <summary>Posts a message; an upload's body follows at once in three pieces, as far as the upload lives.</summary>
    /// <param name="upstream">The upstream.</param>
    /// <param name="message">It.</param>
    /// <returns>The call (the engine releases it).</returns>
    /// <exception cref="InvalidOperationException">The post was refused.</exception>
    public StreamCall Message(nint upstream, PinMessage message)
    {
        int result = TryMessage(Server, upstream, message, out StreamCall call);
        if (result != 0)
        {
            throw new InvalidOperationException($"the post was refused: {result}");
        }

        if (call.Upload != 0)
        {
            byte[] body = message.Body!;
            int third = body.Length / 3;
            try
            {
                Assert.Equal(0, call.Send(body.AsSpan(0, third)));
                Assert.Equal(0, call.Send(body.AsSpan(third, third)));
                Assert.Equal(0, call.Send(body.AsSpan(2 * third), last: true));
            }
            catch (InvalidOperationException)
            {
                // Its request ended already: it named a connection that is gone. Nothing takes the rest.
            }
        }

        return call;
    }

    /// <summary>httpasm_upstream_unpin on this engine's server.</summary>
    /// <param name="connection">The number.</param>
    /// <returns>Its result.</returns>
    public int Unpin(ulong connection) => Native.UpstreamUnpin(Server, connection);

    /// <summary>httpasm_upstream_unpin_close on this engine's server.</summary>
    /// <param name="connection">The number.</param>
    /// <returns>Its result.</returns>
    public int UnpinClose(ulong connection) => Native.UpstreamUnpinClose(Server, connection);

    /// <summary>Runs an action on the worker, between two of its turns' posts: a request to a port that refuses it, whose done() runs it.</summary>
    /// <param name="act">The action: it may hold the worker for a while.</param>
    /// <param name="nowhere">An upstream on a closed port, FAIL_FAST.</param>
    /// <returns>The call: done once its head() ran.</returns>
    public StreamCall OnWorker(nint nowhere, Action act) =>
        Message(nowhere, new PinMessage { Flags = 0, OnAnswer = _ => act() });
}

/// <summary>(M5's client, C5) What a streamed post's record has for pinned connections.</summary>
internal sealed unsafe partial class StreamCall
{
    /// <summary>The answer's httpasm_response_head.connection: the number of the connection it pinned, 0 for none.</summary>
    public ulong Connection { get; private set; }

    /// <summary>What httpasm_upstream_end_point wrote inside the callback: empty where it said 0.</summary>
    public byte[] EndPoint { get; private set; } = [];

    /// <summary>The answer's field lines, "Name: value".</summary>
    public List<string> Lines { get; } = [];

    /// <summary>Runs on the worker inside done() or head(), once the answer is recorded.</summary>
    public Action<StreamCall>? OnAnswer { get; init; }

    /// <summary>Waits for the answer to its last octet: a streamed body is read to its end, or comes there by itself.</summary>
    /// <returns>This.</returns>
    public StreamCall Finish()
    {
        WaitHead();
        Assert.Empty(Failures);
        if (Stream != 0)
        {
            Assert.Equal(1, Pull ? ReadToEnd(1 << 16) : WaitEnd());
        }

        return this;
    }

    /// <summary>Its error and its answer's status, once <see cref="Finish"/> or <see cref="WaitHead"/> returned: what most tests compare.</summary>
    public (int Error, int Status) Outcome => (HeadError, Status);

    /// <summary>The answer's body, however it came.</summary>
    public string Text => WholeBody ?? Encoding.Latin1.GetString(Body);

    /// <summary>head(), or done(): what an answer says of its connection, read while it may be.</summary>
    /// <param name="response">The answer, or null: a failure.</param>
    partial void Answered(ClientResponse* response)
    {
        if (response is not null)
        {
            Connection = response->Head.Connection;
            byte* hash = stackalloc byte[64];
            EndPoint = new ReadOnlySpan<byte>(hash, Native.UpstreamEndPoint(response, hash)).ToArray();
            for (uint i = 0; i < response->Head.FieldCount; i++)
            {
                HttpField f = response->Head.Fields[i];
                Lines.Add(Encoding.Latin1.GetString(f.Name, (int)f.NameLength) + ": " + Encoding.Latin1.GetString(f.Value, (int)f.ValueLength));
            }

            if (Stream == 0)
            {
                Trailers = Texts(response->Trailers, response->TrailerCount);
            }
        }
    }
}

/// <summary>
/// An origin's side of a scheme that authenticates connections, in NTLM's shape and with none of its cryptography: "NTLM one-NAME" is answered 401 with
/// "NTLM challenge-NAME", "NTLM two-NAME" on the same connection opens it for NAME, and from then on every request there is NAME's. It keeps a record
/// of whatever may never happen: a message on a connection that did not see the one before, a stranger's request between two, or anybody's behind a
/// proof (<see cref="Proves"/>) that its caller had not judged, or not believed.
/// </summary>
internal sealed class SessionOrigin
{
    /// <summary>What a connection has seen.</summary>
    /// <param name="Stage">0: nothing; 1: message one; 2: it is open; 3: it is, and nobody has judged its proof yet; 4: that was not believed.</param>
    /// <param name="Name">Whose.</param>
    private sealed record State(int Stage, string Name);

    /// <summary>Each connection's state.</summary>
    private readonly ConcurrentDictionary<int, State> states = new();

    /// <summary>What went wrong, a sentence each: a test asserts it empty.</summary>
    public ConcurrentQueue<string> Violations { get; } = new();

    /// <summary>What an open connection says to a request, after "in " and the name.</summary>
    public string Body { get; init; } = "";

    /// <summary>It is a proxy: it refuses with 407 and Proxy-Authenticate.</summary>
    public bool IsProxy { get; init; }

    /// <summary>The answer that opens a connection has one more token, "NTLM proof-NAME", as a Kerberos server proves with its last word that it is who it
    /// says. Nothing may come over that connection until <see cref="Judge"/> was called.</summary>
    public bool Proves { get; init; }

    /// <summary>The caller has judged a proof: said here before the library hears of it.</summary>
    /// <param name="name">Whose exchange it was.</param>
    /// <param name="believed">It was right: the connection is anybody's now. Else nothing may ever come over it again.</param>
    public void Judge(string name, bool believed)
    {
        foreach ((int connection, State state) in states)
        {
            if (state == new State(3, name))
            {
                states[connection] = new State(believed ? 2 : 4, name);
            }
        }
    }

    /// <summary>The answer to one request, by the connection it came on.</summary>
    /// <param name="r">The request.</param>
    /// <returns>The answer; the connection stays open.</returns>
    public UpstreamReply Answer(UpstreamRequest r) => UpstreamReply.Raw(Text(r.Connection, r.Header("Authorization"), r.Target));

    /// <summary>The answer's octets.</summary>
    /// <param name="connection">The connection.</param>
    /// <param name="authorization">The request's Authorization, or a proxy's Proxy-Authorization, or null.</param>
    /// <param name="target">Its target: "/open" is for everybody, but on a connection in the middle of an exchange.</param>
    /// <returns>Them.</returns>
    public string Text(int connection, string? authorization, string target)
    {
        State state = states.GetValueOrDefault(connection) ?? new State(0, "");
        if (state.Stage > 2)
        {
            Violations.Enqueue($"connection {connection}: a request to {target} behind {state.Name}'s proof, {(state.Stage == 3 ? "which nobody had judged" : "which was not believed")}");
        }

        if (authorization?.StartsWith("NTLM one-", StringComparison.Ordinal) == true)
        {
            string name = authorization["NTLM one-".Length..];
            if (state.Stage == 1)
            {
                Violations.Enqueue($"connection {connection}: message one of {name} in the middle of {state.Name}'s");
            }

            states[connection] = new State(1, name);
            return Refuse($"NTLM challenge-{name}");
        }

        if (authorization?.StartsWith("NTLM two-", StringComparison.Ordinal) == true)
        {
            string name = authorization["NTLM two-".Length..];
            if (state != new State(1, name))
            {
                Violations.Enqueue($"connection {connection}: message two of {name} where {state} was");
                return Refuse("NTLM");
            }

            states[connection] = state = new State(Proves ? 3 : 2, name);
            return Say($"in {name}{Body}", Proves ? $"{(IsProxy ? "Proxy" : "WWW")}-Authenticate: NTLM proof-{name}\r\n" : "");
        }
        else if (state.Stage == 1)
        {
            Violations.Enqueue($"connection {connection}: a request to {target} in the middle of {state.Name}'s exchange");
        }

        return state.Stage >= 2 ? Say($"in {state.Name}{Body}") : target == "/open" ? Say("open") : Refuse("NTLM");
    }

    /// <summary>A 200 with this body.</summary>
    /// <param name="body">It.</param>
    /// <param name="fields">Field lines of its own, each with its CRLF, or "".</param>
    /// <returns>Its octets.</returns>
    private static string Say(string body, string fields = "") => $"HTTP/1.1 200 OK\r\n{fields}Content-Length: {body.Length}\r\n\r\n{body}";

    /// <summary>A 401, or a proxy's 407, with this challenge.</summary>
    /// <param name="challenge">It.</param>
    /// <returns>Its octets.</returns>
    private string Refuse(string challenge) => (IsProxy ? $"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: {challenge}"
        : $"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: {challenge}") + "\r\nContent-Length: 2\r\n\r\nno";
}

/// <summary>The library's own sockets, which only this process's descriptors show.</summary>
internal static unsafe class OwnSocket
{
    /// <summary>SIOCOUTQNSD of linux/sockios.h.</summary>
    private const nuint OutputNotSent = 0x894B;

    /// <summary>SIOCOUTQ of linux/sockios.h.</summary>
    private const nuint OutputNotAcknowledged = 0x5411;

    /// <summary>SIOCINQ of linux/sockios.h.</summary>
    private const nuint InputNotRead = 0x541B;

    /// <summary>POLLERR: a socket has an error to tell.</summary>
    private const int PollErr = 8;

    /// <summary>getsockopt's SOL_SOCKET, its SO_TYPE, and what that says of a UDP socket (SOCK_DGRAM) and of a TCP one (SOCK_STREAM).</summary>
    private const int SolSocket = 1, SoType = 3, Datagrams = 2, Stream = 1;

    /// <summary>getsockopt's IPPROTO_TCP.</summary>
    private const int SolTcp = 6;

    /// <summary>TCP_INFO of linux/tcp.h, whose first octet is the connection's state.</summary>
    private const int TcpInfo = 11;

    /// <summary>TCP_ESTABLISHED: neither end has closed.</summary>
    private const int Established = 1;

    /// <summary>TCP_LISTEN: a listener.</summary>
    private const int Listens = 10;

    /// <summary>TCP_NODELAY of linux/tcp.h: nothing waits for an acknowledgment to go with.</summary>
    private const int TcpNoDelay = 1;

    /// <summary>
    /// Has the kernel tell a connected UDP socket of the library's that nobody took a datagram of it (ICMP), though the library sent none: an octet goes from it to a port of the loopback address that is nobody's. Returns once the library has
    /// read that. So a refusal comes when a test wants it, and not when a datagram leaves.
    /// </summary>
    /// <param name="socket">The socket (<see cref="To"/>). It has to be quiet: what its peer says meanwhile is lost.</param>
    /// <exception cref="InvalidOperationException">A call failed, port 1 is somebody's here, or the library did not look within five seconds.</exception>
    public static void Refuse(int socket)
    {
        using (var probe = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp) { ReceiveTimeout = 5_000 })
        {
            probe.Connect(IPAddress.Loopback, 1);
            probe.Send([0]);
            try
            {
                probe.Receive(new byte[1]);
                throw new InvalidOperationException("somebody answers at port 1");
            }
            catch (SocketException e) when (e.SocketErrorCode == SocketError.ConnectionRefused)
            {
                // nobody's, as it should be: only root could take it
            }
        }

        byte* peer = stackalloc byte[128];                                  // sockaddr_storage
        byte* nobody = stackalloc byte[16];                                 // sockaddr_in: 127.0.0.1, port 1
        ReadOnlySpan<byte> port1 = [2, 0, 0, 1, 127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0];
        port1.CopyTo(new Span<byte>(nobody, 16));
        int length = 128;
        byte octet = 0;
        if (Native.PeerName(socket, peer, ref length) != 0 || Native.ConnectSocket(socket, nobody, 16) != 0 || Native.SendSocket(socket, &octet, 1, 0) != 1)
        {
            throw new InvalidOperationException($"the socket could not be sent from: error {System.Runtime.InteropServices.Marshal.GetLastPInvokeError()}");
        }

        long look = 0;
        bool read = SpinWait.SpinUntil(() => Native.PollOne(ref Asked(ref look, socket), 1, 0) >= 0 && ((look >> 48) & PollErr) == 0, 5_000);
        if (Native.ConnectSocket(socket, peer, length) != 0 || !read)
        {
            throw new InvalidOperationException(read ? "the socket could not be connected to its peer again" : "the library never read the refusal");
        }
    }

    /// <summary>A struct pollfd that asks for errors alone, which poll always tells.</summary>
    /// <param name="record">Its room.</param>
    /// <param name="socket">The descriptor.</param>
    /// <returns>The same.</returns>
    private static ref long Asked(ref long record, int socket)
    {
        record = (uint)socket;
        return ref record;
    }

    /// <summary>Ends the sending side of the library's end of a connection: it goes on looking open to a read, and the next write fails at once, with
    /// nothing written. No server can bring that about at a moment of a test's choosing.</summary>
    /// <param name="port">The port it is bound to: the origin's peer.</param>
    /// <param name="origin">The port it is connected to.</param>
    /// <exception cref="InvalidOperationException">No socket of this process has both, or it could not be shut down.</exception>
    public static void EndWriting(int port, int origin)
    {
        if (Native.ShutdownSocket(To(origin, port), 1) != 0)
        {
            throw new InvalidOperationException($"the socket from port {port} to {origin} could not be shut down");
        }
    }

    /// <summary>Has the library's end of a connection keep as little for its peer as the kernel allows, some KiB (SO_SNDBUF), where one on loopback keeps up to 4 MiB: a test fills it with a few writes, and one long record finds no room in it.</summary>
    /// <param name="socket">The descriptor (<see cref="To"/>).</param>
    /// <exception cref="InvalidOperationException">The kernel refused.</exception>
    public static void Narrow(int socket)
    {
        if (Native.SetSocketOption(socket, 1, 7, 1, sizeof(int)) != 0)      // SOL_SOCKET, SO_SNDBUF: the least there is
        {
            throw new InvalidOperationException("the socket's buffer could not be set");
        }
    }

    /// <summary>Takes <see cref="Narrow"/> back: the library's end keeps some hundred KiB for its peer from now on. The kernel says at once that there is room, so what waited for it leaves, though the peer has read nothing.</summary>
    /// <param name="socket">The descriptor (<see cref="To"/>).</param>
    /// <exception cref="InvalidOperationException">The kernel refused.</exception>
    public static void Widen(int socket)
    {
        if (Native.SetSocketOption(socket, 1, 7, 1 << 20, sizeof(int)) != 0)    // SOL_SOCKET, SO_SNDBUF: more than net.core.wmem_max allows, which it is cut to (twice 208 KiB where nobody changed it)
        {
            throw new InvalidOperationException("the socket's buffer could not be set");
        }
    }

    /// <summary>What a socket has and has not sent. Footgun: that is more than 0 for a moment in every write, with room for all of it, and for as long as the writer has no processor just then: whoever wants to know whether there is
    /// room asks <see cref="IsFull"/>.</summary>
    /// <param name="socket">The descriptor.</param>
    /// <returns>The octets.</returns>
    /// <exception cref="InvalidOperationException">The kernel does not say.</exception>
    public static int NotSent(int socket) =>
        Native.SocketQueue(socket, OutputNotSent, out int octets) == 0 ? octets : throw new InvalidOperationException("the kernel does not say what waits");

    /// <summary>What of a socket's output its peer's kernel has not acknowledged, sent or not. Footgun: 0 says nothing of the peer's program, which may have read none of it.</summary>
    /// <param name="socket">The descriptor.</param>
    /// <returns>The octets.</returns>
    /// <exception cref="InvalidOperationException">The kernel does not say.</exception>
    public static int OnTheWay(int socket) =>
        Native.SocketQueue(socket, OutputNotAcknowledged, out int octets) == 0 ? octets : throw new InvalidOperationException("the kernel does not say what is on its way");

    /// <summary>
    /// What of a connection's output its peer's kernel has not acknowledged, for as long as this process's end of it stands: it changes with every octet that the peer's kernel takes. Three calls ask the one socket. /proc/net/tcp says the same,
    /// but of every socket of the machine and anew for each look: one took 38 ms of a processor with 10,000 of them there, nearly all closed ones, while four copies of the suite ran side by side, and what a test timed by such looks was late by hundreds.
    /// </summary>
    /// <param name="socket">The descriptor (<see cref="Find"/>), the library's to close.</param>
    /// <param name="peer">The port of its peer. The number of a closed descriptor goes to whatever is opened next, which has another.</param>
    /// <returns>The octets; null once the library has closed its end, whatever the kernel has left to send, or ended its sending side.</returns>
    public static int? Waits(int socket, int peer)
    {
        byte* address = stackalloc byte[128];                               // sockaddr_storage
        int length = 128, four = sizeof(int);
        return Native.PeerName(socket, address, ref length) == 0 && *(ushort*)address == 2 && ((address[2] << 8) | address[3]) == peer      // (2: AF_INET)
            && Native.GetSocketOption(socket, SolTcp, TcpInfo, out int info, ref four) == 0 && (byte)info == Established
            && Native.SocketQueue(socket, OutputNotAcknowledged, out int octets) == 0 ? octets : null;
    }

    /// <summary>Whether a socket has octets that its peer's window has no room for: only what its own buffer has left goes in still. It takes 50 ms where there are any, for a look that falls into a write sees such octets too
    /// (<see cref="NotSent"/>): what waits for room is still there at the second look, as much as before.</summary>
    /// <param name="socket">The descriptor.</param>
    /// <returns>True: it is full.</returns>
    /// <exception cref="InvalidOperationException">The kernel does not say.</exception>
    public static bool IsFull(int socket)
    {
        int waits = NotSent(socket);
        if (waits == 0)
        {
            return false;
        }

        Pause.AtLeast(50);
        return NotSent(socket) == waits;
    }

    /// <summary>Waits until the library has read all that an origin of this process said: a reset behind it would throw away what still lies in the client's socket, and no pause is long enough for that on a machine without time.</summary>
    /// <param name="peer">The origin's end of the connection. What it said has come: over loopback a send is over once it has.</param>
    /// <exception cref="InvalidOperationException">The library has closed its end, or the kernel does not say.</exception>
    public static void AwaitRead(Socket peer)
    {
        int socket = To(((IPEndPoint)peer.LocalEndPoint!).Port, ((IPEndPoint)peer.RemoteEndPoint!).Port);
        Assert.True(SpinWait.SpinUntil(() => Native.SocketQueue(socket, InputNotRead, out int octets) != 0 ? throw new InvalidOperationException("the kernel does not say what is unread") : octets == 0, 20_000),
            "the client never read what the origin said");
    }

    /// <summary>
    /// Waits until a socket has something to tell whoever reads it: octets, its peer's end, or a reset. A peer in this process that has closed or sent is not proof of that: the kernel hands it over in its own time, which on a machine with
    /// no processor to spare comes behind the call that caused it. A library that looks at the connection in between is right to find nothing (CI, 2026-12-28: a request that had to hear "gone" was sent, and heard of the reset). It takes nothing from the socket.
    /// </summary>
    /// <param name="socket">The descriptor (<see cref="To"/>), asked for before the peer acted: a connection that was reset has no peer to be found by.</param>
    /// <exception cref="InvalidOperationException">Nothing came within twenty seconds, or the descriptor is none.</exception>
    public static void AwaitNews(int socket)
    {
        long record = (uint)socket | (1L << 32);                            // struct pollfd: POLLIN
        if (Native.PollOne(ref record, 1, 20_000) != 1)
        {
            throw new InvalidOperationException("the socket never had anything to read, nor an end");
        }
    }

    /// <summary>The listeners over TCP that this process has at a port: a server of the library's has one for each worker and family.</summary>
    /// <param name="port">The port.</param>
    /// <returns>Their descriptors, the library's: not to be closed.</returns>
    public static List<int> Listeners(int port)
    {
        byte* address = stackalloc byte[128];                               // sockaddr_storage
        var found = new List<int>();
        foreach (string entry in Directory.EnumerateFileSystemEntries("/proc/self/fd"))
        {
            int fd = int.Parse(Path.GetFileName(entry), System.Globalization.CultureInfo.InvariantCulture);
            int length = 128, four = sizeof(int);
            if (Native.SocketName(fd, address, ref length) == 0 && *(ushort*)address is 2 or 10 && ((address[2] << 8) | address[3]) == port     // (AF_INET, AF_INET6)
                && Native.GetSocketOption(fd, SolTcp, TcpInfo, out int info, ref four) == 0 && (byte)info == Listens)
            {
                found.Add(fd);
            }
        }

        return found;
    }

    /// <summary>How many connections a listener has room for that nobody accepted yet: what listen(2) was told, or net.core.somaxconn where that is less. (The kernel lets one more in than it says.)</summary>
    /// <param name="listener">Its descriptor (<see cref="Listeners"/>).</param>
    /// <returns>The number.</returns>
    /// <exception cref="InvalidOperationException">The kernel does not say.</exception>
    public static int Backlog(int listener)
    {
        byte* info = stackalloc byte[32];                                   // struct tcp_info, to its tcpi_sacked: for a listener that is its backlog
        int length = 32;
        return Native.GetSocketOption(listener, SolTcp, TcpInfo, info, ref length) == 0 && length == 32 ? *(int*)(info + 28) : throw new InvalidOperationException("the kernel does not say how many may wait");
    }

    /// <summary>Whether a connection sends what it is given at once, and keeps nothing back for an acknowledgment (TCP_NODELAY): Nagle's algorithm is off.</summary>
    /// <param name="socket">The descriptor (<see cref="To"/>).</param>
    /// <returns>True: it does.</returns>
    /// <exception cref="InvalidOperationException">The kernel does not say.</exception>
    public static bool SendsAtOnce(int socket)
    {
        int length = sizeof(int);
        return Native.GetSocketOption(socket, SolTcp, TcpNoDelay, out int on, ref length) == 0 ? on != 0 : throw new InvalidOperationException("the kernel does not say whether it waits");
    }

    /// <summary>The library's end of a connection to an origin of this process.</summary>
    /// <param name="origin">The port it is connected to.</param>
    /// <param name="port">The port it is bound to; 0: any, for an origin that has one connection.</param>
    /// <param name="quic">Over UDP; else over TCP: <see cref="Find"/> says why it is asked.</param>
    /// <returns>Its descriptor, the library's: not to be closed.</returns>
    /// <exception cref="InvalidOperationException">No socket of this process is that.</exception>
    public static int To(int origin, int port = 0, bool quic = false) =>
        Find(origin, port, quic) is >= 0 and var socket ? socket : throw new InvalidOperationException($"no socket of this process goes from port {port} to {origin}");

    /// <summary><see cref="To"/>, of a connection that may be closed already.</summary>
    /// <param name="origin">The port it is connected to.</param>
    /// <param name="port">The port it is bound to; 0: any.</param>
    /// <param name="quic">Over UDP; else over TCP. The number alone does not tell them apart: another test's server may have the same one over the other protocol, and a test took that one's connection for its own once (CI, 2026-12-28).</param>
    /// <returns>Its descriptor, the library's, or -1: no socket of this process is that.</returns>
    public static int Find(int origin, int port = 0, bool quic = false)
    {
        byte* address = stackalloc byte[128];                               // sockaddr_storage
        foreach (string entry in Directory.EnumerateFileSystemEntries("/proc/self/fd"))
        {
            int fd = int.Parse(Path.GetFileName(entry), System.Globalization.CultureInfo.InvariantCulture);
            int length = 128;
            if (Native.SocketName(fd, address, ref length) != 0 || *(ushort*)address != 2 || (port != 0 && ((address[2] << 8) | address[3]) != port))
            {
                continue;                                                   // (2: AF_INET)
            }

            length = 128;
            if (Native.PeerName(fd, address, ref length) != 0 || ((address[2] << 8) | address[3]) != origin)
            {
                continue;
            }

            length = sizeof(int);
            if (Native.GetSocketOption(fd, SolSocket, SoType, out int type, ref length) == 0 && type == (quic ? Datagrams : Stream))
            {
                return fd;
            }
        }

        return -1;
    }
}

/// <summary>A raw origin's reading of one request after the other on a connection: its head, and its body whichever way it is framed.</summary>
/// <param name="socket">The connection, or a TLS bridge's inner end of it.</param>
internal sealed class RequestReader(Socket socket)
{
    /// <summary>The octets read and not yet a request's.</summary>
    private readonly List<byte> input = [];

    /// <summary>Room for a read.</summary>
    private readonly byte[] buffer = new byte[65536];

    /// <summary>The head of the request read last, or "".</summary>
    public string Head { get; private set; } = "";

    /// <summary>How many octets lie behind the head that nobody asked for yet: what the client sent of a body unbidden.</summary>
    public int Ahead => input.Count;

    /// <summary>Reads the next request's head.</summary>
    /// <returns>False: the connection ended before it.</returns>
    public bool ReadHead()
    {
        while (true)
        {
            for (int i = 0; i + 3 < input.Count; i++)
            {
                if (input[i] == '\r' && input[i + 1] == '\n' && input[i + 2] == '\r' && input[i + 3] == '\n')
                {
                    Head = Encoding.Latin1.GetString(input.GetRange(0, i).ToArray());
                    input.RemoveRange(0, i + 4);
                    return true;
                }
            }

            int n = socket.Receive(buffer);
            if (n == 0)
            {
                return false;
            }

            input.AddRange(buffer.AsSpan(0, n));
        }
    }

    /// <summary>A field of the last head.</summary>
    /// <param name="name">Its name.</param>
    /// <returns>Its value, or null.</returns>
    public string? Field(string name) => Head.Split("\r\n").Skip(1).Select(l => l.Split(": ", 2))
        .FirstOrDefault(p => string.Equals(p[0], name, StringComparison.OrdinalIgnoreCase))?[1];

    /// <summary>Reads the body the last head announced.</summary>
    /// <returns>It; null when the connection ended inside it.</returns>
    public byte[]? ReadBody()
    {
        if (Field("Transfer-Encoding") is not null)
        {
            return StreamOrigin.ReadChunked(socket, input, buffer, []);
        }

        int length = int.Parse(Field("Content-Length") ?? "0", System.Globalization.CultureInfo.InvariantCulture);
        if (!StreamOrigin.Fill(socket, input, buffer, length))
        {
            return null;
        }

        byte[] body = [.. input.GetRange(0, length)];
        input.RemoveRange(0, length);
        return body;
    }
}
