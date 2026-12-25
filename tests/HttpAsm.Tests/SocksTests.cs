using System.Net;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) A SOCKS client's handshake without I/O (net/socks.asm: httpasm_socks_write, httpasm_socks_read). What it sends is
/// held to the documents' own layouts, written out by hand, and to what .NET's handler sends for the same origin, caught at a listener.
/// What it reads is held to <see cref="Model"/>, written from RFC 1928, RFC 1929 and SOCKS4.protocol independently of the assembly: over
/// every verdict there is, every way of cutting an answer, and a hundred thousand random handshakes. Every message and every answer ends
/// at a page that a guard page follows, so an octet written or read past its end kills the run instead of passing.
/// </summary>
public sealed class SocksTests
{
    /// <summary>What an answer of the documents' own looks like when all is well: SOCKS 5's method, its status, its reply bound to an IPv4
    /// address, and SOCKS 4's.</summary>
    private static readonly byte[] NoneRequired = [5, 0], UserWanted = [5, 2], UserAccepted = [1, 0],
        Granted5 = [5, 0, 0, 1, 10, 0, 0, 1, 0x1F, 0x90], Granted4 = [0, 90, 0, 0, 0, 0, 0, 0];

    // ---- a handshake from managed code ------------------------------------------------------------------------------------------------

    /// <summary>One handshake of the assembly's: its fields in native memory for as long as it lives, and both functions called with their
    /// buffers at the end of a page.</summary>
    /// <remarks>Dispose frees the memory.</remarks>
    private sealed unsafe class Handshake : IDisposable
    {
        /// <summary>The structure, then the host, the user and the password.</summary>
        private readonly byte* memory;

        /// <summary>The pages the messages and the answers end at.</summary>
        private readonly GuardedBuffer guard = new();

        /// <summary>Lays out a handshake at its beginning.</summary>
        /// <param name="version">A SOCKS version, or an octet that is none.</param>
        /// <param name="host">The origin.</param>
        /// <param name="port">Its port.</param>
        /// <param name="user">The user name or id; empty for none.</param>
        /// <param name="password">The password; empty for none.</param>
        public Handshake(byte version, byte[] host, ushort port, byte[] user, byte[] password)
        {
            memory = (byte*)System.Runtime.InteropServices.NativeMemory.AllocZeroed((nuint)(sizeof(Socks) + host.Length + user.Length + password.Length));
            byte* h = memory + sizeof(Socks), u = h + host.Length, p = u + user.Length;
            host.CopyTo(new Span<byte>(h, host.Length));
            user.CopyTo(new Span<byte>(u, user.Length));
            password.CopyTo(new Span<byte>(p, password.Length));
            *At = new Socks
            {
                Host = host.Length == 0 ? null : h, HostLength = (uint)host.Length, User = user.Length == 0 ? null : u, UserLength = (uint)user.Length,
                Password = password.Length == 0 ? null : p, PasswordLength = (uint)password.Length, Port = port, Version = version,
            };
        }

        /// <summary>The structure itself.</summary>
        private Socks* At => (Socks*)memory;

        /// <summary>Its state.</summary>
        public byte State => At->State;

        /// <summary>Takes one of its three pointers away, the length staying: a caller's mistake.</summary>
        /// <param name="which">0 the host's, 1 the user's, 2 the password's.</param>
        public void Forget(int which)
        {
            switch (which)
            {
                case 0: At->Host = null; break;
                case 1: At->User = null; break;
                default: At->Password = null; break;
            }
        }

        /// <summary>Makes the origin a name of no octets, as an empty string is one: a pointer that is not null, at the guard page, so
        /// that whoever looks into it kills the run.</summary>
        public void Empty()
        {
            At->Host = guard.AtPageEnd([]);
            At->HostLength = 0;
        }

        /// <summary>The message that is due, written into exactly its own room.</summary>
        /// <returns>The message; empty when none is due; null when it is refused.</returns>
        /// <exception cref="Xunit.Sdk.XunitException">One octet of room less is not refused, or moves the state; or with room to spare
        /// something else is written; or an octet of the message is counted and not written.</exception>
        public byte[]? Write()
        {
            // The two rooms hold different octets before: one that the function leaves as it found it differs between them below.
            byte[] roomy = new byte[TunnelAbi.SocksMessageMax], exact;
            roomy.AsSpan().Fill(0xAA);
            Socks before = *At;
            int length;
            fixed (byte* r = roomy)
            {
                length = Native.SocksWrite(At, r, (nuint)roomy.Length);
            }

            if (length <= 0)
            {
                Assert.Equal(before.State, At->State);
                return length == 0 ? [] : null;
            }

            Socks after = *At;
            *At = before;
            byte* room = guard.AtPageEnd(new byte[length - 1]);
            Assert.Equal(-1, Native.SocksWrite(At, room, (nuint)(length - 1)));
            Assert.Equal(before.State, At->State);
            exact = new byte[length];
            exact.AsSpan().Fill(0x55);
            room = guard.AtPageEnd(exact);
            Assert.Equal(length, Native.SocksWrite(At, room, (nuint)length));
            Assert.Equal(after.State, At->State);
            byte[] message = new Span<byte>(room, length).ToArray();
            Assert.Equal(roomy.AsSpan(0, length).ToArray(), message);
            return message;
        }

        /// <summary>Hands over all that came of an answer so far.</summary>
        /// <param name="octets">It.</param>
        /// <returns>httpasm_socks_read's.</returns>
        public int Read(ReadOnlySpan<byte> octets) => Native.SocksRead(At, guard.AtPageEnd(octets), (nuint)octets.Length);

        /// <summary>Frees what the handshake held.</summary>
        public void Dispose()
        {
            System.Runtime.InteropServices.NativeMemory.Free(memory);
            guard.Dispose();
        }
    }

    // ---- the reference ----------------------------------------------------------------------------------------------------------------

    /// <summary>A SOCKS client written from the documents: messages as lists of octets, one method a step, nothing of the assembly's.</summary>
    /// <param name="version">4, 5, or 0x4A for 4a.</param>
    /// <param name="address">The origin's address, 4 or 16 octets, or null: it is a name.</param>
    /// <param name="name">The origin's name, where it is one.</param>
    /// <param name="port">Its port.</param>
    /// <param name="user">The user name or id.</param>
    /// <param name="password">The password.</param>
    private sealed class Model(byte version, byte[]? address, byte[] name, ushort port, byte[] user, byte[] password)
    {
        /// <summary>What is due: "greet", "method", "login", "status", "ask", "reply"; "open" and "over" at the end.</summary>
        public string Due { get; private set; } = version == TunnelAbi.Socks5 ? "greet" : "ask";

        /// <summary>The IPv4 address an address is, an IPv4-mapped one included; null for every other.</summary>
        private byte[]? Four => address is { Length: 4 } ? address
            : address is { Length: 16 } && address.AsSpan(0, 12).SequenceEqual((ReadOnlySpan<byte>)[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255]) ? address[12..] : null;

        /// <summary>Whether the handshake can be made at all.</summary>
        public bool Possible => port != 0 && user.Length <= 255 && password.Length <= 255 && (password.Length == 0 || user.Length > 0) && version switch
        {
            TunnelAbi.Socks5 => address != null || name.Length is > 0 and <= 255,
            TunnelAbi.Socks4 => Four != null && password.Length == 0 && !user.Contains((byte)0),
            TunnelAbi.Socks4A => (Four != null || (address == null && name.Length is > 0 and <= 255)) && password.Length == 0 && !user.Contains((byte)0),
            _ => false,
        };

        /// <summary>The message that is due.</summary>
        /// <returns>It, or an empty one.</returns>
        public byte[] Write()
        {
            byte[] to = [(byte)(port >> 8), (byte)port];
            switch (Due)
            {
                case "greet":
                    Due = "method";
                    return user.Length == 0 ? [5, 1, 0] : [5, 2, 0, 2];
                case "login":
                    Due = "status";
                    return [1, (byte)user.Length, .. user, (byte)password.Length, .. password];
                case "ask" when version == TunnelAbi.Socks5:
                    Due = "reply";
                    return address switch
                    {
                        { Length: 4 } => [5, 1, 0, 1, .. address, .. to],
                        { } => [5, 1, 0, 4, .. address, .. to],
                        null => [5, 1, 0, 3, (byte)name.Length, .. name, .. to],
                    };
                case "ask":
                    Due = "reply";
                    return Four is { } four ? [4, 1, .. to, .. four, .. user, 0] : [4, 1, .. to, 0, 0, 0, 1, .. user, 0, .. name, 0];
                default:
                    return [];
            }
        }

        /// <summary>Reads what came of the answer that is due.</summary>
        /// <param name="x">It.</param>
        /// <returns>Its octets, 0 for more, or a code below 0.</returns>
        public int Read(byte[] x)
        {
            switch (Due)
            {
                case "method" when x.Length > 0 && x[0] != 5:
                    return Refuse(TunnelAbi.ErrorSocksAnswer);
                case "method" when x.Length >= 2:
                    return x[1] == 0 ? On("ask", 2) : x[1] == 2 && user.Length > 0 ? On("login", 2) : Refuse(TunnelAbi.ErrorSocksMethod + x[1]);
                case "status" when x.Length >= 2:
                    return x[1] == 0 ? On("ask", 2) : Refuse(TunnelAbi.ErrorSocksUser + x[1]);
                case "reply" when version == TunnelAbi.Socks5:
                    if (x.Length > 0 && x[0] != 5)
                    {
                        return Refuse(TunnelAbi.ErrorSocksAnswer);
                    }

                    if (x.Length >= 2 && x[1] != 0)
                    {
                        return Refuse(TunnelAbi.ErrorSocks5 + x[1]);
                    }

                    if (x.Length < 5)
                    {
                        return 0;
                    }

                    int bound = x[3] switch { 1 => 4, 4 => 16, 3 => 1 + x[4], _ => -1 };
                    return bound < 0 ? Refuse(TunnelAbi.ErrorSocksAnswer) : x.Length >= 4 + bound + 2 ? On("open", 4 + bound + 2) : 0;
                case "reply":
                    if (x.Length > 0 && x[0] is not (0 or 4))
                    {
                        return Refuse(TunnelAbi.ErrorSocksAnswer);
                    }

                    return x.Length >= 2 && x[1] != 90 ? Refuse(TunnelAbi.ErrorSocks4 + x[1]) : x.Length >= 8 ? On("open", 8) : 0;
                default:
                    return 0;
            }
        }

        /// <summary>A step forward.</summary>
        /// <param name="due">What is due next.</param>
        /// <param name="taken">The answer's octets.</param>
        /// <returns><paramref name="taken"/>.</returns>
        private int On(string due, int taken)
        {
            Due = due;
            return taken;
        }

        /// <summary>The handshake's end.</summary>
        /// <param name="code">Why.</param>
        /// <returns>It, below 0.</returns>
        private int Refuse(int code)
        {
            Due = "over";
            return -code;
        }
    }

    /// <summary>What a name may hold (RFC 3986's reg-name, but its escapes).</summary>
    private const string Name = "abcdefghijklmnopqrstuvwxyz0123456789-._~!$&'()*+,;=";

    /// <summary>A text's octets.</summary>
    /// <param name="text">Latin-1.</param>
    /// <returns>Them.</returns>
    private static byte[] Octets(string text) => Encoding.Latin1.GetBytes(text);

    // ---- what is sent -----------------------------------------------------------------------------------------------------------------

    /// <summary>The structure's size as the library reports it: 40 octets, this file's mirror of it the same.</summary>
    [Fact]
    public void StructureMatchesTheLibrary()
    {
        Platform.RequireLinuxX64();
        Assert.Equal(40u, Native.StructSize(TunnelAbi.SocksStruct));
        Assert.Equal((uint)Unsafe.SizeOf<Socks>(), Native.StructSize(TunnelAbi.SocksStruct));
    }

    /// <summary>
    /// Whole handshakes, octet for octet as the documents lay them out: RFC 1928 3's greeting with the methods this side can (none
    /// required, X'00'; user name and password, X'02', only with a user name to give), RFC 1929 2's user name and password, RFC 1928 4's
    /// request with each of its three address types; SOCKS4.protocol's CONNECT, and SOCKS4A.protocol's with the name behind the user id.
    /// </summary>
    /// <param name="version">The version.</param>
    /// <param name="host">The origin.</param>
    /// <param name="port">Its port.</param>
    /// <param name="user">The user.</param>
    /// <param name="password">The password.</param>
    /// <param name="script">The messages in hex, "&lt;" before each answer.</param>
    [Theory]
    [InlineData(5, "example.com", 443, "", "", "050100 <0500 050100030b6578616d706c652e636f6d01bb <05000001000000000000")]
    [InlineData(5, "example.com", 443, "fred", "secret", "05020002 <0502 01046672656406736563726574 <0100 050100030b6578616d706c652e636f6d01bb <05000001000000000000")]
    [InlineData(5, "example.com", 80, "fred", "secret", "05020002 <0500 050100030b6578616d706c652e636f6d0050 <0500000300 <050000030000 <05000003000000")]
    [InlineData(5, "h", 80, "fred", "", "05020002 <0502 01046672656400 <0100 0501000301680050 <0500000301 <050000030161 <0500000301610102")]
    [InlineData(5, "192.0.2.1", 8080, "", "", "050100 <0500 05010001c00002011f90 <050000010a0000011f90")]
    [InlineData(5, "2001:db8::1", 443, "", "", "050100 <0500 0501000420010db800000000000000000000000101bb <0500000400000000000000000000000000000000 <05000004000000000000000000000000000000000000")]
    [InlineData(5, "[2001:db8::1]", 443, "", "", "050100 <0500 0501000420010db800000000000000000000000101bb <05000001000000000000")]
    [InlineData(5, "::ffff:192.0.2.1", 443, "", "", "050100 <0500 0501000400000000000000000000ffffc000020101bb <05000001000000000000")]
    [InlineData(4, "192.0.2.1", 80, "fred", "", "04010050c00002016672656400 <005a000000000000")]
    [InlineData(4, "192.0.2.1", 80, "", "", "04010050c000020100 <005a005000000000")]
    [InlineData(4, "::ffff:192.0.2.1", 80, "", "", "04010050c000020100 <045a000000000000")]
    [InlineData(4, "[::ffff:192.0.2.1]", 80, "", "", "04010050c000020100 <005a000000000000")]
    [InlineData(0x4A, "192.0.2.1", 80, "fred", "", "04010050c00002016672656400 <005a000000000000")]
    [InlineData(0x4A, "example.com", 65535, "fred", "", "0401ffff0000000166726564006578616d706c652e636f6d00 <005a000000000000")]
    [InlineData(0x4A, "example.com", 80, "", "", "0401005000000001006578616d706c652e636f6d00 <005a000000000000")]
    [Requirement("RFC1928-3-p10", "RFC1928-3-p14#2")]
    public void SaysWhatTheDocumentsLayOut(byte version, string host, ushort port, string user, string password, string script)
    {
        Platform.RequireLinuxX64();
        using var socks = new Handshake(version, Octets(host), port, Octets(user), Octets(password));
        string[] steps = script.Split(' ');
        for (int i = 0; i < steps.Length; i++)
        {
            Assert.NotEqual(TunnelAbi.SocksOpen, socks.State);
            if (steps[i][0] != '<')
            {
                Assert.Equal(steps[i], Convert.ToHexStringLower(socks.Write()!));
                Assert.Empty(socks.Write()!);                           // (its answer is due now)
                continue;
            }

            // An answer cut short asks for more; the whole one is taken.
            byte[] answer = Convert.FromHexString(steps[i][1..]);
            bool more = i + 1 < steps.Length && steps[i + 1][0] == '<';
            Assert.Equal(more ? 0 : answer.Length, socks.Read(answer));
        }

        Assert.Equal(TunnelAbi.SocksOpen, socks.State);
        Assert.Empty(socks.Write()!);
        Assert.Equal(0, socks.Read([1, 2, 3]));                         // (the tunnel's first octets are nobody's here)
    }

    /// <summary>.NET's handler asked for the same origins through the same kind of proxy, its octets caught at a listener that plays the
    /// server: ours are the same, but for the last octet of SOCKS 4a's address that is none (SOCKS4A.protocol: "0.0.0.x (with nonzero x)"),
    /// 255 at .NET's and 1 here.</summary>
    /// <param name="scheme">The proxy's scheme.</param>
    /// <param name="host">The origin.</param>
    /// <param name="user">The user, or none.</param>
    /// <param name="password">The password.</param>
    /// <returns>The test's end.</returns>
    [Theory]
    [InlineData("socks5", "example.test", null, null)]
    [InlineData("socks5", "example.test", "fred", "secret")]
    [InlineData("socks5", "192.0.2.77", "fred", "s")]
    [InlineData("socks5", "[2001:db8::7]", null, null)]
    [InlineData("socks4", "192.0.2.77", null, null)]
    [InlineData("socks4", "192.0.2.77", "fred", "")]
    [InlineData("socks4", "[::ffff:192.0.2.77]", "fred", "")]
    [InlineData("socks4a", "example.test", "fred", "")]
    [InlineData("socks4a", "example.test", null, null)]
    [InlineData("socks4a", "192.0.2.77", null, null)]
    public async Task SaysWhatDotNetsHandlerSays(string scheme, string host, string? user, string? password)
    {
        Platform.RequireLinuxX64();
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var proxy = new WebProxy($"{scheme}://127.0.0.1:{((IPEndPoint)listener.LocalEndpoint).Port}")
        {
            Credentials = user == null ? null : new NetworkCredential(user, password),
        };
        using var handler = new SocketsHttpHandler { Proxy = proxy, UseProxy = true };
        using var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(30) };
        Task<string> answer = client.GetStringAsync($"http://{host}:8080/", TestContext.Current.CancellationToken);
        using TcpClient accepted = await listener.AcceptTcpClientAsync(TestContext.Current.CancellationToken);
        NetworkStream stream = accepted.GetStream();
        var theirs = new List<byte[]>();
        byte[][] answers = scheme != "socks5" ? [Granted4] : user == null ? [NoneRequired, Granted5] : [UserWanted, UserAccepted, Granted5];
        byte[] buffer = new byte[1024];
        foreach (byte[] reply in answers)
        {
            // (each message is one write of .NET's, and waits for its answer: one read has it whole on the loopback)
            int n = await stream.ReadAsync(buffer, TestContext.Current.CancellationToken);
            theirs.Add(buffer.AsSpan(0, n).ToArray());
            await stream.WriteAsync(reply, TestContext.Current.CancellationToken);
        }

        int head = await stream.ReadAsync(buffer, TestContext.Current.CancellationToken);
        Assert.StartsWith("GET / HTTP/1.1\r\n", Encoding.Latin1.GetString(buffer, 0, head), StringComparison.Ordinal);
        await stream.WriteAsync("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"u8.ToArray(), TestContext.Current.CancellationToken);
        Assert.Equal("ok", await answer);

        byte version = scheme switch { "socks5" => TunnelAbi.Socks5, "socks4" => TunnelAbi.Socks4, _ => TunnelAbi.Socks4A };
        List<byte[]> ours = Messages(version, host, 8080, user ?? "", password ?? "", answers);
        if (scheme == "socks4a" && host == "example.test")
        {
            Assert.Equal(255, theirs[0][7]);
            theirs[0][7] = 1;
        }

        Assert.Equal(theirs.Select(Convert.ToHexString), ours.Select(Convert.ToHexString));
    }

    /// <summary>What a handshake sends to a server that gives these answers.</summary>
    /// <param name="version">The version.</param>
    /// <param name="host">The origin.</param>
    /// <param name="port">Its port.</param>
    /// <param name="user">The user.</param>
    /// <param name="password">The password.</param>
    /// <param name="answers">The answers, each whole.</param>
    /// <returns>The messages.</returns>
    /// <remarks>Apart from the test that awaits, which may hold no pointer.</remarks>
    private static List<byte[]> Messages(byte version, string host, ushort port, string user, string password, byte[][] answers)
    {
        using var socks = new Handshake(version, Octets(host), port, Octets(user), Octets(password));
        var messages = new List<byte[]>();
        foreach (byte[] answer in answers)
        {
            messages.Add(socks.Write()!);
            Assert.Equal(answer.Length, socks.Read(answer));
        }

        Assert.Equal(TunnelAbi.SocksOpen, socks.State);
        return messages;
    }

    /// <summary>The longest messages fit <see cref="TunnelAbi.SocksMessageMax"/>, and SOCKS 4a's is exactly that.</summary>
    [Fact]
    public void FitsTheLongestMessage()
    {
        Platform.RequireLinuxX64();
        string name = string.Join('.', Enumerable.Repeat(new string('a', 63), 4)), user = new('u', 255), password = new('p', 255);
        Assert.Equal(255, name.Length);
        using var four = new Handshake(TunnelAbi.Socks4A, Octets(name), 1, Octets(user), []);
        Assert.Equal(TunnelAbi.SocksMessageMax, four.Write()!.Length);
        using var five = new Handshake(TunnelAbi.Socks5, Octets(name), 1, Octets(user), Octets(password));
        Assert.Equal(4, five.Write()!.Length);
        Assert.Equal(2, five.Read(UserWanted));
        Assert.Equal(513, five.Write()!.Length);
        Assert.Equal(2, five.Read(UserAccepted));
        Assert.Equal(262, five.Write()!.Length);
    }

    /// <summary>What no SOCKS server of the version could be asked for is refused before anything is sent, the state still the beginning's:
    /// a version there is none of; no port; no host, or none that is a name or an address; a name or an IPv6 address for SOCKS 4, an IPv6
    /// one for 4a; lengths past what an octet counts; a password nobody's, or SOCKS 4's, which has none; a NUL in SOCKS 4's user id, at
    /// whose place the server would read the rest as something else.</summary>
    /// <param name="version">The version.</param>
    /// <param name="host">The origin.</param>
    /// <param name="port">Its port.</param>
    /// <param name="user">The user.</param>
    /// <param name="password">The password.</param>
    [Theory]
    [InlineData(0, "h", 80, "", "")]
    [InlineData(3, "h", 80, "", "")]
    [InlineData(6, "h", 80, "", "")]
    [InlineData(0x4B, "h", 80, "", "")]
    [InlineData(5, "h", 0, "", "")]
    [InlineData(5, "", 80, "", "")]
    [InlineData(4, "example.com", 80, "", "")]
    [InlineData(4, "1.2.3", 80, "", "")]
    [InlineData(4, "2001:db8::1", 80, "", "")]
    [InlineData(4, "[2001:db8::1]", 80, "", "")]
    [InlineData(4, "::1", 80, "", "")]
    [InlineData(4, "::ffff:0:192.0.2.1", 80, "", "")]
    [InlineData(4, "1::ffff:192.0.2.1", 80, "", "")]
    [InlineData(0x4A, "2001:db8::1", 80, "", "")]
    [InlineData(5, "[2001:db8::1", 80, "", "")]
    [InlineData(5, "[192.0.2.1]", 80, "", "")]
    [InlineData(5, "[v1.x]", 80, "", "")]
    [InlineData(5, "[]", 80, "", "")]
    [InlineData(5, "[", 80, "", "")]
    [InlineData(5, "fe80::1%eth0", 80, "", "")]
    [InlineData(5, "[fe80::1%25eth0]", 80, "", "")]
    [InlineData(5, "a:80", 80, "", "")]
    [InlineData(5, "a b", 80, "", "")]
    [InlineData(5, "a\0b", 80, "", "")]
    [InlineData(5, "a\u007F", 80, "", "")]
    [InlineData(5, "b\u00FCcher.example", 80, "", "")]
    [InlineData(5, "h", 80, "", "secret")]
    [InlineData(4, "192.0.2.1", 80, "fred", "secret")]
    [InlineData(0x4A, "h", 80, "fred", "s")]
    [InlineData(4, "192.0.2.1", 80, "\0fred", "")]
    [InlineData(4, "192.0.2.1", 80, "fr\0ed", "")]
    [InlineData(0x4A, "h", 80, "fred\0", "")]
    public void RefusesWhatNoServerCanBeAsked(byte version, string host, ushort port, string user, string password)
    {
        Platform.RequireLinuxX64();
        using var socks = new Handshake(version, Octets(host), port, Octets(user), Octets(password));
        Assert.Null(socks.Write());
        Assert.Equal(0, socks.State);
        Assert.Equal(0, socks.Read(NoneRequired));                      // (no answer is due)
    }

    /// <summary>The lengths at their bounds: 255 octets of a name, a user and a password are taken, 256 are not; a length without its
    /// pointer is refused, never followed, and so is a host's pointer without a length.</summary>
    [Fact]
    public void CountsInOneOctet()
    {
        Platform.RequireLinuxX64();
        foreach ((byte version, int host, int user, int password, bool fine) in new (byte, int, int, int, bool)[]
                 {
                     (5, 255, 0, 0, true), (5, 256, 0, 0, false), (5, 1, 255, 255, true), (5, 1, 256, 0, false), (5, 1, 1, 256, false),
                     (0x4A, 255, 255, 0, true), (0x4A, 256, 0, 0, false), (0x4A, 1, 256, 0, false), (5, 4096, 0, 0, false),
                 })
        {
            using var socks = new Handshake(version, Octets(new string('h', host)), 80, Octets(new string('u', user)), Octets(new string('p', password)));
            Assert.Equal(fine, socks.Write() != null);
        }

        for (int missing = 0; missing < 3; missing++)
        {
            using var socks = new Handshake(TunnelAbi.Socks5, Octets("host"), 80, Octets("user"), Octets("password"));
            socks.Forget(missing);
            Assert.Null(socks.Write());
        }

        foreach (byte version in new[] { TunnelAbi.Socks4, TunnelAbi.Socks4A, TunnelAbi.Socks5 })
        {
            using var socks = new Handshake(version, Octets("192.0.2.1"), 80, [], []);
            socks.Empty();
            Assert.Null(socks.Write());
        }
    }

    // ---- what is read -----------------------------------------------------------------------------------------------------------------

    /// <summary>Every verdict of every kind, told as what it is as soon as its octet is there: each method, each status, each of RFC
    /// 1928 6's replies, each result of SOCKS 4's - and nothing is due any more after one that refuses, X'FF' among them ("none of the
    /// methods listed by the client are acceptable").</summary>
    [Fact]
    [Requirement("RFC1928-3-p8")]
    public void TellsEveryVerdict()
    {
        Platform.RequireLinuxX64();
        for (int octet = 0; octet < 256; octet++)
        {
            byte x = (byte)octet;
            foreach (bool user in new[] { false, true })
            {
                using Handshake method = At5(user, null);
                bool offered = x == 0 || (x == 2 && user);
                Assert.Equal(offered ? 2 : -(TunnelAbi.ErrorSocksMethod + x), method.Read([5, x]));
                Over(method, offered);
            }

            using (Handshake status = At5(true, "status"))
            {
                Assert.Equal(x == 0 ? 2 : -(TunnelAbi.ErrorSocksUser + x), status.Read([1, x]));
                Over(status, x == 0);
            }

            using (Handshake reply = At5(false, "reply"))
            {
                Assert.Equal(x == 0 ? 0 : -(TunnelAbi.ErrorSocks5 + x), reply.Read([5, x]));
                Over(reply, x == 0);
            }

            using (var four = new Handshake(TunnelAbi.Socks4, Octets("192.0.2.1"), 80, [], []))
            {
                Assert.NotEmpty(four.Write()!);
                Assert.Equal(x == 90 ? 0 : -(TunnelAbi.ErrorSocks4 + x), four.Read([0, x]));
                Over(four, x == 90);
            }
        }

        // After a refusal: no message, no answer.
        static void Over(Handshake socks, bool goesOn)
        {
            if (!goesOn)
            {
                Assert.Empty(socks.Write()!);
                Assert.Equal(0, socks.Read(Granted5));
                Assert.NotEqual(TunnelAbi.SocksOpen, socks.State);
            }
        }
    }

    /// <summary>A SOCKS 5 handshake brought to one of its answers.</summary>
    /// <param name="user">Whether a user name is given.</param>
    /// <param name="due">"status", "reply", or null: the method.</param>
    /// <returns>It; the caller disposes it.</returns>
    private static Handshake At5(bool user, string? due)
    {
        var socks = new Handshake(TunnelAbi.Socks5, Octets("h"), 80, user ? Octets("u") : [], []);
        Assert.NotEmpty(socks.Write()!);
        if (due != null)
        {
            Assert.Equal(2, socks.Read(due == "status" ? UserWanted : NoneRequired));
            Assert.NotEmpty(socks.Write()!);
        }

        return socks;
    }

    /// <summary>The first octet of an answer says whether it is one: 5 for SOCKS 5's method and reply, 0 for SOCKS 4's (4 is taken for
    /// the slip it is), and anything else - an HTTP server's "H", a TLS alert's 0x15 - is told at once. RFC 1929's own version is not
    /// looked at: "a STATUS field of X'00' indicates success". An address type there is none of cannot be skipped.</summary>
    [Fact]
    public void KnowsWhatIsNoSocks()
    {
        Platform.RequireLinuxX64();
        for (int octet = 0; octet < 256; octet++)
        {
            byte x = (byte)octet;
            using (Handshake method = At5(false, null))
            {
                Assert.Equal(x == 5 ? 0 : -TunnelAbi.ErrorSocksAnswer, method.Read([x]));
            }

            using (Handshake status = At5(true, "status"))
            {
                Assert.Equal(0, status.Read([x]));
                Assert.Equal(2, status.Read([x, 0]));
            }

            using (Handshake reply = At5(false, "reply"))
            {
                Assert.Equal(x == 5 ? 0 : -TunnelAbi.ErrorSocksAnswer, reply.Read([x]));
            }

            using (Handshake reply = At5(false, "reply"))
            {
                Assert.Equal(x is 1 or 3 or 4 ? 0 : -TunnelAbi.ErrorSocksAnswer, reply.Read([5, 0, 0, x, 9]));
            }

            using var four = new Handshake(TunnelAbi.Socks4, Octets("192.0.2.1"), 80, [], []);
            Assert.NotEmpty(four.Write()!);
            Assert.Equal(x is 0 or 4 ? 0 : -TunnelAbi.ErrorSocksAnswer, four.Read([x]));
        }
    }

    /// <summary>A hundred thousand random handshakes, ours beside <see cref="Model"/>: every version, names and addresses, users and
    /// passwords of every length, some with a NUL; servers that answer well, badly, too much or nonsense, their answers handed over in
    /// random pieces, each ending at a guard page. The same messages, the same verdicts, at the same octet.</summary>
    [Fact]
    public void AgreesWithTheModel()
    {
        Platform.RequireLinuxX64();
        var random = new Random(1928);
        int opened = 0, refused = 0, impossible = 0;
        for (int round = 0; round < 100_000; round++)
        {
            byte version = random.Next(8) switch { < 4 => TunnelAbi.Socks5, 4 => TunnelAbi.Socks4, 5 or 6 => TunnelAbi.Socks4A, _ => (byte)random.Next(256) };
            byte[]? address = null;
            byte[] host = new byte[Length(1)];
            switch (random.Next(4))
            {
                case 0:
                    address = new byte[4];
                    random.NextBytes(address);
                    host = Octets(new IPAddress(address).ToString());
                    break;
                case 1:
                    address = new byte[16];
                    random.NextBytes(address);
                    if (random.Next(2) == 0)
                    {
                        new byte[] { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255 }.CopyTo(address, 0);
                    }

                    host = Octets(random.Next(2) == 0 ? new IPAddress(address).ToString() : $"[{new IPAddress(address)}]");
                    break;
                default:
                    // (an "x" first: no address begins so)
                    for (int i = 0; i < host.Length; i++)
                    {
                        host[i] = i == 0 ? (byte)'x' : (byte)Name[random.Next(Name.Length)];
                    }

                    break;
            }

            byte[] user = random.Next(2) == 0 ? [] : new byte[Length(1)], password = user.Length == 0 && random.Next(20) != 0 ? [] : new byte[random.Next(3) == 0 ? 0 : Length(1)];
            random.NextBytes(user);
            random.NextBytes(password);
            if (version != TunnelAbi.Socks5 && random.Next(8) != 0)
            {
                password = [];
                user = [.. user.Select(o => o == 0 ? (byte)'0' : o)];
            }

            ushort port = random.Next(50) == 0 ? (ushort)0 : (ushort)random.Next(1, 65536);
            var model = new Model(version, address, host, port, user, password);
            using var socks = new Handshake(version, host, port, user, password);
            byte[]? first = socks.Write();
            Assert.Equal(model.Possible, first != null);
            if (first == null)
            {
                impossible++;
                continue;
            }

            Assert.Equal(model.Write(), first);
            while (true)
            {
                byte[] answer = Answer(model.Due, version);
                int cut = random.Next(answer.Length + 1), ours = 0, theirs = 0;
                do
                {
                    theirs = model.Read(answer[..cut]);
                    ours = socks.Read(answer.AsSpan(0, cut));
                    Assert.True(theirs == ours, $"round {round}: {ours} for {theirs}, {Convert.ToHexString(answer.AsSpan(0, cut))}");
                    cut += random.Next(1, 4);
                }
                while (ours == 0 && cut <= answer.Length);

                Assert.Equal(model.Due == "open", socks.State == TunnelAbi.SocksOpen);
                byte[] next = model.Write();
                Assert.Equal(next, socks.Write());
                if (next.Length == 0)
                {
                    opened += model.Due == "open" ? 1 : 0;
                    refused += model.Due == "over" ? 1 : 0;
                    break;                                              // (or the answer was cut short, and its rest never came)
                }
            }
        }

        // The generator reaches all three ends, or it proves nothing.
        Assert.True(opened > 15_000 && refused > 15_000 && impossible > 15_000, $"{opened} opened, {refused} refused, {impossible} impossible");

        // A length from least up, short ones and the bound's neighbours more often than the rest.
        int Length(int least) => random.Next(4) switch { 0 => random.Next(250, 260), 1 => random.Next(least, 256), _ => random.Next(least, 24) };

        // What a server says when this is due: right, mostly, with octets behind it at times; else anything.
        byte[] Answer(string due, byte v)
        {
            if (random.Next(12) == 0)
            {
                byte[] nonsense = new byte[random.Next(0, 40)];
                random.NextBytes(nonsense);
                return nonsense;
            }

            byte[] bound = new byte[random.Next(3) switch { 0 => 4, 1 => 16, _ => random.Next(1, 257) }];
            random.NextBytes(bound);
            byte type = 1;
            if (bound.Length == 16)
            {
                type = 4;
            }
            else if (bound.Length != 4)
            {
                type = 3;
                bound[0] = (byte)(bound.Length - 1);
            }

            byte verdict = random.Next(6) == 0 ? (byte)random.Next(256) : (byte)0;
            byte[] answer = due switch
            {
                "method" => [5, random.Next(2) == 0 ? (byte)2 : verdict],
                "status" => [(byte)random.Next(3), verdict],
                _ when v == TunnelAbi.Socks5 => [5, verdict, 0, type, .. bound, 1, 2],
                _ => [0, (byte)(90 + verdict), 1, 2, 3, 4, 5, 6],
            };
            return random.Next(4) == 0 ? [.. answer, 7, 7, 7] : answer;
        }
    }
}
