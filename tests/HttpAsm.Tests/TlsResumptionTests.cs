using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// Resumption and 0-RTT (M2 step 4e) between the engine's own client and server: tickets made,
/// sealed and saved; sessions resumed in every suite, after a retry, under another suite of the
/// ticket's hash, with a client certificate carried; the client's refusals of sessions it cannot
/// offer and the server's passing over of tickets it cannot take (expired, under a dropped or
/// unknown key, forged, of another hash or version, unauthenticated where a certificate is
/// required); key rotation; ticket counts and ticket_request; early data accepted, bounded,
/// rejected for each reason RFC 9846 4.3.10 and 8 give (and skipped, never aborted on); the
/// caller's own single-use store; RFC 8448 section 4 reproduced by the server octet for octet.
/// </summary>
public sealed unsafe class TlsResumptionTests
{
    /// <summary>The server's credential (P-256, made once for the tests).</summary>
    private static readonly TlsInteropTests.Credential ServerKey = TlsClientTests.Credential("p256");

    /// <summary>A client's credential, for client authentication (P-384).</summary>
    private static readonly TlsInteropTests.Credential ClientKey = TlsClientTests.Credential("p384");

    /// <summary>The group both sides use unless a test says otherwise (its draw is one scalar).</summary>
    private static readonly ushort[] X25519 = [TlsEngine.X25519];

    /// <summary>The suites by name, for the theories.</summary>
    /// <returns>The three suites.</returns>
    public static TheoryData<ushort> Suites() => [0x1301, 0x1302, 0x1303];

    /// <summary>A server of the tests' credential in a world, the configuration's 4e fields from
    /// <paramref name="settings"/>.</summary>
    /// <param name="settings">The 4e fields (a world's ServerSettings).</param>
    /// <param name="suites">The server's suites (null: the library's).</param>
    /// <param name="groups">Its groups (null: x25519).</param>
    /// <param name="flags">Its flags.</param>
    /// <param name="random">Its random source (null: random).</param>
    /// <returns>The harness.</returns>
    private static TlsServerHarness Server(ConfigSetter settings, ushort[]? suites = null, ushort[]? groups = null, uint flags = 0, RandomScript? random = null) =>
        new(ServerKey.Key, [ServerKey.Certificate], random, groups ?? X25519, suites, flags, configure: settings);

    /// <summary>A client in a world.</summary>
    /// <param name="settings">The 4e fields (a world's ClientSettings).</param>
    /// <param name="session">A session to offer, or null.</param>
    /// <param name="resume">client_init's flags.</param>
    /// <param name="suites">The client's suites (null: the library's).</param>
    /// <param name="groups">Its groups (null: x25519).</param>
    /// <param name="flags">Its configuration's flags.</param>
    /// <param name="authenticate">Whether it holds a key and chain for client authentication.</param>
    /// <param name="shares">Its first hello's shares (0: the library's default; 1 makes a client
    /// of two groups share only the first, so a server of the second asks for a retry).</param>
    /// <returns>The harness (started: check its InitAnswer).</returns>
    private static TlsClientHarness Client(ClientConfigSetter settings, byte[]? session = null, uint resume = 0, ushort[]? suites = null,
        ushort[]? groups = null, uint flags = 0, bool authenticate = false, uint shares = 0) =>
        new(authenticate ? ClientKey.Key : null, authenticate ? [ClientKey.Certificate] : null, groups: groups ?? X25519, suites: suites,
            flags: flags, shareCount: shares, configure: settings, session: session, resumeFlags: resume);

    /// <summary>A full handshake in a world, for its tickets: connected both ways, the client's
    /// sessions returned.</summary>
    /// <param name="world">The world.</param>
    /// <param name="settings">The server's 4e fields (null: the world's defaults).</param>
    /// <param name="suites">Both sides' suites.</param>
    /// <param name="serverFlags">The server's flags.</param>
    /// <param name="authenticate">Whether the client authenticates.</param>
    /// <returns>The sessions saved from every TICKET event.</returns>
    private static List<byte[]> Tickets(TlsTickets world, ConfigSetter? settings = null, ushort[]? suites = null, uint serverFlags = 0, bool authenticate = false)
    {
        using TlsServerHarness server = Server(settings ?? world.ServerSettings(), suites, flags: serverFlags);
        using TlsClientHarness client = Client(world.ClientSettings(), suites: suites, authenticate: authenticate);
        Assert.Equal(0, server.ConfigAnswer);
        Assert.Equal(0, client.InitAnswer);
        TlsPump.Seen seen = TlsPump.Run(client, server);
        Assert.True(seen.ClientConnected is not null && seen.ServerConnected is not null, $"client alert {seen.ClientAlert}, server alert {seen.ServerAlert}");
        return client.Sessions;
    }

    /// <summary>The record queued first in a client's output (its ClientHello), as a message.</summary>
    /// <param name="output">The client's output.</param>
    /// <returns>The ClientHello, its header included.</returns>
    private static byte[] FirstHello(byte[] output)
    {
        Assert.Equal(22, output[0]);
        int length = BinaryPrimitives.ReadUInt16BigEndian(output.AsSpan(3));
        return output[5..(5 + length)];
    }

    /// <summary>A pre_shared_key extension's offer (RFC 9846 4.3.11): its identities with their
    /// obfuscated ages, and its binders.</summary>
    /// <param name="data">The extension's data.</param>
    /// <returns>The identities and the binders, in order.</returns>
    private static (List<(byte[] Identity, uint Age)> Identities, List<byte[]> Binders) Offer(byte[] data)
    {
        var identities = new List<(byte[], uint)>();
        int end = 2 + BinaryPrimitives.ReadUInt16BigEndian(data);
        int at = 2;
        while (at < end)
        {
            int n = BinaryPrimitives.ReadUInt16BigEndian(data.AsSpan(at));
            identities.Add((data[(at + 2)..(at + 2 + n)], BinaryPrimitives.ReadUInt32BigEndian(data.AsSpan(at + 2 + n))));
            at += 2 + n + 4;
        }

        var binders = new List<byte[]>();
        int bindersEnd = at + 2 + BinaryPrimitives.ReadUInt16BigEndian(data.AsSpan(at));
        at += 2;
        while (at < bindersEnd)
        {
            binders.Add(data[(at + 1)..(at + 1 + data[at])]);
            at += 1 + data[at];
        }

        Assert.Equal(data.Length, bindersEnd);
        return (identities, binders);
    }

    /// <summary>Opens one of the engine's sealed tickets with .NET (tls/ticket.asm's format: the
    /// key's name, a salt, the state under ChaCha20-Poly1305 with a key of its own,
    /// HMAC-SHA256(secret, "httpasm ticket" || salt), a zero nonce, the name and salt as
    /// associated data, the tag).</summary>
    /// <param name="ticket">The ticket.</param>
    /// <param name="secret">The key's secret.</param>
    /// <returns>The state's 192 octets (4f's).</returns>
    internal static byte[] OpenTicket(byte[] ticket, byte[] secret)
    {
        Assert.Equal(TlsEngine.TicketLength, ticket.Length);
        int size = sizeof(TicketState);
        byte[] info = [.. "httpasm ticket"u8, .. ticket[16..32]];
        byte[] key = HMACSHA256.HashData(secret, info);
        byte[] state = new byte[size];
        using var aead = new ChaCha20Poly1305(key);
        aead.Decrypt(new byte[12], ticket[32..(32 + size)], ticket[(32 + size)..(48 + size)], state, ticket[..32]);
        return state;
    }

    /// <summary>Seals a state into a ticket of the engine's format under a key the test holds
    /// (a forged ticket, or one under a key the server lacks).</summary>
    /// <param name="state">The state's octets (192: 4f's).</param>
    /// <param name="name">The key's name.</param>
    /// <param name="secret">Its secret.</param>
    /// <returns>The ticket.</returns>
    internal static byte[] SealTicket(byte[] state, byte[] name, byte[] secret)
    {
        byte[] salt = RandomNumberGenerator.GetBytes(16);
        byte[] info = [.. "httpasm ticket"u8, .. salt];
        byte[] key = HMACSHA256.HashData(secret, info);
        byte[] sealedState = new byte[state.Length], tag = new byte[16];
        using var aead = new ChaCha20Poly1305(key);
        byte[] associated = [.. name, .. salt];
        aead.Encrypt(new byte[12], state, sealedState, tag, associated);
        return [.. name, .. salt, .. sealedState, .. tag];
    }

    /// <summary>A session with its ticket replaced (the header kept, the length set).</summary>
    /// <param name="session">The session.</param>
    /// <param name="ticket">The new ticket.</param>
    /// <returns>The forged session.</returns>
    private static byte[] WithTicket(byte[] session, byte[] ticket)
    {
        byte[] forged = [.. session[..TlsSession.Ticket], .. ticket];
        BitConverter.TryWriteBytes(forged.AsSpan(TlsSession.TicketLength), (ushort)ticket.Length);
        return forged;
    }

    /// <summary>
    /// A full handshake in each suite leaves the client two sessions (the server's default): each
    /// a header of 218 octets (version 3, no 0-RTT, the suite, a lifetime of 7,200 s, the client's
    /// clock as it came, a PSK of the hash's length, the server's record_size_limit (2^14 + 1: ours
    /// answered), the server leaf's SHA-256, the handshake's time, no server name, no protocol and
    /// - 6f - no validation: the flag clear, the identity's hash zeros)
    /// and the 240-octet ticket sealed under the current key; their PSKs and
    /// ticket_age_adds differ (a fresh value each: 4.7.1). The server drew each ticket's age_add (4)
    /// and salt (16) after the handshake's draws, the tickets coming after the client's Finished
    /// only (4.7.1-7's MAY, sending them with the server's Finished, not taken: the client could
    /// not have read them in the flight, which it would refuse). Resumed with the first: the hello
    /// offers psk_dhe_ke and the ticket last, its age
    /// obfuscated (the 5 s the clocks moved plus age_add); the server takes it with a key
    /// exchange still (the client's share, its own drawn) and no certificate: no CertificateVerify
    /// draw, no chain either side keeps; both report RESUMED, the client the leaf's hash the
    /// session carried, the server 1 (no client certificate behind it); one new ticket; data both
    /// ways.
    /// </summary>
    /// <param name="suite">The suite both sides offer.</param>
    [Theory]
    [MemberData(nameof(Suites))]
    [Requirement("RFC9846-4.7.1-1", "RFC9846-4.7.1-2#1", "RFC9846-4.7.1-2#4", "RFC9846-4.7.1-9.4.1", "RFC9846-2.2-5", "RFC9846-4.3.9-1",
        "RFC9846-4.3.9-2#1", "RFC9846-4.3.9-5.4.1", "RFC9846-4.3.11-8#1", "RFC9846-C.4-1#2", "RFC9846-C.4-1#3", "RFC9846-4.3.11-11#1",
        "RFC9846-4.7.1-7",
        // (M3 step 9d) forward secrecy in resumption: our client sends a key_share, our server takes psk_dhe_ke alone
        "RFC9325-3.4-6#1", "RFC9325-3.4-6#2")]
    public void ResumesInEverySuite(ushort suite)
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        byte[] leaf = SHA256.HashData(ServerKey.Certificate);
        int hashLength = suite == 0x1302 ? 48 : 32;
        List<byte[]> sessions;
        using (TlsServerHarness server = Server(world.ServerSettings(), [suite]))
        using (TlsClientHarness client = Client(world.ClientSettings(), suites: [suite]))
        {
            TlsPump.Seen seen = TlsPump.Run(client, server);
            Assert.Equal(0u, seen.ClientConnected);
            Assert.Equal(0u, seen.ServerConnected);
            // (M2 step 6c) the two tickets packed in one record: one TICKET event of two
            Assert.Equal([2u], seen.Client.Where(r => r.Event.Kind == TlsEngine.EventTicket).Select(r => (uint)r.Event.Length).ToArray());
            Assert.Equal([32, 32, 32, 4, 16, 4, 16], server.Random.Lengths);
            Assert.Equal(0, client.Resumed().Answer);
            Assert.Equal(0, server.Resumed().Answer);
            sessions = client.Sessions;
        }

        Assert.Equal(2, sessions.Count);
        foreach (byte[] s in sessions)
        {
            Assert.Equal(TlsEngine.SessionHeader + TlsEngine.TicketLength, s.Length);
            Assert.Equal(3, s[TlsSession.Version]);
            Assert.Equal(16385, BitConverter.ToUInt16(s, TlsSession.Limit));
            Assert.Equal(new byte[96], s[TlsSession.ServerName..(TlsSession.Identity + 32)]);
            Assert.Equal(0, s[TlsSession.Flags]);
            Assert.Equal(suite, BitConverter.ToUInt16(s, TlsSession.Suite));
            Assert.Equal(7200u, BitConverter.ToUInt32(s, TlsSession.Lifetime));
            Assert.Equal(0u, BitConverter.ToUInt32(s, TlsSession.Early));
            Assert.Equal(world.Client.Now, BitConverter.ToUInt64(s, TlsSession.Received));
            Assert.Equal(world.Client.Now, BitConverter.ToUInt64(s, TlsSession.Authenticated));
            Assert.Equal(hashLength, s[TlsSession.PskLength]);
            Assert.Equal(leaf, s[TlsSession.Leaf..(TlsSession.Leaf + 32)]);
            Assert.Equal(world.Added[^1].Name, TlsSession.TicketOf(s)[..16]);
        }

        Assert.NotEqual(TlsSession.PskOf(sessions[0]), TlsSession.PskOf(sessions[1]));
        Assert.NotEqual(BitConverter.ToUInt32(sessions[0], TlsSession.AgeAdd), BitConverter.ToUInt32(sessions[1], TlsSession.AgeAdd));

        world.Client.Now += 5000;
        world.Server.Now += 5000;
        using (TlsServerHarness server = Server(world.ServerSettings(), [suite]))
        using (TlsClientHarness client = Client(world.ClientSettings(), sessions[0], suites: [suite]))
        {
            Assert.Equal(0, client.InitAnswer);
            Assert.Equal([32, 32, 32], client.Random.Lengths);
            var extensions = TlsClientTests.Extensions(FirstHello(client.Peek()));
            Assert.Equal(41, extensions[^1].Type);
            Assert.Equal([1, 1], extensions.Single(e => e.Type == 45).Data);          // psk_dhe_ke alone
            Assert.DoesNotContain(extensions, e => e.Type == 42);                     // no 0-RTT asked
            (var identities, var binders) = Offer(extensions[^1].Data);
            Assert.Equal(TlsSession.TicketOf(sessions[0]), Assert.Single(identities).Identity);
            Assert.Equal(unchecked(5000u + BitConverter.ToUInt32(sessions[0], TlsSession.AgeAdd)), identities[0].Age);
            Assert.Equal(hashLength, Assert.Single(binders).Length);

            TlsPump.Seen seen = TlsPump.Run(client, server);
            Assert.True(seen.ClientConnected == TlsEngine.EventResumed, $"client {seen.ClientConnected}, alerts {seen.ClientAlert}/{seen.ServerAlert}");
            Assert.Equal(TlsEngine.EventResumed, seen.ServerConnected);
            Assert.Equal([32, 32, 4, 16], server.Random.Lengths);
            (int answer, byte[] carried) = client.Resumed();
            Assert.Equal(2, answer);
            Assert.Equal(leaf, carried);
            Assert.Equal(1, server.Resumed().Answer);
            Assert.Equal(new byte[32], server.Resumed().Leaf);
            Assert.Equal(-1, client.PeerCount());
            Assert.Equal(-1, server.PeerCount());
            Assert.Equal(suite, (ushort)client.Negotiated().Suite);
            byte[] renewed = Assert.Single(client.Sessions);
            Assert.Equal(leaf, renewed[TlsSession.Leaf..(TlsSession.Leaf + 32)]);

            Exchange(client, server, RandomNumberGenerator.GetBytes(30_000));
        }
    }

    /// <summary>Sends data through an engine pair both ways, whole: a send takes what the output
    /// span holds (a connection's output_min is its handshake's, a few KiB), so each round's
    /// output goes across and the rest follows, until all of it arrived as DATA events.</summary>
    /// <param name="client">The client.</param>
    /// <param name="server">The server.</param>
    /// <param name="data">The data, sent each way.</param>
    internal static void Exchange(TlsClientHarness client, TlsServerHarness server, byte[] data)
    {
        var atServer = new List<byte>();
        for (int at = 0; at < data.Length;)
        {
            long n = client.Send(data.AsSpan(at));
            Assert.True(n > 0, $"the client's send took {n} with its output drained");
            at += (int)n;
            atServer.AddRange(server.ReceiveAll(client.TakeOutput()).Where(r => r.Event.Kind == TlsEngine.EventData).SelectMany(r => r.Data));
        }

        Assert.Equal(data, atServer.ToArray());
        var atClient = new List<byte>();
        for (int at = 0; at < data.Length;)
        {
            long n = server.Send(data.AsSpan(at));
            Assert.True(n > 0, $"the server's send took {n} with its output drained");
            at += (int)n;
            atClient.AddRange(client.ReceiveAll(server.TakeOutput()).Where(r => r.Event.Kind == TlsEngine.EventData).SelectMany(r => r.Data));
        }

        Assert.Equal(data, atClient.ToArray());
    }

    /// <summary>
    /// The age a client offers (4.3.11.1: the time since it received the ticket, in milliseconds),
    /// under each kind of clock. A floored clock (the library's, httpasm_tls_time: its readings
    /// differ by D, up to 1 ms over the true age) offers D - 1 - never over the true age, since
    /// servers judge it against their own view and GnuTLS refuses the 0-RTT of a client whose age
    /// is the larger - with the edges: a clock that has not moved (D 0), or moved 1 ms, offers 0,
    /// never a wrapped -1. A clock declared exact (HTTPASM_TLS_CLIENT_EXACT_CLOCK: a simulated
    /// one) offers D itself. Either way a clock gone back offers 0 (the ticket stays usable: no
    /// age yet). Each age read from the hello's pre_shared_key, its ticket_age_add taken off.
    /// </summary>
    [Fact]
    [Requirement("RFC9846-4.3.11.1-1")]
    public void OffersATicketAgeNeverOverTheTrueAge()
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        List<byte[]> sessions = Tickets(world, world.ServerSettings());
        uint ageAdd = BitConverter.ToUInt32(sessions[0], TlsSession.AgeAdd);
        ulong received = world.Client.Now;
        foreach (bool exact in new[] { false, true })
        {
            foreach ((long move, uint floored, uint exactAge) in new[] { (0L, 0u, 0u), (1L, 0u, 1u), (2L, 1u, 2u), (5_000L, 4_999u, 5_000u), (-1_000L, 0u, 0u) })
            {
                world.Client.Now = (ulong)((long)received + move);
                ClientConfigSetter settings = c =>
                {
                    world.ClientSettings()(c);
                    if (!exact)
                    {
                        c->Flags &= ~TlsEngine.ClientExactClock;              // as the library's own clock is
                    }
                };
                using TlsClientHarness client = Client(settings, sessions[0]);
                Assert.Equal(0, client.InitAnswer);
                var extensions = TlsClientTests.Extensions(FirstHello(client.Peek()));
                Assert.Equal(41, extensions[^1].Type);
                (var identities, _) = Offer(extensions[^1].Data);
                uint age = unchecked(Assert.Single(identities).Age - ageAdd), expected = exact ? exactAge : floored;
                Assert.True(age == expected, $"{(exact ? "exact" : "floored")} clock moved {move} ms: age {age}, expected {expected}");
            }
        }

        world.Client.Now = received;
    }

    /// <summary>
    /// The ticket opened with .NET under the current key's secret holds the state the C header
    /// documents: version 2, no flags, the suite, the age_add the client saved, the server's clock
    /// as created, the lifetime, no 0-RTT allowance, no client leaf, the reserved octets zero, and
    /// the PSK the client derived on its side (the two ends agree on the resumption secret).
    /// With max_early_data configured, the state carries the allowance and its flag, and the
    /// client's session the same.
    /// </summary>
    [Fact]
    [Requirement("RFC9846-4.7.1-9.8.1", "RFC9846-4.7.1-4")]
    public void SealsItsTicketsAsDocumented()
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        foreach (uint early in new[] { 0u, 4096u })
        {
            byte[] session = Tickets(world, world.ServerSettings(maxEarlyData: early), [0x1302])[0];
            byte[] state = OpenTicket(TlsSession.TicketOf(session), world.Added[^1].Secret);
            Assert.Equal(TlsEngine.TicketVersion, state[0]);
            Assert.Equal(early == 0 ? 0 : TlsEngine.TicketEarlyData, state[1]);
            Assert.Equal(0x1302, BitConverter.ToUInt16(state, 2));
            Assert.Equal(BitConverter.ToUInt32(session, TlsSession.AgeAdd), BitConverter.ToUInt32(state, 4));
            Assert.Equal(world.Server.Now, BitConverter.ToUInt64(state, 8));
            Assert.Equal(7200u, BitConverter.ToUInt32(state, 16));
            Assert.Equal(early, BitConverter.ToUInt32(state, 20));
            Assert.True(state.AsSpan(24, 32).IndexOfAnyExcept((byte)0) < 0, "no client leaf");
            Assert.Equal(world.Server.Now, BitConverter.ToUInt64(state, 56));             // authenticated: this handshake
            Assert.True(state.AsSpan(64, 64).IndexOfAnyExcept((byte)0) < 0, "no server name, no protocol (4f)");
            Assert.True(state.AsSpan(128, 16).IndexOfAnyExcept((byte)0) < 0, "reserved");
            Assert.Equal(TlsSession.PskOf(session), state[144..192]);
            Assert.Equal(early == 0 ? 0 : TlsEngine.TicketEarlyData, session[TlsSession.Flags]);
            Assert.Equal(early, BitConverter.ToUInt32(session, TlsSession.Early));
        }
    }

    /// <summary>
    /// A resumption with a HelloRetryRequest between (the server's one group, secp256r1, which the
    /// client supports but shared none of), the client offering 0-RTT (its one change_cipher_spec
    /// right after the first hello): the second hello, alone (no second change_cipher_spec), offers
    /// the same ticket again with no early_data, its binder over message_hash, the retry and the
    /// second hello (4.3.11.2), which the server validates; resumed, 0-RTT rejected.
    /// </summary>
    [Fact]
    [Requirement("RFC9846-4.3.11-8#1")]
    public void ResumesAfterARetry()
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        byte[] session = Tickets(world, world.ServerSettings(maxEarlyData: 1000))[0];
        using TlsServerHarness server = Server(world.ServerSettings(maxEarlyData: 1000), groups: [TlsEngine.Secp256r1]);
        using TlsClientHarness client = Client(world.ClientSettings(), session, groups: [TlsEngine.X25519, TlsEngine.Secp256r1], resume: TlsEngine.ResumeEarlyData,
            shares: 1);
        byte[] first = client.TakeOutput();
        Assert.All(server.ReceiveAll(first), r => Assert.True(r.Answer > 0, $"alert {r.Event.Alert}"));
        Assert.All(client.ReceiveAll(server.TakeOutput()), r => Assert.True(r.Answer > 0, $"alert {r.Event.Alert}"));
        byte[] second = client.Peek();
        Assert.Equal(22, second[0]);                                           // (the change_cipher_spec went with the 0-RTT offer)
        var extensions = TlsClientTests.Extensions(FirstHello(second));
        Assert.Equal(41, extensions[^1].Type);
        Assert.Equal(TlsSession.TicketOf(session), Assert.Single(Offer(extensions[^1].Data).Identities).Identity);
        Assert.DoesNotContain(extensions, e => e.Type == 42);                 // no early_data in a second hello
        TlsPump.Seen seen = TlsPump.Run(client, server);
        Assert.True(seen.ServerConnected == (TlsEngine.EventResumed | TlsEngine.EventEarlyRejected), $"server {seen.ServerConnected}, alerts {seen.ClientAlert}/{seen.ServerAlert}");
        Assert.Equal(TlsEngine.EventResumed | TlsEngine.EventEarlyRejected, seen.ClientConnected);
        Assert.Equal(TlsEngine.Secp256r1, (ushort)client.Negotiated().Group);
    }

    /// <summary>
    /// A ticket resumes under any suite of its hash (4.7.1-4): one of AES-128-GCM-SHA256 resumes
    /// under ChaCha20-Poly1305-SHA256 when that is the server's one suite. A server whose only suite
    /// is of another hash passes the PSK over (4.3.11: a compatible PSK, or none) and completes a
    /// full handshake. A client configured with no suite of the session's hash refuses to offer it
    /// (-2, nothing written).
    /// </summary>
    [Fact]
    [Requirement("RFC9846-4.7.1-4", "RFC9846-4.3.11-5#2", "RFC9846-4.3.11-7#2", "RFC9846-4.2.2-7.8.1#2")]
    public void ResumesOnlyUnderASuiteOfTheTicketsHash()
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        List<byte[]> sessions = Tickets(world, suites: [0x1301]);
        using (TlsServerHarness server = Server(world.ServerSettings(), [0x1303]))
        using (TlsClientHarness client = Client(world.ClientSettings(), sessions[0], suites: [0x1303, 0x1301, 0x1302]))
        {
            TlsPump.Seen seen = TlsPump.Run(client, server);
            Assert.Equal(TlsEngine.EventResumed, seen.ClientConnected);
            Assert.Equal(0x1303u, client.Negotiated().Suite);
        }

        using (TlsServerHarness server = Server(world.ServerSettings(), [0x1302]))
        using (TlsClientHarness client = Client(world.ClientSettings(), sessions[1], suites: [0x1301, 0x1302]))
        {
            TlsPump.Seen seen = TlsPump.Run(client, server);
            Assert.Equal(0u, seen.ClientConnected);
            Assert.Equal(0u, seen.ServerConnected);
            Assert.Equal([ServerKey.Certificate], client.PeerChain());
        }

        using (TlsClientHarness client = Client(world.ClientSettings(), sessions[1], suites: [0x1302]))
        {
            Assert.Equal(-2, client.InitAnswer);
            Assert.Equal(0, client.Queued);
            Assert.Empty(client.Random.Lengths);
        }
    }

    /// <summary>
    /// The sessions client_init refuses with -2, nothing written (no draw, nothing queued): none to
    /// judge without a clock; one cut short, of another version, whose ticket length disagrees
    /// with its octets, of an unknown suite, whose PSK is not its hash's length, with an empty
    /// ticket or one past 4,096 octets; past its lifetime by the client's clock, or past seven days
    /// whatever its lifetime says (4.7.1). Exactly at its lifetime, or "received later" than now (a
    /// clock set back: an age of 0), it is offered.
    /// </summary>
    [Fact]
    [Requirement("RFC9846-4.7.1-9.2.1#2", "RFC9149-6-1#2", "RFC9846-4.3.11.1-1")]
    public void RefusesASessionItCannotOffer()
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        byte[] session = Tickets(world)[0];
        static byte[] Edit(byte[] s, Action<byte[]> edit)
        {
            byte[] copy = (byte[])s.Clone();
            edit(copy);
            return copy;
        }

        int Answer(byte[] offered, ClientConfigSetter? settings = null)
        {
            using TlsClientHarness client = Client(settings ?? world.ClientSettings(), offered);
            if (client.InitAnswer == -2)
            {
                Assert.Equal(0, client.Queued);
                Assert.Empty(client.Random.Lengths);
            }

            return client.InitAnswer;
        }

        Assert.Equal(-2, Answer(session, c => { }));                                                  // no clock
        Assert.Equal(-2, Answer(session[..TlsSession.Ticket]));
        Assert.Equal(-2, Answer(session[..^1]));
        Assert.Equal(-2, Answer([.. session, 0]));
        Assert.Equal(-2, Answer(Edit(session, s => s[TlsSession.Version] = 1)));                     // 4e's
        Assert.Equal(-2, Answer(Edit(session, s => s[TlsSession.Version] = 2)));                     // 4f's (6f's is 3)
        Assert.Equal(-2, Answer(Edit(session, s => s[TlsSession.Version] = 4)));
        Assert.Equal(-2, Answer(Edit(session, s => s[TlsSession.Suite] = 0x04)));                    // 0x1304
        Assert.Equal(-2, Answer(Edit(session, s => s[TlsSession.PskLength] = 48)));
        Assert.Equal(-2, Answer(WithTicket(session, [])));
        Assert.Equal(-2, Answer(WithTicket(session, new byte[4097])));
        Assert.Equal(0, Answer(WithTicket(session, new byte[4096])));
        ulong received = BitConverter.ToUInt64(session, TlsSession.Received);
        world.Client.Now = received + (7200 * 1000);
        Assert.Equal(0, Answer(session));
        world.Client.Now = received + (7200 * 1000) + 1;
        Assert.Equal(-2, Answer(session));
        byte[] forever = Edit(session, s => BitConverter.TryWriteBytes(s.AsSpan(TlsSession.Lifetime), uint.MaxValue));
        world.Client.Now = received + (604_800ul * 1000);
        Assert.Equal(0, Answer(forever));
        world.Client.Now = received + (604_800ul * 1000) + 1;
        Assert.Equal(-2, Answer(forever));
        world.Client.Now = received - 60_000;
        Assert.Equal(0, Answer(session));
    }

    /// <summary>
    /// The server judges a ticket's lifetime by its own clock: past it (the client's clock still
    /// within it, so the client offers), the PSK is passed over and a full handshake follows; a
    /// configuration's shorter lifetime makes shorter tickets (4.7.1: a server MAY); a ticket
    /// created "after" the server's now (another server's skew) counts as just issued.
    /// </summary>
    [Fact]
    [Requirement("RFC9846-4.7.1-9.2.1#4", "RFC9846-4.3.11-7#2")]
    public void TakesOnlyTicketsWithinTheirLifetime()
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        List<byte[]> sessions = Tickets(world, world.ServerSettings(lifetime: 60));
        Assert.Equal(60u, BitConverter.ToUInt32(sessions[0], TlsSession.Lifetime));
        world.Server.Now += 60_001;
        using (TlsServerHarness server = Server(world.ServerSettings()))
        using (TlsClientHarness client = Client(world.ClientSettings(), sessions[0]))
        {
            Assert.Equal(0, client.InitAnswer);
            Assert.Equal(0u, TlsPump.Run(client, server).ServerConnected);
        }

        world.Server.Now -= 120_000;                                          // the ticket's creation is now ahead
        using (TlsServerHarness server = Server(world.ServerSettings()))
        using (TlsClientHarness client = Client(world.ClientSettings(), sessions[1]))
        {
            Assert.Equal(TlsEngine.EventResumed, TlsPump.Run(client, server).ServerConnected);
        }
    }

    /// <summary>
    /// RFC 9846 4.7.1-15 (RECOMMENDED: a limit on the keying material's total lifetime, counted from
    /// the peer's online signature): a chain of resumptions stays within seven days of the full
    /// handshake that authenticated the server. With tickets of a week's lifetime, a resumption six
    /// days on gets a ticket of one day (what is left), carrying the first handshake's time in its
    /// sealed state and in the client's session. A week and a second on, the client refuses that
    /// session (-2) though its lifetime, forged, says a week; at exactly a week it still offers it.
    /// The server passes over a ticket whose state was authenticated a week and a millisecond ago
    /// (sealed under its own key, created now, its lifetime fresh), takes one a day old, and takes
    /// one exactly a week old, or with less than a second left, but sends no ticket after it.
    /// </summary>
    [Fact]
    [Requirement("RFC9846-4.7.1-15")]
    public void BoundsAResumptionChainToSevenDays()
    {
        Platform.RequireLinuxX64();
        const ulong day = 86_400_000;
        using var world = new TlsTickets();
        ulong start = world.Server.Now;
        byte[] first = Tickets(world, world.ServerSettings(lifetime: 604_800))[0];
        Assert.Equal(start, BitConverter.ToUInt64(first, TlsSession.Authenticated));
        world.Server.Now = world.Client.Now = start + (6 * day);
        byte[] second;
        using (TlsServerHarness server = Server(world.ServerSettings(lifetime: 604_800)))
        using (TlsClientHarness client = Client(world.ClientSettings(), first))
        {
            Assert.Equal(TlsEngine.EventResumed, TlsPump.Run(client, server).ServerConnected);
            second = Assert.Single(client.Sessions);
        }

        Assert.Equal(86_400u, BitConverter.ToUInt32(second, TlsSession.Lifetime));
        Assert.Equal(start, BitConverter.ToUInt64(second, TlsSession.Authenticated));
        (byte[] name, byte[] secret) = world.Added[^1];
        byte[] state = OpenTicket(TlsSession.TicketOf(second), secret);
        Assert.Equal(start, BitConverter.ToUInt64(state, 56));
        Assert.Equal(86_400u, BitConverter.ToUInt32(state, 16));

        // the client: a week and a second past the first handshake, refused whatever the lifetime
        byte[] stretched = (byte[])second.Clone();
        BitConverter.TryWriteBytes(stretched.AsSpan(TlsSession.Lifetime), 604_800u);
        world.Client.Now = start + (7 * day) + 1000;
        using (TlsClientHarness client = Client(world.ClientSettings(), stretched))
        {
            Assert.Equal(-2, client.InitAnswer);
        }

        world.Client.Now = start + (7 * day);
        using (TlsClientHarness client = Client(world.ClientSettings(), stretched))
        {
            Assert.Equal(0, client.InitAnswer);
        }

        // the server: states sealed under its own key, created now with a fresh lifetime, their
        // authentication a week and a millisecond, a day, and exactly a week old
        world.Server.Now = world.Client.Now = start + (8 * day);
        (bool Resumed, int Tickets) Offer(ulong age)
        {
            byte[] aged = (byte[])state.Clone();
            BitConverter.TryWriteBytes(aged.AsSpan(8), world.Server.Now);
            BitConverter.TryWriteBytes(aged.AsSpan(16), 7200u);
            BitConverter.TryWriteBytes(aged.AsSpan(56), world.Server.Now - age);
            byte[] offered = WithTicket(second, SealTicket(aged, name, secret));
            BitConverter.TryWriteBytes(offered.AsSpan(TlsSession.Authenticated), world.Client.Now);   // (the client's own check passes)
            BitConverter.TryWriteBytes(offered.AsSpan(TlsSession.Received), world.Client.Now);
            using TlsServerHarness server = Server(world.ServerSettings(lifetime: 604_800));
            using TlsClientHarness client = Client(world.ClientSettings(), offered);
            TlsPump.Seen seen = TlsPump.Run(client, server);
            Assert.True(seen.ServerConnected is not null, $"alerts {seen.ClientAlert}/{seen.ServerAlert}");
            return (seen.ServerConnected == TlsEngine.EventResumed, client.Sessions.Count);
        }

        Assert.Equal((false, 2), Offer((7 * day) + 1));
        Assert.Equal((true, 1), Offer(day));
        Assert.Equal((true, 0), Offer((7 * day) - 500));            // (less than a second left: no ticket)
        Assert.Equal((true, 0), Offer(7 * day));
    }

    /// <summary>
    /// Key rotation: tickets sealed under a key resume while it is current and after the next key
    /// is added (it is kept for opening), and new tickets carry the new key's name; one more key
    /// drops it, and its tickets get a full handshake (an unknown PSK is ignored, 4.3.11) while the
    /// middle key's still resume.
    /// </summary>
    [Fact]
    [Requirement("RFC9846-4.3.11-7#1", "RFC9846-4.3.11-7#2")]
    public void RotatesItsTicketKeys()
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        List<byte[]> first = Tickets(world);
        byte[] middle = world.Rotate();
        List<byte[]> second = Tickets(world);
        Assert.Equal(middle, TlsSession.TicketOf(second[0])[..16]);
        bool Resumes(byte[] session)
        {
            using TlsServerHarness server = Server(world.ServerSettings());
            using TlsClientHarness client = Client(world.ClientSettings(), session);
            TlsPump.Seen seen = TlsPump.Run(client, server);
            Assert.True(seen.ServerConnected is not null, $"alerts {seen.ClientAlert}/{seen.ServerAlert}");
            return seen.ServerConnected == TlsEngine.EventResumed;
        }

        Assert.True(Resumes(first[0]));
        world.Rotate();
        Assert.False(Resumes(first[1]));
        Assert.True(Resumes(second[0]));
    }

    /// <summary>
    /// Tickets that are not the server's own are passed over, each a full handshake and never a
    /// failure: one sealed under a key the server never held, one whose tag fails (a flipped
    /// octet), one of another length (a ticket cut by an octet), and a state of another version
    /// sealed under the server's own key (a later release's format) - the PSK in each is the
    /// session's, so only the ticket decides.
    /// </summary>
    [Fact]
    [Requirement("RFC9846-4.3.11-7#1", "RFC9846-4.3.11-7#2")]
    public void PassesOverTicketsNotItsOwn()
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        byte[] session = Tickets(world)[0];
        byte[] ticket = TlsSession.TicketOf(session);
        byte[] state = OpenTicket(ticket, world.Added[^1].Secret);
        byte[] flipped = (byte[])ticket.Clone();
        flipped[100] ^= 1;
        byte[] otherVersion = (byte[])state.Clone();
        otherVersion[0] = 1;                                // (4e's, before 4f's version 2)
        byte[][] forged =
        [
            SealTicket(state, RandomNumberGenerator.GetBytes(16), RandomNumberGenerator.GetBytes(32)),
            flipped,
            ticket[..^1],
            SealTicket(otherVersion, world.Added[^1].Name, world.Added[^1].Secret),
        ];
        foreach (byte[] t in forged)
        {
            using TlsServerHarness server = Server(world.ServerSettings());
            using TlsClientHarness client = Client(world.ClientSettings(), WithTicket(session, t));
            Assert.Equal(0, client.InitAnswer);
            TlsPump.Seen seen = TlsPump.Run(client, server);
            Assert.True(seen.ServerConnected == 0u && seen.ClientConnected == 0u, $"ticket of {t.Length}: {seen.ServerConnected}, alerts {seen.ClientAlert}/{seen.ServerAlert}");
        }

        // the same state sealed under the server's own key again (a new salt): it resumes
        using (TlsServerHarness server = Server(world.ServerSettings()))
        using (TlsClientHarness client = Client(world.ClientSettings(), WithTicket(session, SealTicket(state, world.Added[^1].Name, world.Added[^1].Secret))))
        {
            Assert.Equal(TlsEngine.EventResumed, TlsPump.Run(client, server).ServerConnected);
        }
    }

    /// <summary>
    /// Client authentication carried by a ticket: a server that requires a client certificate
    /// issues tickets recording the client leaf's SHA-256 (the state's CLIENT_AUTH flag), and
    /// resumes them without a CertificateRequest (none in a PSK handshake's flight), reporting
    /// the leaf's hash (resumed 2). A ticket issued without a client certificate is passed over by
    /// a server that requires one (it shares the keys): a full handshake with the request follows,
    /// the client's certificate taken.
    /// </summary>
    [Fact]
    [Requirement("RFC9846-4.3.11-7#2", "RFC9846-4.4.2-6#1")]
    public void CarriesTheClientsCertificateIntoResumption()
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        byte[] clientLeaf = SHA256.HashData(ClientKey.Certificate);
        byte[] authenticated = Tickets(world, serverFlags: TlsEngine.ClientAuthRequire, authenticate: true)[0];
        byte[] state = OpenTicket(TlsSession.TicketOf(authenticated), world.Added[^1].Secret);
        Assert.Equal(TlsEngine.TicketClientAuth, state[1]);
        Assert.Equal(clientLeaf, state[24..56]);
        using (TlsServerHarness server = Server(world.ServerSettings(), flags: TlsEngine.ClientAuthRequire))
        using (TlsClientHarness client = Client(world.ClientSettings(), authenticated, authenticate: true))
        {
            TlsPump.Seen seen = TlsPump.Run(client, server);
            Assert.Equal(TlsEngine.EventResumed, seen.ServerConnected);
            (int answer, byte[] leaf) = server.Resumed();
            Assert.Equal(2, answer);
            Assert.Equal(clientLeaf, leaf);
            Assert.Equal([32, 32, 4, 16], server.Random.Lengths);
            // the new ticket carries the same leaf on
            byte[] renewed = OpenTicket(TlsSession.TicketOf(Assert.Single(client.Sessions)), world.Added[^1].Secret);
            Assert.Equal(clientLeaf, renewed[24..56]);
        }

        byte[] anonymous = Tickets(world)[0];
        using (TlsServerHarness server = Server(world.ServerSettings(), flags: TlsEngine.ClientAuthRequire))
        using (TlsClientHarness client = Client(world.ClientSettings(), anonymous, authenticate: true))
        {
            TlsPump.Seen seen = TlsPump.Run(client, server);
            Assert.Equal(0u, seen.ServerConnected);
            Assert.Equal([ClientKey.Certificate], server.PeerChain());
        }
    }

    /// <summary>
    /// A resumed connection may still ask for the client's certificate after its handshake (RFC
    /// 9846 4.4.2: a server authenticating with a resumption PSK sends no CertificateRequest in
    /// the main handshake, but MAY in post-handshake authentication when the client offered it):
    /// a server that requests certificates resumes an anonymous ticket with no request in its
    /// flight (no chain kept), then its post-handshake request is answered with the client's
    /// certificate - AUTHENTICATED, the chain the client's - and data flows after it.
    /// </summary>
    [Fact]
    [Requirement("RFC9846-4.4.2-6#2", "RFC9846-4.4.2-6#1")]
    public void AsksForACertificateAfterAResumption()
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        byte[] session = Tickets(world)[0];
        using TlsServerHarness server = Server(world.ServerSettings(), flags: TlsEngine.ClientAuthRequest);
        using TlsClientHarness client = Client(world.ClientSettings(), session, flags: TlsEngine.ClientPostAuth, authenticate: true);
        TlsPump.Seen seen = TlsPump.Run(client, server);
        Assert.Equal(TlsEngine.EventResumed, seen.ServerConnected);
        Assert.Empty(server.PeerChain());
        Assert.Equal(0, server.RequestCertificate());
        TlsPump.Seen after = TlsPump.Run(client, server);
        Assert.True(after.ServerSaw(TlsEngine.EventAuthenticated), $"alerts {after.ClientAlert}/{after.ServerAlert}");
        Assert.Equal([ClientKey.Certificate], server.PeerChain());
    }

    /// <summary>
    /// (M2 step 6c) A server's tickets go packed, HTTPASM_TLS_TICKETS_PENDING (4) to a record at
    /// most - what a client of ours keeps from one record: 2 tickets in one record, 5 in two (4 and
    /// 1), 8 in two (4 and 4), each record one TICKET event of that many on the client, every
    /// ticket saved as a session. (A record each before: BoGo's packing check refused a handshake
    /// record not full followed by another.)
    /// </summary>
    /// <param name="tickets">The configuration's tickets after a full handshake.</param>
    /// <param name="events">The TICKET events' counts the client sees, in order.</param>
    [Theory]
    [InlineData(2, new uint[] { 2 })]
    [InlineData(5, new uint[] { 4, 1 })]
    [InlineData(8, new uint[] { 4, 4 })]
    public void PacksItsTicketsFourToARecord(int tickets, uint[] events)
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        using TlsServerHarness server = Server(world.ServerSettings(tickets: (byte)tickets));
        using TlsClientHarness client = Client(world.ClientSettings());
        TlsPump.Seen seen = TlsPump.Run(client, server);
        Assert.True(seen.ClientConnected is not null && seen.ServerConnected is not null, $"client alert {seen.ClientAlert}, server alert {seen.ServerAlert}");
        Assert.Equal(events, seen.Client.Where(r => r.Event.Kind == TlsEngine.EventTicket).Select(r => (uint)r.Event.Length));
        Assert.Equal(tickets, client.Sessions.Count);
        Assert.Equal(tickets, client.Sessions.Select(TlsSession.TicketOf).Select(Convert.ToHexString).Distinct().Count());
    }

    /// <summary>
    /// The ticket counts: the configuration's tickets after a full handshake (here 5, then 8, the
    /// most) and tickets_resumed after a resumed one (3); a count over 8 is refused by config init.
    /// A client's ticket_request (RFC 9149) lowers them: new_session_count 1 makes one ticket after
    /// a full handshake, resumption_count 0 none after a resumed one; a request for more than the
    /// configuration's gets the configuration's.
    /// </summary>
    [Fact]
    [Requirement("RFC9149-3-3", "RFC9149-3-6", "RFC9149-3-8#1", "RFC9149-3-8#2", "RFC9846-4.7.1-2#4")]
    public void CountsItsTicketsAndHonorsTicketRequest()
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        Assert.Equal(5, Tickets(world, world.ServerSettings(tickets: 5)).Count);
        List<byte[]> eight = Tickets(world, world.ServerSettings(tickets: 8, resumed: 3));
        Assert.Equal(8, eight.Count);
        using (TlsServerHarness refused = Server(world.ServerSettings(tickets: 9)))
        {
            Assert.Equal(-1, refused.ConfigAnswer);
        }

        int Count(ClientConfigSetter settings, uint flags, byte[]? session, ConfigSetter serverSettings)
        {
            using TlsServerHarness server = Server(serverSettings);
            using TlsClientHarness client = Client(settings, session, flags: flags);
            TlsPump.Seen seen = TlsPump.Run(client, server);
            Assert.True(seen.ClientConnected is not null, $"alerts {seen.ClientAlert}/{seen.ServerAlert}");
            return client.Sessions.Count;
        }

        Assert.Equal(3, Count(world.ClientSettings(), 0, eight[0], world.ServerSettings(tickets: 8, resumed: 3)));
        Assert.Equal(1, Count(world.ClientSettings(true, 1, 0), TlsEngine.ClientTicketRequest, null, world.ServerSettings()));
        Assert.Equal(0, Count(world.ClientSettings(true, 1, 0), TlsEngine.ClientTicketRequest, eight[1], world.ServerSettings(resumed: 3)));
        Assert.Equal(2, Count(world.ClientSettings(true, 7, 7), TlsEngine.ClientTicketRequest, null, world.ServerSettings()));
        Assert.Equal(3, Count(world.ClientSettings(true, 7, 7), TlsEngine.ClientTicketRequest, eight[2], world.ServerSettings(resumed: 3)));
    }

    /// <summary>
    /// (M4 step 3's find) The server's ticket_request in EncryptedExtensions is taken beside the other extensions a
    /// client offered: with a server name and protocols too, the handshake completes with the count the request asked.
    /// The client's mask of what may come was 64 bits wide but built with 32-bit ORs after ticket_request's bit 34,
    /// which a server name or protocols zeroed: the server's answer to our own request was then refused as
    /// unsupported_extension.
    /// </summary>
    [Fact]
    [Requirement("RFC9149-3-3")]
    public void TakesTicketRequestsAnswerBesideANameAndProtocols()
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        using var alpn = new NativeOctets(Protocols.List("h2"));
        foreach ((string? name, bool protocols) in ((string?, bool)[])[("localhost", false), (null, true), ("localhost", true)])
        {
            using TlsServerHarness server = Server(c =>
            {
                world.ServerSettings()(c);
                c->Alpn = alpn.Pointer;
                c->AlpnLength = (uint)alpn.Length;
            });
            using var client = new TlsClientHarness(groups: X25519, flags: TlsEngine.ClientTicketRequest, serverName: name, configure: c =>
            {
                world.ClientSettings(true, 1, 0)(c);
                if (protocols)
                {
                    c->Alpn = alpn.Pointer;
                    c->AlpnLength = (uint)alpn.Length;
                }
            });
            TlsPump.Seen seen = TlsPump.Run(client, server);
            Assert.True(seen.ClientConnected is not null && seen.ServerConnected is not null, $"{name} {protocols}: alerts {seen.ClientAlert}/{seen.ServerAlert}");
            Assert.Single(client.Sessions);
        }
    }

    /// <summary>
    /// 0-RTT accepted: a ticket with an allowance of 16,384 octets resumed with
    /// HTTPASM_TLS_RESUME_EARLY_DATA queues the hello and change_cipher_spec, and then send seals
    /// early data under the early key (the session's suite), round after round as the output
    /// drains, 16,384 octets in all, then 0 (spent, not refused); the hello offers early_data and
    /// its one PSK last. The server takes the PSK and the 0-RTT (early_data in its
    /// EncryptedExtensions), hands the data over as EARLY_DATA events in order, takes the client's
    /// EndOfEarlyData and Finished; both report RESUMED and EARLY_ACCEPTED. Data after the
    /// handshake goes as DATA. The client's early records carry no padding (each its content, the
    /// type octet and the tag: 4.7.1's SHOULD NOT depend on padding in early data, kept by sending
    /// none).
    /// </summary>
    [Fact]
    [Requirement("RFC9846-4.3.10-1", "RFC9846-4.3.10-5", "RFC9846-4.3.10-8", "RFC9846-4.3.10-10#1", "RFC9846-4.3.10-10#2", "RFC9846-4.6-2#1",
        "RFC9846-8-3#1", "RFC9846-8-3#2", "RFC9846-8-5", "RFC9846-4.7.1-11.2.1#2")]
    public void SendsAndTakesEarlyData()
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        byte[] session = Tickets(world, world.ServerSettings(maxEarlyData: 16384))[0];
        Assert.Equal(16384u, BitConverter.ToUInt32(session, TlsSession.Early));
        using TlsServerHarness server = Server(world.ServerSettings(maxEarlyData: 16384));
        using TlsClientHarness client = Client(world.ClientSettings(), session, TlsEngine.ResumeEarlyData);
        Assert.Equal(0, client.InitAnswer);
        byte[] queued = client.Peek();
        byte[] hello = FirstHello(queued);
        Assert.Equal([20, 3, 3, 0, 1, 1], queued[(5 + hello.Length)..(5 + hello.Length + 6)]);   // change_cipher_spec at once
        var extensions = TlsClientTests.Extensions(hello);
        Assert.Contains(extensions, e => e.Type == 42 && e.Data.Length == 0);
        Assert.Equal(41, extensions[^1].Type);
        // the hello and change_cipher_spec to the server first (its flight then waits in its
        // output: the client has not read it), then the early data in rounds, as the client's
        // output span (a few KiB) holds it, until the allowance is spent
        var early = new List<TlsServerHarness.Received>(server.ReceiveAll(client.TakeOutput()));
        Assert.All(early, r => Assert.True(r.Answer > 0, $"alert {r.Event.Alert}"));
        byte[] data = RandomNumberGenerator.GetBytes(20_000);
        int sent = 0;
        long n;
        while ((n = client.Send(data.AsSpan(sent))) > 0)
        {
            sent += (int)n;
            byte[] records = client.TakeOutput();
            int count = 0;
            for (int at = 0; at < records.Length; at += 5 + BinaryPrimitives.ReadUInt16BigEndian(records.AsSpan(at + 3)))
            {
                count++;
            }

            Assert.Equal(n + (count * (5 + 1 + 16)), records.Length);           // no padding
            early.AddRange(server.ReceiveAll(records));
        }

        Assert.Equal(0, n);                                                      // spent, not refused
        Assert.Equal(16384, sent);
        Assert.All(early.Skip(2), r => Assert.Equal(TlsEngine.EventEarlyData, r.Event.Kind));
        Assert.Equal(data[..16384], early.SelectMany(r => r.Data).ToArray());
        TlsPump.Seen seen = TlsPump.Run(client, server);
        Assert.True(seen.ServerConnected == (TlsEngine.EventResumed | TlsEngine.EventEarlyAccepted), $"server {seen.ServerConnected}, alerts {seen.ClientAlert}/{seen.ServerAlert}");
        Assert.Equal(TlsEngine.EventResumed | TlsEngine.EventEarlyAccepted, seen.ClientConnected);
        Assert.Empty(seen.ServerEarlyData);
        Assert.Empty(seen.ServerData);
        byte[] after = RandomNumberGenerator.GetBytes(100);
        Assert.Equal(100, client.Send(after));
        TlsServerHarness.Received taken = server.ReceiveAll(client.TakeOutput()).Single();
        Assert.Equal(TlsEngine.EventData, taken.Event.Kind);
        Assert.Equal(after, taken.Data);
    }

    /// <summary>
    /// Early data sent after the server took the hello but before the client read the server's
    /// flight is still early data (the client writes under the early key until it has the
    /// server's Finished, then sends EndOfEarlyData): the server, waiting for EndOfEarlyData,
    /// hands it over as EARLY_DATA. Reading the flight, the client queues EndOfEarlyData and its
    /// Finished at once (connected), and the server connects with RESUMED and EARLY_ACCEPTED.
    /// </summary>
    [Fact]
    [Requirement("RFC9846-4.6-2#1")]
    public void SendsEarlyDataUntilTheServersFinished()
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        byte[] session = Tickets(world, world.ServerSettings(maxEarlyData: 1000))[0];
        using TlsServerHarness server = Server(world.ServerSettings(maxEarlyData: 1000));
        using TlsClientHarness client = Client(world.ClientSettings(), session, TlsEngine.ResumeEarlyData);
        Assert.Equal(10, client.Send("0123456789"u8));
        Assert.All(server.ReceiveAll(client.TakeOutput()), r => Assert.True(r.Answer > 0));
        byte[] flight = server.TakeOutput();
        Assert.Equal(5, client.Send("abcde"u8));                                // still early: the flight not read
        byte[] more = client.TakeOutput();
        var taken = server.ReceiveAll(more);
        Assert.Equal("abcde"u8.ToArray(), Assert.Single(taken).Data);
        Assert.Equal(TlsEngine.EventEarlyData, taken[0].Event.Kind);
        Assert.All(client.ReceiveAll(flight), r => Assert.True(r.Answer > 0, $"alert {r.Event.Alert}"));
        Assert.Equal(2, client.Progress());                                    // its EndOfEarlyData and Finished queued
        var last = server.ReceiveAll(client.TakeOutput());
        Assert.Equal(TlsEngine.EventConnected, last[^1].Event.Kind);
        Assert.Equal(TlsEngine.EventResumed | TlsEngine.EventEarlyAccepted, last[^1].Event.Flags);
    }

    /// <summary>
    /// 0-RTT rejected, each for its reason, and never a failed handshake (8.2: reject 0-RTT, never
    /// abort): the server no longer allows it (max_early_data 0 now, the ticket allowed it); the
    /// hello's binder was recorded already (the same first flight replayed to another connection:
    /// 8.2); a HelloRetryRequest (4.3.10); a suite other than the ticket's (4.3.10: the same suite);
    /// a client whose ticket age is off by more than the tolerance (8.3); a filter still in its
    /// first generation (8.2-6: just started). In each the server skips the early records (no
    /// EARLY_DATA event), resumes or not as the PSK allows, and reports EARLY_REJECTED as the
    /// client does; the client sends no EndOfEarlyData and does not resend its early data (the
    /// application's call: 4.3.10-17).
    /// </summary>
    [Fact]
    [Requirement("RFC9846-4.3.10-6#1", "RFC9846-4.3.10-6#2", "RFC9846-4.3.10-6#3", "RFC9846-4.3.10-14", "RFC9846-4.3.10-9.2.1", "RFC9846-4.6-2#2",
        "RFC9846-4.3.10-16", "RFC9846-4.3.10-17#1", "RFC9846-4.3.10-17#2", "RFC9846-8.2-3#2", "RFC9846-8.2-3#3", "RFC9846-8.2-4", "RFC9846-8.2-6",
        "RFC9846-8-4#1")]
    public void RejectsEarlyDataWhenItMust()
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        List<byte[]> sessions = Tickets(world, world.ServerSettings(maxEarlyData: 4096, tickets: 8));
        byte[] early = RandomNumberGenerator.GetBytes(3000);

        void Rejected(string what, byte[] session, ConfigSetter serverSettings, uint resumed, ushort[]? serverSuites = null, ushort[]? serverGroups = null,
            ushort[]? clientSuites = null, ushort[]? clientGroups = null)
        {
            using TlsServerHarness server = Server(serverSettings, serverSuites, serverGroups);
            using TlsClientHarness client = Client(world.ClientSettings(), session, TlsEngine.ResumeEarlyData, clientSuites, clientGroups,
                shares: clientGroups is null ? 0u : 1u);
            Assert.True(client.InitAnswer == 0, what);
            Assert.True(client.Send(early) == early.Length, what);
            TlsPump.Seen seen = TlsPump.Run(client, server);
            Assert.True(seen.ServerConnected == (resumed | TlsEngine.EventEarlyRejected), $"{what}: server {seen.ServerConnected}, alerts {seen.ClientAlert}/{seen.ServerAlert}");
            Assert.True(seen.ClientConnected == (resumed | TlsEngine.EventEarlyRejected), $"{what}: client {seen.ClientConnected}");
            Assert.True(seen.ServerEarlyData.Length == 0, what);
            Assert.True(seen.ServerData.Length == 0, $"{what}: the early data resent");
            Assert.True(client.Send("after"u8) == 5, what);
            Assert.True(server.ReceiveAll(client.TakeOutput()).Single().Data.AsSpan().SequenceEqual("after"u8), what);
        }

        Rejected("the server allows no 0-RTT now", sessions[0], world.ServerSettings(), TlsEngine.EventResumed);
        Rejected("a retry", sessions[1], world.ServerSettings(maxEarlyData: 4096), TlsEngine.EventResumed, serverGroups: [TlsEngine.Secp256r1],
            clientGroups: [TlsEngine.X25519, TlsEngine.Secp256r1]);
        Rejected("another suite of its hash", sessions[2], world.ServerSettings(maxEarlyData: 4096), TlsEngine.EventResumed, [0x1303], clientSuites: [0x1303, 0x1301]);
        world.Client.Now += TlsTickets.Tolerance + 1;
        Rejected("an age off by more than the tolerance", sessions[3], world.ServerSettings(maxEarlyData: 4096), TlsEngine.EventResumed);
        world.Client.Now -= TlsTickets.Tolerance + 1;
        using (var fresh = new TlsTickets())
        {
            // a filter started at the server's now: its first generation
            Assert.Equal(0, Native.Tls13ReplayInit(fresh.Filter, 64 + (8 * 4096), TlsTickets.Tolerance, world.Server.Now));
            Rejected("a filter just started", sessions[4], c =>
            {
                world.ServerSettings(maxEarlyData: 4096)(c);
                c->Replay = fresh.Filter;
            }, TlsEngine.EventResumed);
        }

        // a replay: the client's whole first flight, early data included, given to two servers
        using TlsServerHarness first = Server(world.ServerSettings(maxEarlyData: 4096));
        using TlsServerHarness second = Server(world.ServerSettings(maxEarlyData: 4096));
        using TlsClientHarness original = Client(world.ClientSettings(), sessions[5], TlsEngine.ResumeEarlyData);
        Assert.Equal(early.Length, original.Send(early));
        byte[] flight = original.TakeOutput();
        var once = first.ReceiveAll(flight);
        Assert.Equal(early, once.Where(r => r.Event.Kind == TlsEngine.EventEarlyData).SelectMany(r => r.Data).ToArray());
        var again = second.ReceiveAll(flight);
        Assert.All(again, r => Assert.True(r.Answer > 0 && r.Event.Kind == TlsEngine.EventNone, $"the replay: {r.Event.Kind}, alert {r.Event.Alert}"));
        Assert.True(second.TakeOutput().Length > 0);                                 // it answered: no abort
    }

    /// <summary>
    /// The server ends a connection whose client sends more 0-RTT data than the ticket allowed
    /// (4.7.1: unexpected_message): a session forged to claim 8,192 octets against the server's
    /// 1,000; exactly 1,000 pass.
    /// </summary>
    [Fact]
    [Requirement("RFC9846-4.7.1-11.2.1#1")]
    public void RefusesEarlyDataPastItsAllowance()
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        List<byte[]> sessions = Tickets(world, world.ServerSettings(maxEarlyData: 1000));
        byte[] greedy = (byte[])sessions[0].Clone();
        BitConverter.TryWriteBytes(greedy.AsSpan(TlsSession.Early), 8192u);
        foreach ((byte[] session, int octets, bool fails) in new[] { (sessions[1], 1000, false), (greedy, 1001, true) })
        {
            using TlsServerHarness server = Server(world.ServerSettings(maxEarlyData: 1000));
            using TlsClientHarness client = Client(world.ClientSettings(), session, TlsEngine.ResumeEarlyData);
            Assert.Equal(octets, client.Send(new byte[octets]));
            var answers = server.ReceiveAll(client.TakeOutput());
            if (fails)
            {
                Assert.Equal(-1, answers[^1].Answer);
                Assert.Equal(10u, answers[^1].Event.Alert);
            }
            else
            {
                Assert.All(answers, r => Assert.True(r.Answer > 0));
                Assert.Equal(1000, answers.Where(r => r.Event.Kind == TlsEngine.EventEarlyData).Sum(r => r.Data.Length));
            }
        }
    }

    /// <summary>
    /// An early record that does not open under the accepted early key is bad_record_mac (4.3.10:
    /// once 0-RTT is accepted, its records follow the record layer's rules).
    /// </summary>
    [Fact]
    [Requirement("RFC9846-4.3.10-15#1", "RFC9846-4.3.10-15#2")]
    public void FailsAnEarlyRecordThatDoesNotOpen()
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        byte[] session = Tickets(world, world.ServerSettings(maxEarlyData: 1000))[0];
        using TlsServerHarness server = Server(world.ServerSettings(maxEarlyData: 1000));
        using TlsClientHarness client = Client(world.ClientSettings(), session, TlsEngine.ResumeEarlyData);
        byte[] hello = client.TakeOutput();
        Assert.Equal(10, client.Send(new byte[10]));
        byte[] record = client.TakeOutput();
        record[^1] ^= 1;
        Assert.All(server.ReceiveAll(hello), r => Assert.True(r.Answer > 0));
        TlsServerHarness.Received bad = server.Receive(record);
        Assert.Equal(-1, bad.Answer);
        Assert.Equal(20u, bad.Event.Alert);
    }

    /// <summary>
    /// Rejected early data is skipped up to the configuration's allowance, not only 16 KiB (a
    /// finding of this step: a ticket allowing 65,536 octets made a client that used them fail
    /// against a server that then rejected 0-RTT): 60,000 octets pass when the server allows 65,536
    /// and rejects (the client's ticket age off by more than the tolerance), the handshake then
    /// completing; past the allowance, unexpected_message.
    /// </summary>
    [Fact]
    [Requirement("RFC9846-4.3.10-14", "RFC9846-8.2-3#3")]
    public void SkipsRejectedEarlyDataUpToItsAllowance()
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        List<byte[]> sessions = Tickets(world, world.ServerSettings(maxEarlyData: 65536));
        world.Client.Now += TlsTickets.Tolerance + 1;                         // the age off: 0-RTT rejected
        foreach ((int octets, bool fails) in new[] { (60_000, false), (65_536 + 1, true) })
        {
            byte[] session = (byte[])sessions[octets > 65536 ? 1 : 0].Clone();
            BitConverter.TryWriteBytes(session.AsSpan(TlsSession.Early), 100_000u);       // the client sends what the test wants
            using TlsServerHarness server = Server(world.ServerSettings(maxEarlyData: 65536));
            using TlsClientHarness client = Client(world.ClientSettings(), session, TlsEngine.ResumeEarlyData);
            var answers = new List<TlsServerHarness.Received>();
            answers.AddRange(server.ReceiveAll(client.TakeOutput()));
            int sent = 0;
            while (sent < octets)
            {
                long n = client.Send(new byte[Math.Min(16384, octets - sent)]);
                Assert.True(n > 0);
                sent += (int)n;
                answers.AddRange(server.ReceiveAll(client.TakeOutput()));
                if (answers[^1].Answer < 0)
                {
                    break;
                }
            }

            Assert.DoesNotContain(answers, r => r.Event.Kind == TlsEngine.EventEarlyData);
            if (fails)
            {
                Assert.Equal(-1, answers[^1].Answer);
                Assert.Equal(10u, answers[^1].Event.Alert);
            }
            else
            {
                Assert.All(answers, r => Assert.True(r.Answer > 0, $"alert {r.Event.Alert}"));
                TlsPump.Seen rest = TlsPump.Run(client, server);
                Assert.Equal(TlsEngine.EventResumed | TlsEngine.EventEarlyRejected, rest.ServerConnected);
            }
        }
    }

    /// <summary>
    /// A finding of this step: a client writing 0-RTT under AES-GCM at its key's record limit (a
    /// QUIC-style allowance of 2^32 - 1 octets makes it reachable) would have sent a KeyUpdate under
    /// the early key, a message 0-RTT cannot carry. At the limit the early data ends instead: send
    /// answers 0 with nothing queued, and the handshake completes.
    /// </summary>
    [Fact]
    public void EndsEarlyDataAtTheRecordLimit()
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        byte[] session = (byte[])Tickets(world, world.ServerSettings(maxEarlyData: 1000), [0x1301])[0].Clone();
        BitConverter.TryWriteBytes(session.AsSpan(TlsSession.Early), uint.MaxValue);
        using TlsServerHarness server = Server(world.ServerSettings(maxEarlyData: 1000), [0x1301]);
        using TlsClientHarness client = Client(world.ClientSettings(), session, TlsEngine.ResumeEarlyData, [0x1301]);
        Assert.Equal(0ul, client.WriteSequence);
        client.WriteSequence = 23_726_566 - 2;
        int queued = client.Queued;
        Assert.Equal(0, client.Send(new byte[10]));
        Assert.Equal(queued, client.Queued);
        client.WriteSequence = 0;
        TlsPump.Seen seen = TlsPump.Run(client, server);
        Assert.Equal(TlsEngine.EventResumed | TlsEngine.EventEarlyAccepted, seen.ServerConnected);
    }

    /// <summary>
    /// The caller's own store instead of sealed tickets: store gets each state (the suite, the
    /// lifetime, the server's clock, the age_add the client got, its flags) and names it; the
    /// client offers that identity; take finds it and, single use, deletes it - so 0-RTT is taken
    /// without a replay filter (8.1), and a second use of the ticket gets a full handshake. The
    /// freshness check still holds (8.3, M2 step 6c): an expected arrival more than 10 s from
    /// the server's now - the client's clock ahead, or the server's - resumes without its 0-RTT;
    /// 10 s exactly takes it. A store
    /// that declines (0) sends no ticket; one that answers past its room, none; a take that
    /// answers a state of another version or another hash, passed over; identities of 1 and 1,024
    /// octets work.
    /// </summary>
    [Fact]
    [Requirement("RFC9846-4.7.1-9.8.1", "RFC9846-8-4#1", "RFC9846-8-4#2", "RFC9846-C.4-1#1")]
    public void UsesTheCallersStore()
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        using var store = new TicketStore();
        ConfigSetter settings = world.ServerSettings(maxEarlyData: 2048, replay: false, keys: false, also: store.Settings);
        List<byte[]> sessions = Tickets(world, settings);
        Assert.Equal(2, sessions.Count);
        Assert.Empty(store.Failures);
        Assert.Equal(2, store.Stored.Count);
        TicketState stored = store.Stored[0];
        Assert.Equal(TlsEngine.TicketVersion, stored.Version);
        Assert.Equal(TlsEngine.TicketEarlyData, stored.Flags);
        Assert.Equal(0x1301, stored.Suite);
        Assert.Equal(world.Server.Now, stored.Created);
        Assert.Equal(7200u, stored.Lifetime);
        Assert.Equal(2048u, stored.MaxEarlyData);
        Assert.Equal(BitConverter.ToUInt32(sessions[0], TlsSession.AgeAdd), stored.AgeAdd);
        Assert.Equal(world.Server.Now, stored.Authenticated);
        Assert.Equal(Encoding.ASCII.GetBytes("ticket-1"), TlsSession.TicketOf(sessions[0]));
        Assert.Equal(TlsSession.PskOf(sessions[0]), new ReadOnlySpan<byte>(stored.Psk, 32).ToArray());

        bool Resumed(byte[] session, uint expected, ConfigSetter with)
        {
            using TlsServerHarness server = Server(with);
            using TlsClientHarness client = Client(world.ClientSettings(), session, TlsEngine.ResumeEarlyData);
            Assert.Equal(4, client.Send("ping"u8));
            TlsPump.Seen seen = TlsPump.Run(client, server);
            Assert.True(seen.ServerConnected == expected, $"server {seen.ServerConnected}, alerts {seen.ClientAlert}/{seen.ServerAlert}");
            return seen.ServerEarlyData.AsSpan().SequenceEqual("ping"u8);
        }

        // (M2 step 6c) single use is no freshness check: a hello whose expected arrival lies more
        // than 10 s (TE_FRESHNESS, 8.3's figure) from the server's now resumes, its 0-RTT refused;
        // 10 s exactly, either way, is taken (the client's clock moved: its age of the ticket)
        List<byte[]> skewed = Tickets(world, settings);
        world.Client.Now += 10_001;
        Assert.False(Resumed(skewed[0], TlsEngine.EventResumed | TlsEngine.EventEarlyRejected, settings));
        world.Client.Now -= 10_001;
        world.Server.Now += 10_001;
        Assert.False(Resumed(skewed[1], TlsEngine.EventResumed | TlsEngine.EventEarlyRejected, settings));
        world.Server.Now -= 10_001;
        List<byte[]> edge = Tickets(world, settings);
        world.Client.Now += 10_000;
        Assert.True(Resumed(edge[0], TlsEngine.EventResumed | TlsEngine.EventEarlyAccepted, settings));
        world.Client.Now -= 10_000;
        world.Server.Now += 10_000;
        Assert.True(Resumed(edge[1], TlsEngine.EventResumed | TlsEngine.EventEarlyAccepted, settings));
        world.Server.Now -= 10_000;

        Assert.True(Resumed(sessions[0], TlsEngine.EventResumed | TlsEngine.EventEarlyAccepted, settings));
        Assert.False(store.Holds(TlsSession.TicketOf(sessions[0])));
        Assert.False(Resumed(sessions[0], TlsEngine.EventEarlyRejected, settings));               // used: a full handshake
        store.Tamper = s => s->Version = 0;
        Assert.False(Resumed(sessions[1], TlsEngine.EventEarlyRejected, settings));
        store.Tamper = null;

        store.Naming = _ => null;
        Assert.Empty(Tickets(world, settings));
        int made = 0;
        store.Naming = _ => made++ == 0 ? [7] : Enumerable.Repeat((byte)'x', 1024).ToArray();
        List<byte[]> odd = Tickets(world, settings);
        Assert.Equal([1, 1024], odd.Select(s => TlsSession.TicketOf(s).Length).ToArray());
        Assert.True(Resumed(odd[1], TlsEngine.EventResumed | TlsEngine.EventEarlyAccepted, settings));
        store.Naming = null;
        store.Lie = 1025;
        Assert.Empty(Tickets(world, settings));
        store.Lie = -5;
        Assert.Empty(Tickets(world, settings));
        store.Lie = null;
        Assert.Empty(store.Failures);
    }

    /// <summary>
    /// No clock, no tickets: a configuration with ticket keys and no clock is refused (-1); a clock
    /// that reads 0 sends no ticket and judges no PSK (a full handshake); a client with no clock
    /// drops the tickets it gets (no TICKET event, nothing to save).
    /// </summary>
    [Fact]
    public void GoesWithoutTicketsWithoutAClock()
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        using (TlsServerHarness refused = Server(c =>
        {
            world.ServerSettings()(c);
            c->Time = null;
        }))
        {
            Assert.Equal(-1, refused.ConfigAnswer);
        }

        byte[] session = Tickets(world)[0];
        ulong now = world.Server.Now;
        world.Server.Now = 0;
        using (TlsServerHarness server = Server(world.ServerSettings()))
        using (TlsClientHarness client = Client(world.ClientSettings(), session))
        {
            TlsPump.Seen seen = TlsPump.Run(client, server);
            Assert.Equal(0u, seen.ServerConnected);
            Assert.Empty(client.Sessions);
        }

        world.Server.Now = now;
        using (TlsServerHarness server = Server(world.ServerSettings()))
        using (TlsClientHarness client = Client(c => { }))
        {
            TlsPump.Seen seen = TlsPump.Run(client, server);
            Assert.Equal(0u, seen.ClientConnected);
            Assert.False(seen.ClientSaw(TlsEngine.EventTicket));
            Assert.Empty(client.Sessions);
        }
    }

    /// <summary>
    /// RFC 8448 section 4, the resumed 0-RTT handshake, from the server's side, where it still
    /// holds: the ticket of section 3 given to the configuration's store (its PSK the trace's, its
    /// age_add and lifetime section 3's NewSessionTicket's, created so the trace's ticket age - 6
    /// ms - is fresh), the trace's ClientHello taken - its binder validated, its 0-RTT accepted
    /// through the replay filter - with the trace's server random and x25519 key replayed: the
    /// ServerHello (pre_shared_key first, selected_identity 0) is the trace's octet for octet. The
    /// trace's server acknowledges server_name on this resumption; ours does not (RFC 6066 3: "When
    /// resuming a session, the server MUST NOT include a server_name extension", read for TLS
    /// 1.3's EncryptedExtensions as BoringSSL and rustls read it - M2 step 6c), so the flight
    /// opens under the trace's server handshake key (CH..SH: the trace's transcript) as the
    /// trace's EncryptedExtensions without that extension (early_data kept) and a Finished made by
    /// the trace's server finished key over our transcript. The client's early application data
    /// comes as an EARLY_DATA event and its EndOfEarlyData is taken (both under the early key, CH's
    /// alone: the trace's records); its Finished, made by the trace's client finished key over our
    /// transcript (this test's .NET HMAC), connects (RESUMED, EARLY_ACCEPTED); application data and
    /// close_notify go both ways under the trace's master secret's traffic keys over our transcript
    /// (the store declines new tickets: none come first).
    /// </summary>
    [Fact]
    [Requirement("RFC9846-4.3.11-8#1", "RFC9846-4.3.11-8#3", "RFC9846-4.3.11-8#4", "RFC9846-4.3.10-10#2", "RFC9846-4.6-2#1",
        "RFC6066-3-p14#4")]
    public void ReproducesRfc8448sResumedHandshake()
    {
        Platform.RequireLinuxX64();
        IReadOnlyList<Rfc8448.Step> four = [.. Rfc8448.Steps.Where(s => s.Section == 4)];
        byte[] Field(string who, string action, string field, int nth = 0) =>
            four.Where(s => s.Who == who && s.Action == action && s.Fields.ContainsKey(field)).ElementAt(nth).Fields[field];
        byte[] ticketMessage = Rfc8448.Steps.First(s => s.Section == 3 && s.Action == "construct a NewSessionTicket handshake message").Fields["NewSessionTicket"];
        uint lifetime = BinaryPrimitives.ReadUInt32BigEndian(ticketMessage.AsSpan(4));
        uint ageAdd = BinaryPrimitives.ReadUInt32BigEndian(ticketMessage.AsSpan(8));
        int nonceLength = ticketMessage[12];
        int ticketLength = BinaryPrimitives.ReadUInt16BigEndian(ticketMessage.AsSpan(13 + nonceLength));
        byte[] ticket = ticketMessage[(15 + nonceLength)..(15 + nonceLength + ticketLength)];
        byte[] psk = Field("client", "extract secret \"early\"", "IKM");
        byte[] clientHello = Field("client", "send handshake record", "complete record", 0);
        var (identities, _) = Offer(TlsClientTests.Extensions(clientHello[5..])[^1].Data);
        uint age = identities[0].Age - ageAdd;

        using var world = new TlsTickets();
        using var store = new TicketStore { Naming = _ => null };
        TicketState state = default;
        state.Version = TlsEngine.TicketVersion;
        state.Flags = TlsEngine.TicketEarlyData;
        SHA256.HashData("server"u8).CopyTo(new Span<byte>(state.ServerName, 32));   // (the trace's server_name: 4f)
        state.Suite = 0x1301;
        state.AgeAdd = ageAdd;
        state.Created = world.Server.Now - age;
        state.Authenticated = state.Created;
        state.Lifetime = lifetime;
        state.MaxEarlyData = 1024;
        psk.CopyTo(new Span<byte>(state.Psk, 48));
        store.Put(ticket, state);

        byte[] serverHello = Field("server", "send handshake record", "complete record", 0);
        byte[] flight = Field("server", "send handshake record", "complete record", 1);
        byte[] random = serverHello[11..43];
        byte[] ephemeral = Field("server", "create an ephemeral x25519 key pair", "private key");
        var script = new RandomScript().Then(random, ephemeral);
        ushort[] groups = [TlsEngine.X25519, TlsEngine.Secp256r1, TlsEngine.Secp384r1, TlsEngine.Secp521r1, 0x0100, 0x0101, 0x0102, 0x0103, 0x0104];
        using var book = new KeyLogBook();                     // (4f: the trace's early secret logged)
        using var server = new TlsServerHarness(Rfc8448.ServerRsaKey, [Rfc8448Server.Certificate(3)], script, groups,
            configure: world.ServerSettings(maxEarlyData: 1024, keys: false, also: c => { store.Settings(c); book.Install(c); }));
        Assert.Equal(0, server.ConfigAnswer);

        TlsServerHarness.Received r = server.Receive(clientHello);
        // the key log (RFC 9850): the 0-RTT taken, so the early secret first, the trace's own
        Assert.Equal("CLIENT_EARLY_TRAFFIC_SECRET", book.Lines[0].Label);
        Assert.Equal(Field("client", "derive secret \"tls13 c e traffic\"", "expanded"), book.Lines[0].Secret);
        Assert.Equal(clientHello[11..43], book.Lines[0].Random);
        Assert.True(r.Answer == clientHello.Length, $"answer {r.Answer}, alert {r.Event.Alert}");
        Assert.Equal([32, 32], script.Lengths);
        byte[] output = server.TakeOutput();
        Assert.Equal(Convert.ToHexString(serverHello), Convert.ToHexString(output[..serverHello.Length]));
        Assert.Equal(flight.Length - 4, output.Length - serverHello.Length);     // the acknowledgment's 4 octets
        Assert.Equal([ticket], store.Asked);

        // the flight: the trace's EncryptedExtensions but its server_name, and our Finished
        byte[] inner = TlsServerTests.OpenGcm(output[serverHello.Length..],
            Field("server", "derive write traffic keys for handshake data", "key expanded"),
            Field("server", "derive write traffic keys for handshake data", "iv expanded"), 0);
        Assert.Equal(22, inner[^1]);
        byte[] encryptedExtensions = WithoutExtension(Field("server", "construct an EncryptedExtensions handshake message", "EncryptedExtensions"), 0);
        Assert.Equal(Convert.ToHexString(encryptedExtensions), Convert.ToHexString(inner[..encryptedExtensions.Length]));
        var transcript = new List<byte>([.. clientHello[5..], .. serverHello[5..], .. encryptedExtensions]);
        byte[] serverFinished = [0x14, 0, 0, 32, .. HMACSHA256.HashData(Field("server", "calculate finished \"tls13 finished\"", "expanded"),
            SHA256.HashData([.. transcript]))];
        Assert.Equal(Convert.ToHexString(serverFinished), Convert.ToHexString(inner[encryptedExtensions.Length..^1]));
        transcript.AddRange(serverFinished);
        byte[] toServerFinished = SHA256.HashData([.. transcript]);

        // the early data and EndOfEarlyData: under the early key (the trace's: the hello's alone)
        byte[] earlyRecord = Field("client", "send application_data record", "complete record", 0);
        r = server.Receive(earlyRecord);
        Assert.Equal(TlsEngine.EventEarlyData, r.Event.Kind);
        Assert.Equal(Field("client", "send application_data record", "payload", 0), r.Data);
        r = server.Receive(Field("client", "send handshake record", "complete record", 1));     // EndOfEarlyData
        Assert.Equal(TlsEngine.EventNone, r.Event.Kind);
        transcript.AddRange(Field("client", "construct an EndOfEarlyData handshake message", "EndOfEarlyData"));

        // a Finished over our transcript, under the trace's client handshake key: connected
        byte[] clientFinished = [0x14, 0, 0, 32, .. HMACSHA256.HashData(Field("client", "calculate finished \"tls13 finished\"", "expanded"),
            SHA256.HashData([.. transcript]))];
        r = server.Receive(TlsServerTests.SealGcm([.. clientFinished, 22],
            Field("client", "derive write traffic keys for handshake data", "key expanded"),
            Field("client", "derive write traffic keys for handshake data", "iv expanded"), 0));
        Assert.Equal(TlsEngine.EventConnected, r.Event.Kind);
        Assert.Equal(TlsEngine.EventResumed | TlsEngine.EventEarlyAccepted, r.Event.Flags);
        Assert.Empty(server.TakeOutput());

        // application data and close_notify both ways: the trace's master secret (no transcript in
        // it), our transcript's traffic secrets
        byte[] master = Field("server", "extract secret \"master\"", "secret");
        byte[] clientApplication = TlsServerTests.ExpandLabel(master, "c ap traffic", toServerFinished, 32);
        byte[] serverApplication = TlsServerTests.ExpandLabel(master, "s ap traffic", toServerFinished, 32);
        byte[] clientKey = TlsServerTests.ExpandLabel(clientApplication, "key", [], 16), clientIv = TlsServerTests.ExpandLabel(clientApplication, "iv", [], 12);
        byte[] serverKey = TlsServerTests.ExpandLabel(serverApplication, "key", [], 16), serverIv = TlsServerTests.ExpandLabel(serverApplication, "iv", [], 12);
        byte[] theirs = Field("client", "send application_data record", "payload", 1);
        r = server.Receive(TlsServerTests.SealGcm([.. theirs, 23], clientKey, clientIv, 0));
        Assert.Equal(TlsEngine.EventData, r.Event.Kind);
        Assert.Equal(theirs, r.Data);
        byte[] payload = Field("server", "send application_data record", "payload");
        Assert.Equal(payload.Length, server.Send(payload));
        Assert.Equal([.. payload, 23], TlsServerTests.OpenGcm(server.TakeOutput(), serverKey, serverIv, 0));
        r = server.Receive(TlsServerTests.SealGcm([1, 0, 21], clientKey, clientIv, 1));
        Assert.Equal(TlsEngine.EventClosed, r.Event.Kind);
        Assert.Empty(store.Failures);
    }

    /// <summary>A handshake message whose body is an extension block alone (EncryptedExtensions,
    /// RFC 9846 4.3.1) with one extension taken out and its two lengths - the message's and the
    /// block's - made to match: the trace's EncryptedExtensions as a server that leaves that
    /// extension out sends it.</summary>
    /// <param name="message">The message: its 4-octet header, then the block.</param>
    /// <param name="type">The extension to take out (it must be there, once).</param>
    /// <returns>The message without it.</returns>
    private static byte[] WithoutExtension(byte[] message, ushort type)
    {
        int end = 6 + ((message[4] << 8) | message[5]);
        Assert.Equal(message.Length, end);
        var kept = new List<byte>();
        int found = 0;
        for (int at = 6; at < end;)
        {
            int length = (message[at + 2] << 8) | message[at + 3];
            if (((message[at] << 8) | message[at + 1]) == type)
            {
                found++;
            }
            else
            {
                kept.AddRange(message.AsSpan(at, 4 + length).ToArray());
            }

            at += 4 + length;
        }

        Assert.Equal(1, found);
        int body = 2 + kept.Count;
        return [message[0], (byte)(body >> 16), (byte)(body >> 8), (byte)body, (byte)(kept.Count >> 8), (byte)kept.Count, .. kept];
    }
    /// <summary>
    /// The client offers 0-RTT only when its session allows it: a session from a ticket without
    /// early_data, a session forged to flag 0-RTT with an allowance of 0, and a session whose suite
    /// the configuration no longer has (only another of its hash: 4.3.10, early data is under the
    /// ticket's very suite) all make a hello with the PSK and no early_data, no
    /// change_cipher_spec after it, and a send before the handshake refused (-1).
    /// </summary>
    [Fact]
    [Requirement("RFC9846-4.3.10-1")]
    public void OffersEarlyDataOnlyWhenItsSessionAllows()
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        byte[] plain = Tickets(world)[0];
        byte[] allowing = Tickets(world, world.ServerSettings(maxEarlyData: 1024))[0];
        byte[] noAllowance = (byte[])allowing.Clone();
        BitConverter.TryWriteBytes(noAllowance.AsSpan(TlsSession.Early), 0u);
        foreach ((string what, byte[] session, ushort[]? suites) in new (string, byte[], ushort[]?)[]
        {
            ("a ticket without early_data", plain, null),
            ("an allowance of 0", noAllowance, null),
            ("the ticket's suite not configured", allowing, [0x1303]),
        })
        {
            using TlsClientHarness client = Client(world.ClientSettings(), session, TlsEngine.ResumeEarlyData, suites);
            Assert.True(client.InitAnswer == 0, what);
            byte[] queued = client.Peek();
            byte[] hello = FirstHello(queued);
            Assert.True(queued.Length == hello.Length + 5, $"{what}: something after the hello");
            var extensions = TlsClientTests.Extensions(hello);
            Assert.True(extensions[^1].Type == 41 && !extensions.Any(e => e.Type == 42), what);
            Assert.True(client.Send("x"u8) == -1, $"{what}: early data taken");
        }
    }

    /// <summary>
    /// Sessions client_init cannot judge, refused (-2): one whose ticket length says 0 though
    /// octets follow the header, and any session when the configuration's clock reads 0.
    /// </summary>
    [Fact]
    public void RefusesSessionsItCannotJudge()
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        byte[] session = Tickets(world)[0];
        byte[] noTicket = [.. WithTicket(session, []), 9];
        using (TlsClientHarness client = Client(world.ClientSettings(), noTicket))
        {
            Assert.Equal(-2, client.InitAnswer);
        }

        world.Client.Now = 0;
        using (TlsClientHarness client = Client(world.ClientSettings(), session))
        {
            Assert.Equal(-2, client.InitAnswer);
        }
    }

    /// <summary>The configuration edits that size a client's output span to the octets a test
    /// wants (the C header's footgun, which client_init meets inside its memory).</summary>
    /// <param name="octets">The output span.</param>
    /// <returns>The configuration setter (run after init, before the start).</returns>
    private static ClientConfigSetter Output(int octets) => c =>
    {
        c->OutputMin = (nuint)octets;
        c->Memory = (nuint)((2 * 16384) + octets);
    };

    /// <summary>
    /// 0-RTT's change_cipher_spec needs room after the hello: with the output span edited to the
    /// hello's record and the alert reserve exactly, the hello is built and the change_cipher_spec
    /// does not fit - client_init answers -1, the connection failed with internal_error and
    /// nothing queued (no peer has heard from it). With six octets more it starts.
    /// </summary>
    [Fact]
    public void FailsWhenItsOutputCannotHoldTheChangeCipherSpec()
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        byte[] session = Tickets(world, world.ServerSettings(maxEarlyData: 1024))[0];
        int hello;
        using (TlsClientHarness measure = Client(world.ClientSettings(), session, TlsEngine.ResumeEarlyData))
        {
            hello = measure.Peek().Length - 6;
        }

        foreach ((int extra, int answer) in new[] { (0, -1), (6, 0) })
        {
            using var client = new TlsClientHarness(groups: X25519, configure: world.ClientSettings(), session: session,
                resumeFlags: TlsEngine.ResumeEarlyData, beforeStart: Output(hello + 64 + extra), memoryLength: (nuint)((2 * 16384) + hello + 64 + extra));
            Assert.Equal(answer, client.InitAnswer);
            if (answer < 0)
            {
                Assert.Equal(-1, client.Progress());
                Assert.Equal(0, client.Queued);
            }
        }
    }

    /// <summary>
    /// SHA-384's paths: a session of AES-256-GCM-SHA384 resumed with 0-RTT (the early secret and
    /// key over SHA-384's hash of the hello), and resumed after a HelloRetryRequest (the second
    /// binder over SHA-384's copy of the transcript).
    /// </summary>
    [Fact]
    [Requirement("RFC9846-4.3.11-8#1", "RFC9846-4.7.1-4")]
    public void ResumesUnderSha384WithAndWithoutARetry()
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        List<byte[]> sessions = Tickets(world, world.ServerSettings(maxEarlyData: 1024), [0x1302]);
        using (TlsServerHarness server = Server(world.ServerSettings(maxEarlyData: 1024), [0x1302]))
        using (TlsClientHarness client = Client(world.ClientSettings(), sessions[0], TlsEngine.ResumeEarlyData, [0x1302]))
        {
            Assert.Equal(5, client.Send("early"u8));
            TlsPump.Seen seen = TlsPump.Run(client, server);
            Assert.Equal(TlsEngine.EventResumed | TlsEngine.EventEarlyAccepted, seen.ServerConnected);
            Assert.Equal("early"u8.ToArray(), seen.ServerEarlyData);
        }

        using (TlsServerHarness server = Server(world.ServerSettings(), [0x1302], [TlsEngine.Secp256r1]))
        using (TlsClientHarness client = Client(world.ClientSettings(), sessions[1], 0, [0x1302], [TlsEngine.X25519, TlsEngine.Secp256r1], shares: 1))
        {
            TlsPump.Seen seen = TlsPump.Run(client, server);
            Assert.Equal(TlsEngine.EventResumed, seen.ServerConnected);
            Assert.Equal(TlsEngine.Secp256r1, (ushort)client.Negotiated().Group);
        }
    }

    /// <summary>
    /// A HelloRetryRequest naming a suite of another hash than the session's (4.1.2: the binder
    /// could not cover the retry's transcript) makes the second hello drop the PSK: no
    /// pre_shared_key in it, a full handshake.
    /// </summary>
    [Fact]
    [Requirement("RFC9846-4.7.1-4", "RFC9846-4.2.4-7")]
    public void DropsItsPskWhenARetryNamesAnotherHash()
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        byte[] session = Tickets(world, suites: [0x1301])[0];
        using TlsServerHarness server = Server(world.ServerSettings(), [0x1302], [TlsEngine.Secp256r1]);
        using TlsClientHarness client = Client(world.ClientSettings(), session, 0, [0x1301, 0x1302], [TlsEngine.X25519, TlsEngine.Secp256r1], shares: 1);
        Assert.All(server.ReceiveAll(client.TakeOutput()), r => Assert.True(r.Answer > 0));
        Assert.All(client.ReceiveAll(server.TakeOutput()), r => Assert.True(r.Answer > 0, $"alert {r.Event.Alert}"));
        byte[] second = client.Peek();
        byte[] hello = FirstHello(second[0] == 20 ? second[6..] : second);
        Assert.DoesNotContain(TlsClientTests.Extensions(hello), e => e.Type == 41);
        TlsPump.Seen seen = TlsPump.Run(client, server);
        Assert.Equal(0u, seen.ClientConnected);
        Assert.Equal(0, client.Resumed().Answer);
    }

    /// <summary>
    /// EndOfEarlyData needs room in the output when the server's Finished comes: a client whose
    /// caller left early data filling its output span (none of it taken) fails with internal_error
    /// on the server's flight, the one octet of room the record lacks being the caller's fault.
    /// </summary>
    [Fact]
    public void FailsWhenEndOfEarlyDataHasNoRoom()
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        byte[] session = Tickets(world, world.ServerSettings(maxEarlyData: 65536))[0];
        using TlsServerHarness server = Server(world.ServerSettings(maxEarlyData: 65536));
        using TlsClientHarness client = Client(world.ClientSettings(), session, TlsEngine.ResumeEarlyData);
        while (client.Send(new byte[4096]) > 0)
        {
        }

        Assert.All(server.ReceiveAll(client.Peek()), r => Assert.True(r.Answer > 0, $"alert {r.Event.Alert}"));
        var answers = client.ReceiveAll(server.TakeOutput());
        Assert.Equal(-1, answers[^1].Answer);
        Assert.Equal(80u, answers[^1].Event.Alert);
    }

    /// <summary>
    /// httpasm_tls13_resumed's early answers: -1 on a client before its ServerHello and on a failed
    /// connection; 2 on a resumed client with a NULL leaf (the answer alone). session_save on a
    /// server connection answers 0.
    /// </summary>
    [Fact]
    public void AnswersResumedOnlyOnceSettled()
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        byte[] session = Tickets(world)[0];
        using (TlsServerHarness server = Server(world.ServerSettings()))
        using (TlsClientHarness client = Client(world.ClientSettings(), session))
        {
            Assert.Equal(-1, client.Resumed().Answer);
            Assert.Equal(-1, server.Resumed().Answer);
            TlsPump.Run(client, server);
            Assert.Equal(2, client.ResumedAlone());
            Assert.Equal(0, server.SessionSaveAnswer());
        }

        using (TlsClientHarness client = Client(world.ClientSettings(), session))
        {
            Assert.Equal(-1, client.Receive([22, 3, 3, 0, 4, 2, 0, 0, 0]).Answer);
            Assert.Equal(-1, client.Resumed().Answer);
        }
    }

    /// <summary>
    /// The server's ticket configuration refused by config init (-1): a store's callback without
    /// the other (either way), a lifetime past seven days, tickets_resumed past 8, and
    /// max_early_data with neither a replay filter nor a store (RFC 9846 8: nothing would stop
    /// the replays).
    /// </summary>
    [Fact]
    [Requirement("RFC9846-4.7.1-9.2.1#1", "RFC9846-8-3#1")]
    public void RefusesTicketConfigurationsItCannotKeep()
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        using var store = new TicketStore();
        ConfigSetter[] refused =
        [
            world.ServerSettings(keys: false, also: c => { store.Settings(c); c->TicketTake = null; }),
            world.ServerSettings(keys: false, also: c => { store.Settings(c); c->TicketStore = null; }),
            world.ServerSettings(lifetime: 604_801),
            world.ServerSettings(resumed: 9),
            world.ServerSettings(maxEarlyData: 1, replay: false),
        ];
        foreach (ConfigSetter settings in refused)
        {
            using TlsServerHarness server = Server(settings);
            Assert.Equal(-1, server.ConfigAnswer);
        }

        using (TlsServerHarness server = Server(world.ServerSettings(lifetime: 604_800, resumed: 8)))
        {
            Assert.Equal(0, server.ConfigAnswer);
        }
    }

    /// <summary>
    /// Ticket keys that hold no key (zeroed: the C header's start) seal nothing - no ticket after a
    /// full handshake - and open nothing (a ticket of another server's keys gets a full
    /// handshake); a configuration whose keys are taken away after the hello (the C header forbids
    /// it; the engine stays safe) sends no ticket either.
    /// </summary>
    [Fact]
    public void GoesWithoutTicketsWhenItsKeysHoldNone()
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        byte[] session = Tickets(world)[0];
        TicketKeys* none = (TicketKeys*)NativeMemory.AllocZeroed((nuint)sizeof(TicketKeys));
        try
        {
            ConfigSetter empty = world.ServerSettings(also: c => c->TicketKeys = none);
            Assert.Empty(Tickets(world, empty));
            using (TlsServerHarness server = Server(empty))
            using (TlsClientHarness client = Client(world.ClientSettings(), session))
            {
                Assert.Equal(0u, TlsPump.Run(client, server).ServerConnected);
            }
        }
        finally
        {
            NativeMemory.Free(none);
        }

        using (TlsServerHarness server = Server(world.ServerSettings()))
        using (TlsClientHarness client = Client(world.ClientSettings()))
        {
            Assert.All(server.ReceiveAll(client.TakeOutput()), r => Assert.True(r.Answer > 0));
            server.EditConfig(c => c->TicketKeys = null);
            TlsPump.Seen seen = TlsPump.Run(client, server);
            Assert.Equal(0u, seen.ServerConnected);
            Assert.Empty(client.Sessions);
        }
    }

    /// <summary>
    /// A ticket's name is matched whole: with a current key whose name shares the previous one's
    /// first eight octets (added as a key of its own: the add compares all sixteen), a ticket named
    /// like both but for its last octet is not ours (a full handshake), while the session sealed
    /// under the previous key still resumes.
    /// </summary>
    [Fact]
    [Requirement("RFC9846-4.3.11-7#1")]
    public void MatchesATicketsNameWhole()
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        byte[] session = Tickets(world)[0];
        byte[] state = OpenTicket(TlsSession.TicketOf(session), world.Added[^1].Secret);
        byte[] twin = (byte[])world.Added[^1].Name.Clone();
        twin[15] ^= 1;
        Assert.Equal(0, TlsTicketTests.AddKey(world.Keys, twin, RandomNumberGenerator.GetBytes(32)));
        Assert.Equal(2u, world.Keys->Count);
        byte[] neither = (byte[])world.Added[^1].Name.Clone();
        neither[15] ^= 2;
        using (TlsServerHarness server = Server(world.ServerSettings()))
        using (TlsClientHarness client = Client(world.ClientSettings(), WithTicket(session, SealTicket(state, neither, RandomNumberGenerator.GetBytes(32)))))
        {
            Assert.Equal(0u, TlsPump.Run(client, server).ServerConnected);
        }

        using (TlsServerHarness server = Server(world.ServerSettings()))
        using (TlsClientHarness client = Client(world.ClientSettings(), session))
        {
            Assert.Equal(TlsEngine.EventResumed, TlsPump.Run(client, server).ServerConnected);
        }
    }

    /// <summary>
    /// A connection reading the keys while one is being added (the sequence odd) waits for the
    /// write to end: the client's Finished, whose tickets seal under the current key, is held until
    /// the sequence is even again, then completes with its tickets.
    /// </summary>
    [Fact]
    public void WaitsOutAKeyBeingAdded()
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        using TlsServerHarness server = Server(world.ServerSettings());
        using TlsClientHarness client = Client(world.ClientSettings());
        Assert.All(server.ReceiveAll(client.TakeOutput()), r => Assert.True(r.Answer > 0));
        Assert.All(client.ReceiveAll(server.TakeOutput()), r => Assert.True(r.Answer > 0));
        byte[] finished = client.TakeOutput();
        ulong sequence = world.Keys->Sequence;
        world.Keys->Sequence = sequence + 1;                        // a writer in the middle of an add
        List<TlsServerHarness.Received>? answers = null;
        var reader = new Thread(() => answers = server.ReceiveAll(finished));
        reader.Start();
        Assert.False(reader.Join(TimeSpan.FromMilliseconds(300)), "the reader did not wait for the write");
        world.Keys->Sequence = sequence;
        Assert.True(reader.Join(TimeSpan.FromSeconds(10)), "the reader did not resume");
        Assert.Equal(TlsEngine.EventConnected, answers![^1].Event.Kind);
        Assert.Equal([2u], client.ReceiveAll(server.TakeOutput()).Where(r => r.Event.Kind == TlsEngine.EventTicket).Select(r => (uint)r.Event.Length));
    }

    /// <summary>
    /// The random source failing at a ticket's draws (its ticket_age_add, or the salt sealing it)
    /// fails the connection with internal_error when the client's Finished comes, as at any draw.
    /// </summary>
    [Fact]
    public void FailsWhenItsRandomSourceFailsAtATicket()
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        foreach (int draw in new[] { 4, 5 })
        {
            using TlsServerHarness server = Server(world.ServerSettings(), random: new RandomScript { FailAt = draw });
            using TlsClientHarness client = Client(world.ClientSettings());
            TlsPump.Seen seen = TlsPump.Run(client, server);
            Assert.True(seen.ServerAlert == 80u, $"draw {draw}: server alert {seen.ServerAlert}");
        }
    }

    /// <summary>
    /// Tickets are an offer: when the output span cannot hold the next one (the server filled it
    /// with 0.5-RTT data after its flight, none of it taken), none is sent, and the connection is as
    /// connected as with them.
    /// </summary>
    [Fact]
    [Requirement("RFC9846-4.5.3-4.2.1")]
    public void SendsNoTicketWithoutRoom()
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        using TlsServerHarness server = Server(world.ServerSettings());
        using TlsClientHarness client = Client(world.ClientSettings());
        Assert.All(server.ReceiveAll(client.TakeOutput()), r => Assert.True(r.Answer > 0));
        while (server.Send(new byte[1000]) > 0)
        {
        }

        byte[] queued = server.Peek();
        Assert.All(client.ReceiveAll(queued), r => Assert.True(r.Answer > 0, $"alert {r.Event.Alert}"));
        var answers = server.ReceiveAll(client.TakeOutput());
        Assert.Equal(TlsEngine.EventConnected, answers[^1].Event.Kind);
        Assert.Equal(queued, server.TakeOutput());                  // what was queued alone: no ticket after it
    }

    /// <summary>
    /// A client that declined a CertificateRequest (an empty Certificate) leaves no certificate
    /// behind its tickets: their state has no CLIENT_AUTH flag and no leaf hash, and a resumption
    /// with one reports 1.
    /// </summary>
    [Fact]
    public void RecordsNoCertificateWhenTheClientDeclined()
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        byte[] session = Tickets(world, serverFlags: TlsEngine.ClientAuthRequest)[0];
        byte[] state = OpenTicket(TlsSession.TicketOf(session), world.Added[^1].Secret);
        Assert.Equal(0, state[1]);
        Assert.True(state.AsSpan(24, 32).IndexOfAnyExcept((byte)0) < 0);
        using TlsServerHarness server = Server(world.ServerSettings(), flags: TlsEngine.ClientAuthRequest);
        using TlsClientHarness client = Client(world.ClientSettings(), session);
        Assert.Equal(TlsEngine.EventResumed, TlsPump.Run(client, server).ServerConnected);
        Assert.Equal(1, server.Resumed().Answer);
    }
}

/// <summary>RFC 8448's server certificate, read from a section's Certificate message (the
/// section 3 trace's: section 4 resumes it and sends none).</summary>
internal static class Rfc8448Server
{
    /// <summary>The leaf certificate of a section's server Certificate message.</summary>
    /// <param name="section">The section.</param>
    /// <returns>The DER certificate.</returns>
    public static byte[] Certificate(int section)
    {
        byte[] message = Rfc8448.Steps.First(s => s.Section == section && s.Who == "server" && s.Action == "construct a Certificate handshake message")
            .Fields["Certificate"];
        int length = (message[8] << 16) | (message[9] << 8) | message[10];
        return message[11..(11 + length)];
    }
}
