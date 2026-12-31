using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace HttpAsm.Tests;

/// <summary>
/// TLS 1.2 resumption on the engine's server (tls/server12.asm; M3 step 9b; RFC 5077, RFC 5246 7.3's Figure 2): the
/// ticket announced by an empty session_ticket in our ServerHello and sent as a NewSessionTicket before our
/// ChangeCipherSpec - the session's state sealed under the TLS 1.3 ticket keys (opened here by .NET: its
/// HTTPASM_TLS_TICKET_TLS12 flag, the master secret in its PSK's place) or kept by the caller's store - and the
/// abbreviated handshake a ticket of ours buys (the hello's session id echoed, a renewed ticket, our ChangeCipherSpec and
/// Finished, then the client's); every reason a ticket is passed over for a full handshake; no session crossing
/// versions (a TLS 1.2 ticket offered as a TLS 1.3 PSK is passed over); the client's authentication carried through.
/// </summary>
public sealed unsafe class Tls12ResumptionTests
{
    /// <summary>The validation tests' PKI (a root, a CA, a client leaf under clientAuth).</summary>
    private static readonly ValidationPki World = new();

    /// <summary>A TLS 1.2-speaking server with a world's tickets (its clock, keys and filter) and more of its
    /// configuration.</summary>
    /// <param name="world">The tickets' world.</param>
    /// <param name="flags">The configuration's flags.</param>
    /// <param name="suites">Its TLS 1.3 suites (null: the library's).</param>
    /// <param name="keys">Whether the ticket keys are given.</param>
    /// <param name="also">More of the configuration (a store's callbacks), or null.</param>
    /// <param name="kind">The server key's kind (P-256's: ECDHE_ECDSA's suites; an RSA key's: ECDHE_RSA's).</param>
    /// <param name="lifetime">The tickets' lifetime (s; 0: the library's 7,200).</param>
    /// <param name="random">The random source's script, or null for the harness's own.</param>
    /// <returns>The server.</returns>
    private static TlsServerHarness Server(TlsTickets world, uint flags = 0, ushort[]? suites = null, bool keys = true, ConfigSetter? also = null,
        string kind = "p256", uint lifetime = 0, RandomScript? random = null)
    {
        TlsInteropTests.Credential c = Tls12ServerTests.Credential(kind);
        return new TlsServerHarness(c.Key, [c.Certificate], random, suites: suites, flags: flags,
            configure: world.ServerSettings(lifetime: lifetime, keys: keys, also: also));
    }

    /// <summary>A ticket's state, read from its octets.</summary>
    /// <param name="state">The state's 192 octets.</param>
    /// <returns>The state.</returns>
    private static TicketState Read(byte[] state) => MemoryMarshal.Read<TicketState>(state);

    /// <summary>A state's octets.</summary>
    /// <param name="state">The state.</param>
    /// <returns>Its 192 octets.</returns>
    private static byte[] Octets(TicketState state)
    {
        byte[] octets = new byte[sizeof(TicketState)];
        MemoryMarshal.Write(octets, in state);
        return octets;
    }

    /// <summary>
    /// The abbreviated handshake from the client's hello on: the server's flight (ServerHello, a ticket when announced,
    /// ChangeCipherSpec, Finished - which must verify under the resumed master secret), then the client's
    /// ChangeCipherSpec and Finished, every record taken. Between the two the server, its own Finished sent, still
    /// sends no data (httpasm_tls13_send's -1: RFC 5246 7.3, the handshake completes with the client's Finished).
    /// </summary>
    /// <param name="server">The server.</param>
    /// <param name="client">The client, its ticket and <see cref="Tls12TestClient.ResumeMaster"/> set.</param>
    /// <returns>The server's last answer (CONNECTED).</returns>
    private static TlsServerHarness.Received Resume(TlsServerHarness server, Tls12TestClient client)
    {
        TlsServerHarness.Received hello = server.Receive(client.Hello());
        Assert.True(hello.Answer > 0, $"the hello: alert {hello.Event.Alert}");
        client.Take(server.TakeOutput());
        Assert.True(client.Resumed, "the server did not resume");
        Assert.True(client.ServerFinished, "the server's Finished did not verify");
        Assert.Equal(-1L, server.Send([1, 2, 3]));
        List<TlsServerHarness.Received> answers = server.ReceiveAll(client.ChangeCipherSpecAndFinished());
        Assert.All(answers, a => Assert.True(a.Answer > 0, $"the client's flight: alert {a.Event.Alert}"));
        return answers[^1];
    }

    /// <summary>
    /// A hello whose ticket the server must pass over: the server answers with a full handshake's flight (its
    /// Certificate came; nothing resumed), which then completes - with a fresh ticket when the hello asked.
    /// </summary>
    /// <param name="server">The server.</param>
    /// <param name="client">The client.</param>
    /// <param name="what">The case, for the messages.</param>
    private static void Full(TlsServerHarness server, Tls12TestClient client, string what)
    {
        TlsServerHarness.Received hello = server.Receive(client.Hello());
        Assert.True(hello.Answer > 0, $"{what}: the hello: alert {hello.Event.Alert}");
        client.Take(server.TakeOutput());
        Assert.False(client.Resumed, $"{what}: resumed");
        Assert.True(client.ServerDone && client.ServerChain.Count > 0, $"{what}: no full handshake's flight");
        Assert.Empty(client.ServerSessionId);
        bool connected = false;
        foreach (TlsServerHarness.Received f in server.ReceiveAll(client.Flight()))
        {
            Assert.True(f.Answer > 0, $"{what}: the client's flight: alert {f.Event.Alert}");
            connected |= f.Event.Kind == TlsEngine.EventConnected && f.Event.Flags == 0;
        }

        Assert.True(connected, $"{what}: not connected as a full handshake");
        client.Take(server.TakeOutput());
        Assert.True(client.ServerFinished, $"{what}: the server's Finished");
        Assert.Equal(0, server.Resumed().Answer);
    }

    /// <summary>The suites a ticket is issued and resumed under: AES-128-GCM (SHA-256), AES-256-GCM (SHA-384),
    /// ChaCha20-Poly1305 - each the ECDHE_ECDSA one (the server's key is P-256).</summary>
    /// <returns>The suites.</returns>
    public static TheoryData<ushort> Suites() => [0xC02B, 0xC02C, 0xCCA9];

    /// <summary>
    /// A full handshake whose hello carried an empty session_ticket gets one (RFC 5077 3.2, 3.3): the ServerHello's
    /// extensions end with session_ticket, empty, and carry no session id (5077 3.4's SHOULD for a server that will
    /// issue one); a NewSessionTicket comes after the client's Finished and before our ChangeCipherSpec, inside the
    /// transcript the server's Finished covers - its lifetime hint the configuration's 7,200 s, its ticket 240 octets
    /// that .NET opens under the world's key: version 2, HTTPASM_TLS_TICKET_TLS12 alone, the suite, no age_add and no
    /// 0-RTT, created and authenticated now, the lifetime, SHA-256 of "localhost", the master secret. A minute later
    /// a hello offering it (and a session id of its own, server_name and status_request again) is resumed: the
    /// ServerHello echoes the session id and names the session's suite, its extensions renegotiation_info,
    /// extended_master_secret (RFC 7627 5.3), ec_point_formats and session_ticket - none of RFC 6066's (no
    /// server_name: 3; no status_request: 1.1, the older session's extensions ignored), then a renewed ticket (created
    /// now, authenticated when the first was, the same master secret), the server's ChangeCipherSpec and Finished
    /// under keys from the master secret and the new randoms; the client's ChangeCipherSpec and Finished connect it
    /// RESUMED, httpasm_tls13_resumed 1 (no client certificate behind it), no chain, no group or scheme negotiated;
    /// data flows both ways.
    /// </summary>
    /// <param name="suite">The suite.</param>
    [Theory]
    [MemberData(nameof(Suites))]
    [Requirement("RFC5246-7.3-p20#1", "RFC7627-5.3-p8", "RFC6066-3-p14#4", "RFC6066-1.1-p16",
        // (M3 step 9d) the ticket sealed (opened only under the key: authenticated and encrypted, ChaCha20-Poly1305 under
        // a 256-bit key of its own), data after the abbreviated handshake
        "RFC9325-3.4-3", "RFC9325-3.4-4.1", "RFC5246-7.3-p20#2")]
    public void IssuesAndResumesTickets(ushort suite)
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        byte[] ticket, master;
        ulong issued = world.Server.Now;
        using (TlsServerHarness server = Server(world))
        using (var client = new Tls12TestClient { Suites = [suite] })
        {
            Tls12ServerTests.Complete(server, client);
            Assert.Equal([0xFF01, 23, 11, 0, 35], client.ServerExtensions.Select(x => (int)x.Type));
            Assert.Empty(client.ServerExtensions[^1].Data);
            Assert.Empty(client.ServerSessionId);
            Assert.Equal([2, 11, 12, 14, 4, 20], client.ServerMessages.Select(m => (int)m[0]));
            (uint lifetime, ticket) = Assert.Single(client.Tickets);
            Assert.Equal(7200u, lifetime);
            Assert.Equal(TlsEngine.TicketLength, ticket.Length);
            master = client.Master;
            TicketState s = Read(TlsResumptionTests.OpenTicket(ticket, world.Added[^1].Secret));
            Assert.Equal((TlsEngine.TicketVersion, TlsEngine.TicketTls12, suite, 0u, issued, 7200u, 0u, issued),
                (s.Version, s.Flags, s.Suite, s.AgeAdd, s.Created, s.Lifetime, s.MaxEarlyData, s.Authenticated));
            Assert.Equal(SHA256.HashData("localhost"u8), new ReadOnlySpan<byte>(s.ServerName, 32).ToArray());
            Assert.Equal(master, new ReadOnlySpan<byte>(s.Psk, 48).ToArray());
            Assert.Equal(0, server.Resumed().Answer);
        }

        world.Server.Now += 60_000;
        byte[] sessionId = RandomNumberGenerator.GetBytes(32);
        using (TlsServerHarness server = Server(world))
        using (var client = new Tls12TestClient
        {
            Suites = [0xC02B, 0xC02C, 0xCCA9], SessionTicket = ticket, ResumeMaster = master, SessionId = sessionId, StatusRequest = true,
        })
        {
            TlsServerHarness.Received connected = Resume(server, client);
            Assert.Equal((TlsEngine.EventConnected, TlsEngine.EventResumed), (connected.Event.Kind, connected.Event.Flags));
            Assert.Equal(sessionId, client.ServerSessionId);
            Assert.Equal(suite, client.Suite);
            Assert.Equal("DOWNGRD\u0001"u8.ToArray(), client.ServerRandom[24..]);
            Assert.Equal([0xFF01, 23, 11, 35], client.ServerExtensions.Select(x => (int)x.Type));
            Assert.Equal([2, 4, 20], client.ServerMessages.Select(m => (int)m[0]));
            Assert.Equal(1, client.ChangeCipherSpecs);
            (uint lifetime, byte[] renewed) = Assert.Single(client.Tickets);
            Assert.Equal(7200u, lifetime);
            Assert.NotEqual(ticket, renewed);
            TicketState s = Read(TlsResumptionTests.OpenTicket(renewed, world.Added[^1].Secret));
            Assert.Equal((TlsEngine.TicketTls12, suite, world.Server.Now, issued), (s.Flags, s.Suite, s.Created, s.Authenticated));
            Assert.Equal(master, new ReadOnlySpan<byte>(s.Psk, 48).ToArray());
            Assert.Equal(1, server.Resumed().Answer);
            Assert.Equal(-1, server.PeerCertificates().Count);
            Assert.Equal((2, (uint)suite, 0u, 0u), server.Negotiated());
            Assert.Equal(0x0303, server.Version());
            byte[] up = RandomNumberGenerator.GetBytes(5000);
            Assert.Equal(up, server.Receive(client.SealData(up)).Data);
            byte[] down = RandomNumberGenerator.GetBytes(3000);
            Assert.Equal((long)down.Length, server.Send(down));
            client.Take(server.TakeOutput());
            Assert.Equal(down, client.Data.SelectMany(d => d).ToArray());
        }
    }

    /// <summary>
    /// A hello offering a ticket of ours (an extended master secret's session, as all of ours are) without
    /// extended_master_secret is not resumed but refused: RFC 7627 5.3's "MUST abort the abbreviated handshake", which
    /// this server's rule for every hello (RFC 9325 3.5's) answers handshake_failure before any ticket is opened.
    /// </summary>
    [Fact]
    [Requirement("RFC7627-5.3-p6", "RFC7627-5.4-p4#2")]
    public void AbortsAResumptionWithoutTheExtendedMasterSecret()
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        byte[] ticket, master;
        using (TlsServerHarness server = Server(world))
        using (var client = new Tls12TestClient())
        {
            Tls12ServerTests.Complete(server, client);
            ticket = Assert.Single(client.Tickets).Ticket;
            master = client.Master;
        }

        using (TlsServerHarness server = Server(world))
        using (var client = new Tls12TestClient { SessionTicket = ticket, ResumeMaster = master, ExtendedMasterSecret = false })
        {
            Tls12ServerTests.Refused(server, client, server.Receive(client.Hello()), 40, "a resumption without the extended master secret");
            Assert.False(client.Resumed);
        }
    }

    /// <summary>
    /// Every ticket the server must pass over gets a full handshake (and, the hello having carried session_ticket, a
    /// fresh ticket): one under a key the server does not hold; one whose tag does not verify; a state of another
    /// version; a TLS 1.3 session's state (no HTTPASM_TLS_TICKET_TLS12: RFC 9846 E.1); one whose suite the hello does
    /// not offer (RFC 5246 7.4.1.2); one whose AEAD the configuration no longer lists; a TLS 1.2 state naming a suite
    /// none of the six (offered by the hello: no AEAD of ours stands for it); one issued under another server name, or
    /// under one when the hello names none (RFC 6066 3); one past its lifetime; one whose chain authenticated over
    /// seven days ago (RFC 9846 4.7.1-15's bound, kept for TLS 1.2); one without a client certificate behind it when
    /// the configuration requires one; one whose client certificate nobody validated, to a validating configuration;
    /// and an empty session_ticket (a request, resuming nothing). A server with no ticket source judges
    /// no ticket, whether it has a clock or not: a full handshake, no ticket announced.
    /// </summary>
    [Fact]
    [Requirement("RFC6066-3-p14#3", "RFC9325-3.4-3")]
    public void PassesOverTicketsItMustNot()
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        world.Server.Now = World.Now;
        byte[] ticket, master;
        using (TlsServerHarness server = Server(world))
        using (var client = new Tls12TestClient { Suites = [0xC02B] })
        {
            Tls12ServerTests.Complete(server, client);
            ticket = Assert.Single(client.Tickets).Ticket;
            master = client.Master;
        }

        (byte[] name, byte[] secret) = world.Added[^1];
        byte[] Forged(Func<TicketState, TicketState> edit) =>
            TlsResumptionTests.SealTicket(Octets(edit(Read(TlsResumptionTests.OpenTicket(ticket, secret)))), name, secret);
        using var trust = new NativeTrust(World.Root.Der);
        foreach ((string what, Func<byte[]> make, Action<Tls12TestClient>? shape, Func<TlsServerHarness>? serve) in
            new (string, Func<byte[]>, Action<Tls12TestClient>?, Func<TlsServerHarness>?)[]
        {
            ("a key the server does not hold", () => TlsResumptionTests.SealTicket(TlsResumptionTests.OpenTicket(ticket, secret),
                RandomNumberGenerator.GetBytes(16), RandomNumberGenerator.GetBytes(32)), null, null),
            ("a tag that does not verify", () => { byte[] t = [.. ticket]; t[^1] ^= 1; return t; }, null, null),
            ("another version", () => Forged(s => { s.Version = 3; return s; }), null, null),
            ("a TLS 1.3 session's state", () => Forged(s => { s.Flags = 0; s.Suite = 0x1301; return s; }), null, null),
            // (a TLS 1.2 state naming a suite none of the six - only a store could hold one - which this hello lists:
            // no AEAD of ours to resume it under)
            ("a TLS 1.2 state of a suite none of the six", () => Forged(s => { s.Suite = 0x1301; return s; }), c => c.Suites = [0x1301, 0xC02B], null),
            ("a suite the hello does not offer", () => ticket, c => c.Suites = [0xC02C], null),
            ("an AEAD the configuration no longer lists", () => ticket, c => c.Suites = [0xC02B, 0xC02C], () => Server(world, suites: [0x1302])),
            ("another server name", () => ticket, c => c.ServerName = "www.example.com", null),
            ("no server name", () => ticket, c => c.ServerName = null, null),
            ("past its lifetime", () => Forged(s => { s.Created -= 7_201_000; return s; }), null, null),
            ("seven days past its authentication", () => Forged(s => { s.Authenticated -= 604_800_001; return s; }), null, null),
            ("no client certificate where one is required", () => ticket, c =>
            {
                // (the full handshake then asks for one: the client has it)
                TlsInteropTests.Credential own = Tls12ServerTests.Credential("p384");
                c.ClientChain = [own.Certificate];
                c.ClientKey = Tls12ClientAuthTests.Signer("p384", own.Key, 0x0503);
            }, () => Server(world, flags: TlsEngine.ClientAuthRequire)),
            ("a client certificate nobody validated", () => Forged(s => { s.Flags |= TlsEngine.TicketClientAuth; return s; }), null,
                () => Server(world, flags: TlsEngine.ClientAuthRequest, also: c => c->Trust = trust.Store)),
            ("an empty session_ticket", () => [], null, null),
        })
        {
            using TlsServerHarness server = serve?.Invoke() ?? Server(world);
            using var client = new Tls12TestClient { Suites = [0xC02B], SessionTicket = make(), ResumeMaster = master, SessionId = RandomNumberGenerator.GetBytes(16) };
            shape?.Invoke(client);
            Full(server, client, what);
            Assert.True(client.Tickets.Count == 1 && client.Tickets[0].Ticket.Length == TlsEngine.TicketLength, $"{what}: a fresh ticket");
        }

        // a server with no ticket source and no clock: no clock to judge a ticket's age by, so none is judged - a full
        // handshake, and no ticket announced (none can be made)
        using (TlsServerHarness server = Tls12ServerTests.Server())
        using (var client = new Tls12TestClient { Suites = [0xC02B], SessionTicket = ticket, ResumeMaster = master })
        {
            Full(server, client, "a server without tickets or a clock");
            Assert.Empty(client.Tickets);
            Assert.DoesNotContain(client.ServerExtensions, x => x.Type == 35);
        }

        // with a clock (it validates certificates, say) and nothing to open a ticket with, neither keys nor a store: likewise. A client brings
        // it the ticket of another server behind the same name
        using (TlsServerHarness server = Server(world, keys: false))
        using (var client = new Tls12TestClient { Suites = [0xC02B], SessionTicket = ticket, ResumeMaster = master })
        {
            Full(server, client, "a server with a clock and without tickets");
            Assert.Empty(client.Tickets);
            Assert.DoesNotContain(client.ServerExtensions, x => x.Type == 35);
        }
    }

    /// <summary>
    /// No session crosses versions (RFC 9846 E.1): a TLS 1.2 ticket - sealed under the same keys a TLS 1.3 server's
    /// tickets are - offered by a TLS 1.3 client as its PSK identity (a forged session, its TLS 1.3 header kept) is
    /// passed over by the TLS 1.3 server, which completes a full handshake (connected without RESUMED); were it judged
    /// as a PSK it would pass every other check (SHA-256, the name, the times) and fail the handshake at the binder.
    /// </summary>
    [Fact]
    public void TakesNoTls12TicketAsATls13Psk()
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        byte[] ticket12;
        using (TlsServerHarness server = Server(world))
        using (var client = new Tls12TestClient { Suites = [0xC02B] })
        {
            Tls12ServerTests.Complete(server, client);
            ticket12 = Assert.Single(client.Tickets).Ticket;
        }

        TlsInteropTests.Credential c = Tls12ServerTests.Credential("p256");
        byte[] session;
        using (var server = new TlsServerHarness(c.Key, [c.Certificate], configure: world.ServerSettings()))
        using (var client = new TlsClientHarness(configure: world.ClientSettings(), serverName: "localhost"))
        {
            Assert.Equal(0u, TlsPump.Run(client, server).ServerConnected);
            session = client.Sessions[0];
        }

        byte[] forged = [.. session[..TlsSession.Ticket], .. ticket12];
        BitConverter.TryWriteBytes(forged.AsSpan(TlsSession.TicketLength), (ushort)ticket12.Length);
        using (var server = new TlsServerHarness(c.Key, [c.Certificate], configure: world.ServerSettings()))
        using (var client = new TlsClientHarness(configure: world.ClientSettings(), serverName: "localhost", session: forged))
        {
            Assert.Equal(0, client.InitAnswer);
            TlsPump.Seen seen = TlsPump.Run(client, server);
            Assert.Equal(0u, seen.ServerConnected);
            Assert.Equal(0x0304, server.Version());
            Assert.Equal(0, server.Resumed().Answer);
        }
    }

    /// <summary>
    /// The caller's store in place of sealed tickets (its identity the ticket: stateful tickets, RFC 5077 3.4's opaque
    /// ticket): a full handshake stores the session's state (HTTPASM_TLS_TICKET_TLS12, the master secret) and sends
    /// the store's identity as the ticket; offered back, the store's take finds it (asked for that identity), the
    /// handshake is abbreviated, and the renewed ticket is the store's next identity (the first one taken, single use:
    /// offered again, a full handshake). A store that declines, or answers past the room it was given, leaves the
    /// NewSessionTicket owed by our ServerHello empty (RFC 5077 3.3: lifetime 0, no ticket); a take whose state is not
    /// a TLS 1.2 session's, or of another version, is passed over.
    /// </summary>
    [Fact]
    public void ResumesThroughTheCallersStore()
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        using var store = new TicketStore();
        byte[] master;
        using (TlsServerHarness server = Server(world, keys: false, also: store.Settings))
        using (var client = new Tls12TestClient())
        {
            Tls12ServerTests.Complete(server, client);
            (uint lifetime, byte[] ticket) = Assert.Single(client.Tickets);
            Assert.Equal(7200u, lifetime);
            Assert.Equal("ticket-1"u8.ToArray(), ticket);
            TicketState s = Assert.Single(store.Stored);
            Assert.Equal((TlsEngine.TicketTls12, client.Suite), (s.Flags, s.Suite));
            master = client.Master;
            Assert.Equal(master, new ReadOnlySpan<byte>(s.Psk, 48).ToArray());
        }

        using (TlsServerHarness server = Server(world, keys: false, also: store.Settings))
        using (var client = new Tls12TestClient { SessionTicket = "ticket-1"u8.ToArray(), ResumeMaster = master })
        {
            Assert.Equal(TlsEngine.EventResumed, Resume(server, client).Event.Flags);
            Assert.Equal(["ticket-1"u8.ToArray()], store.Asked);
            Assert.False(store.Holds("ticket-1"u8.ToArray()));
            Assert.Equal("ticket-2"u8.ToArray(), Assert.Single(client.Tickets).Ticket);
        }

        using (TlsServerHarness server = Server(world, keys: false, also: store.Settings))
        using (var client = new Tls12TestClient { SessionTicket = "ticket-1"u8.ToArray(), ResumeMaster = master })
        {
            Full(server, client, "a ticket taken already");
        }

        foreach ((string what, Action<TicketStore> shape) in new (string, Action<TicketStore>)[]
        {
            ("a store that declines", s => s.Naming = _ => null),
            ("a store answering past its room", s => s.Lie = TlsEngine.IdentityMax + 1),
        })
        {
            using var declining = new TicketStore();
            shape(declining);
            using TlsServerHarness server = Server(world, keys: false, also: declining.Settings);
            using var client = new Tls12TestClient();
            Tls12ServerTests.Complete(server, client);
            Assert.True(client.Tickets is [(0, [])], $"{what}: {string.Join(",", client.Tickets.Select(t => t.Ticket.Length))}");
        }

        foreach ((string what, StateEdit tamper) in new (string, StateEdit)[]
        {
            ("a TLS 1.3 session's state", s => s->Flags = 0),
            ("another version", s => s->Version = 3),
        })
        {
            store.Tamper = tamper;
            store.Put("ticket-9"u8.ToArray(), store.Stored[0]);
            using TlsServerHarness server = Server(world, keys: false, also: store.Settings);
            using var client = new Tls12TestClient { SessionTicket = "ticket-9"u8.ToArray(), ResumeMaster = master };
            Full(server, client, what);
        }
    }

    /// <summary>
    /// The ticket owed once our ServerHello announced it, when it cannot be made after all, goes empty (RFC 5077 3.3:
    /// a zero-length ticket, lifetime 0): a clock that reads 0 (it cannot date the ticket), ticket keys that hold no
    /// key. And nothing is announced - no session_ticket in our ServerHello, no NewSessionTicket - without a ticket
    /// source (keys or a store: init refuses either without a clock), or for a hello without session_ticket.
    /// </summary>
    [Fact]
    public void AnnouncesTicketsOnlyWhenOwed()
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        TicketKeys* none = (TicketKeys*)NativeMemory.AllocZeroed((nuint)sizeof(TicketKeys));
        try
        {
            foreach ((string what, Func<TlsServerHarness> make, Action? before) in new (string, Func<TlsServerHarness>, Action?)[]
            {
                ("a clock that reads 0", () => Server(world), () => world.Server.Now = 0),
                ("keys holding none", () => Server(world, also: c => c->TicketKeys = none), null),
            })
            {
                world.Server.Now = 1_798_761_600_000;
                before?.Invoke();
                using TlsServerHarness server = make();
                using var client = new Tls12TestClient();
                Tls12ServerTests.Complete(server, client);
                Assert.Equal(35, client.ServerExtensions[^1].Type);
                Assert.True(client.Tickets is [(0, [])], what);
            }

            world.Server.Now = 1_798_761_600_000;
            foreach ((string what, Func<TlsServerHarness> make, byte[]? asked) in new (string, Func<TlsServerHarness>, byte[]?)[]
            {
                ("no ticket source", () => Server(world, keys: false), []),
                ("a hello without session_ticket", () => Server(world), null),
            })
            {
                using TlsServerHarness server = make();
                using var client = new Tls12TestClient { SessionTicket = asked };
                Tls12ServerTests.Complete(server, client);
                Assert.DoesNotContain(client.ServerExtensions, x => x.Type == 35);
                Assert.True(client.Tickets.Count == 0 && client.ServerMessages.All(m => m[0] != 4), what);
            }
        }
        finally
        {
            NativeMemory.Free(none);
        }
    }

    /// <summary>
    /// The client's authentication carried through resumption: under HTTPASM_TLS_CLIENT_AUTH_REQUIRE a full handshake
    /// with a client certificate issues a ticket whose state has HTTPASM_TLS_TICKET_CLIENT_AUTH and the leaf's
    /// SHA-256; resumed (no certificate asked: an abbreviated handshake has no CertificateRequest),
    /// httpasm_tls13_resumed answers 2 with that hash, and the renewed ticket carries both. With a trust store the
    /// chain validated in the full handshake marks the ticket VERIFIED; the resumed connection reports VERIFIED beside
    /// RESUMED and httpasm_tls13_peer_verified answers 2 (validated behind the session). A client that declined under
    /// HTTPASM_TLS_CLIENT_AUTH_REQUEST gets a ticket without CLIENT_AUTH, which a validating server resumes (nothing to
    /// have validated): httpasm_tls13_resumed 1.
    /// </summary>
    [Fact]
    public void CarriesTheClientsAuthenticationThroughResumption()
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        world.Server.Now = World.Now;
        using var trust = new NativeTrust(World.Root.Der);
        byte[] leafHash = SHA256.HashData(World.ClientLeaf.Der);
        foreach (bool validating in new[] { false, true })
        {
            ConfigSetter? also = validating ? c => c->Trust = trust.Store : null;
            Tls12TestClient Client() => new()
            {
                ClientChain = World.ClientChain,
                ClientKey = Tls12ClientAuthTests.Signer("p256", World.ClientLeaf.Key.ExportPkcs8PrivateKey(), 0x0403),
            };

            byte[] ticket, master;
            using (TlsServerHarness server = Server(world, flags: TlsEngine.ClientAuthRequire, also: also))
            using (Tls12TestClient client = Client())
            {
                Tls12ServerTests.Complete(server, client);
                ticket = Assert.Single(client.Tickets).Ticket;
                master = client.Master;
                TicketState s = Read(TlsResumptionTests.OpenTicket(ticket, world.Added[^1].Secret));
                byte flags = (byte)(TlsEngine.TicketTls12 | TlsEngine.TicketClientAuth | (validating ? TlsEngine.TicketVerified : 0));
                Assert.Equal(flags, s.Flags);
                Assert.Equal(leafHash, new ReadOnlySpan<byte>(s.ClientLeaf, 32).ToArray());
            }

            using (TlsServerHarness server = Server(world, flags: TlsEngine.ClientAuthRequire, also: also))
            using (var client = new Tls12TestClient { SessionTicket = ticket, ResumeMaster = master })
            {
                TlsServerHarness.Received connected = Resume(server, client);
                Assert.Equal(TlsEngine.EventResumed | (validating ? TlsEngine.EventVerified : 0), connected.Event.Flags);
                Assert.Null(client.Request);
                (int answer, byte[] leaf) = server.Resumed();
                Assert.Equal(2, answer);
                Assert.Equal(leafHash, leaf);
                Assert.Equal(validating ? 2 : 0, server.Verified().Answer);
                TicketState s = Read(TlsResumptionTests.OpenTicket(Assert.Single(client.Tickets).Ticket, world.Added[^1].Secret));
                Assert.Equal(TlsEngine.TicketClientAuth, s.Flags & TlsEngine.TicketClientAuth);
                Assert.Equal(validating ? TlsEngine.TicketVerified : 0, s.Flags & TlsEngine.TicketVerified);
                Assert.Equal(leafHash, new ReadOnlySpan<byte>(s.ClientLeaf, 32).ToArray());
            }
        }

        // a client that declined (an empty Certificate under REQUEST, to a validating server): its ticket carries no
        // CLIENT_AUTH (nothing behind it to validate), and the validating server resumes it - httpasm_tls13_resumed 1
        ConfigSetter trusting = c => c->Trust = trust.Store;
        byte[] declined, declinedMaster;
        using (TlsServerHarness server = Server(world, flags: TlsEngine.ClientAuthRequest, also: trusting))
        using (var client = new Tls12TestClient { ClientChain = [] })
        {
            Tls12ServerTests.Complete(server, client);
            declined = Assert.Single(client.Tickets).Ticket;
            declinedMaster = client.Master;
            Assert.Equal(TlsEngine.TicketTls12, Read(TlsResumptionTests.OpenTicket(declined, world.Added[^1].Secret)).Flags);
        }

        using (TlsServerHarness server = Server(world, flags: TlsEngine.ClientAuthRequest, also: trusting))
        using (var client = new Tls12TestClient { SessionTicket = declined, ResumeMaster = declinedMaster })
        {
            Assert.Equal(TlsEngine.EventResumed, Resume(server, client).Event.Flags);
            Assert.Equal(1, server.Resumed().Answer);
        }
    }

    /// <summary>
    /// The abbreviated handshake's end refused by its alert, each sent under our write key (on since our
    /// ChangeCipherSpec): the client's Finished without its ChangeCipherSpec (unexpected_message: a message where the
    /// record must come), one that does not verify (decrypt_error), and a second ChangeCipherSpec
    /// (unexpected_message).
    /// </summary>
    [Fact]
    [Requirement("RFC5246-7.4.9-p4", "RFC5246-7.4-p4#1")]
    public void RefusesAnAbbreviatedHandshakesBadEnd()
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        byte[] ticket, master;
        using (TlsServerHarness server = Server(world))
        using (var client = new Tls12TestClient())
        {
            Tls12ServerTests.Complete(server, client);
            ticket = Assert.Single(client.Tickets).Ticket;
            master = client.Master;
        }

        foreach ((string what, Func<Tls12TestClient, byte[]> flight, uint alert) in new (string, Func<Tls12TestClient, byte[]>, uint)[]
        {
            ("a Finished without the ChangeCipherSpec", c => Tls12TestClient.Plain(22, TlsTestClient.Message(20, new byte[12])), 10),
            ("a Finished that does not verify", c => { c.EditOwn = m => m[0] == 20 ? [.. m[..^1], (byte)(m[^1] ^ 1)] : m; return c.ChangeCipherSpecAndFinished(); }, 51),
            ("a second ChangeCipherSpec", c => [.. Tls12TestClient.Plain(20, [1]), .. Tls12TestClient.Plain(20, [1])], 10),
        })
        {
            using TlsServerHarness server = Server(world);
            using var client = new Tls12TestClient { SessionTicket = ticket, ResumeMaster = master };
            Assert.True(server.Receive(client.Hello()).Answer > 0);
            client.Take(server.TakeOutput());
            Assert.True(client.Resumed, what);
            Tls12ServerTests.Refused(server, client, server.ReceiveAll(flight(client))[^1], alert, what);
        }
    }

    /// <summary>
    /// A resumed connection's records are held to the client's record_size_limit as a full handshake's are (RFC 8449 4:
    /// the limit binds the keys the handshake that carried it made - an abbreviated one's too): resumed under a hello
    /// asking 64, the server answers record_size_limit and every record of 3,000 octets of data carries 64 octets at
    /// most; resumed under one asking none, the same data goes in larger records.
    /// </summary>
    [Fact]
    [Requirement("RFC8449-4-p7")]
    public void KeepsTheClientsRecordSizeLimitWhenResuming()
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        byte[] ticket, master;
        using (TlsServerHarness server = Server(world))
        using (var client = new Tls12TestClient())
        {
            Tls12ServerTests.Complete(server, client);
            ticket = Assert.Single(client.Tickets).Ticket;
            master = client.Master;
        }

        foreach (ushort? limit in new ushort?[] { 64, null })
        {
            using TlsServerHarness server = Server(world);
            using var client = new Tls12TestClient { SessionTicket = ticket, ResumeMaster = master, RecordSizeLimit = limit };
            Assert.Equal(TlsEngine.EventResumed, Resume(server, client).Event.Flags);
            Assert.Equal(limit is not null, client.ServerExtensions.Any(x => x.Type == 28));
            byte[] down = RandomNumberGenerator.GetBytes(3000);
            for (int sent = 0; sent < down.Length;)
            {
                long taken = server.Send(down.AsSpan(sent));
                Assert.True(taken > 0, $"limit {limit}: send took {taken}");
                sent += (int)taken;
                client.Take(server.TakeOutput());
            }

            Assert.Equal(down, client.Data.SelectMany(d => d).ToArray());
            int most = client.Data.Max(d => d.Length);
            Assert.True(limit is null ? most > 64 : most == 64, $"limit {limit}: records of {most} octets at most");
        }
    }

    /// <summary>An RSA key's suites: ECDHE_RSA with AES-128-GCM, AES-256-GCM and ChaCha20-Poly1305.</summary>
    /// <returns>The suites.</returns>
    public static TheoryData<ushort> RsaSuites() => [0xC02F, 0xC030, 0xCCA8];

    /// <summary>
    /// Each ECDHE_RSA suite issued under an RSA key and resumed under it: the session's suite taken back to its TLS 1.3
    /// twin by AEAD and hash whichever kind of key signed its first handshake (a resumed handshake signs nothing).
    /// </summary>
    /// <param name="suite">The suite.</param>
    [Theory]
    [MemberData(nameof(RsaSuites))]
    public void ResumesTheRsaKeysSuites(ushort suite)
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        byte[] ticket, master;
        using (TlsServerHarness server = Server(world, kind: "rsa2048"))
        using (var client = new Tls12TestClient { Suites = [suite] })
        {
            Tls12ServerTests.Complete(server, client);
            ticket = Assert.Single(client.Tickets).Ticket;
            master = client.Master;
        }

        using (TlsServerHarness server = Server(world, kind: "rsa2048"))
        using (var client = new Tls12TestClient { Suites = [suite], SessionTicket = ticket, ResumeMaster = master, SessionId = RandomNumberGenerator.GetBytes(32) })
        {
            Assert.Equal(TlsEngine.EventResumed, Resume(server, client).Event.Flags);
            Assert.Equal(suite, client.Suite);
        }
    }

    /// <summary>
    /// RFC 9846 4.7.1-15's bound, which the engine keeps for TLS 1.2's tickets too: a chain of resumptions stays within
    /// seven days of the full handshake that authenticated the client. With tickets of a week, a resumption six days
    /// on renews the ticket for the day that is left; one at exactly seven days still resumes, but its renewed ticket
    /// is the empty one (RFC 5077 3.3: lifetime 0, no ticket - none of the week is left), as is one with less than a
    /// second left.
    /// </summary>
    [Fact]
    [Requirement("RFC9846-4.7.1-15", "RFC9325-3.4-4.3", "RFC9325-3.4-4.4")]
    public void BoundsAResumptionChainToSevenDays()
    {
        Platform.RequireLinuxX64();
        const ulong day = 86_400_000;
        using var world = new TlsTickets();
        ulong start = world.Server.Now;
        byte[] ticket, master;
        using (TlsServerHarness server = Server(world, lifetime: 604_800))
        using (var client = new Tls12TestClient())
        {
            Tls12ServerTests.Complete(server, client);
            (uint lifetime, ticket) = Assert.Single(client.Tickets);
            Assert.Equal(604_800u, lifetime);
            master = client.Master;
        }

        foreach ((ulong at, uint renewed) in new (ulong, uint)[] { (6 * day, 86_400), (7 * day, 0), ((7 * day) - 500, 0) })
        {
            world.Server.Now = start + at;
            using TlsServerHarness server = Server(world, lifetime: 604_800);
            using var client = new Tls12TestClient { SessionTicket = ticket, ResumeMaster = master };
            Assert.Equal(TlsEngine.EventResumed, Resume(server, client).Event.Flags);
            (uint lifetime, byte[] next) = Assert.Single(client.Tickets);
            Assert.True(lifetime == renewed && (renewed == 0) == (next.Length == 0), $"at {at} ms: lifetime {lifetime}, {next.Length} octets");
        }
    }

    /// <summary>
    /// A clock the engine reads through its configuration (time and time_context): the first reading one value, every
    /// later one another - a chain's seven days ending between two readings of one handshake.
    /// </summary>
    /// <param name="context">Three counters: [0] the readings so far, [1] the first's value, [2] every later one's (ms).</param>
    /// <returns>The reading (ms).</returns>
    [UnmanagedCallersOnly]
    private static ulong SteppedClock(void* context)
    {
        ulong* cell = (ulong*)context;
        return cell[0]++ == 0 ? cell[1] : cell[2];
    }

    /// <summary>
    /// A chain's seven days ending between the two clock readings of an abbreviated handshake: the hello's, which resumes
    /// the session (its chain authenticated exactly seven days before: within them), and the renewed ticket's, a second
    /// later - the renewed ticket is the empty one (RFC 9846 4.7.1-15's bound measured again where the ticket is made,
    /// none of its seconds left), never one of the configuration's lifetime past the chain's seven days.
    /// </summary>
    [Fact]
    [Requirement("RFC9846-4.7.1-15")]
    public void RenewsNoTicketPastTheChainsSevenDays()
    {
        Platform.RequireLinuxX64();
        const ulong Week = 7 * 86_400_000;
        using var world = new TlsTickets();
        ulong start = world.Server.Now;
        byte[] ticket, master;
        using (TlsServerHarness server = Server(world, lifetime: 604_800))
        using (var client = new Tls12TestClient())
        {
            Tls12ServerTests.Complete(server, client);
            ticket = Assert.Single(client.Tickets).Ticket;
            master = client.Master;
        }

        // (the cell outlives the server, which reads it through its configuration until disposed)
        ulong* cell = (ulong*)NativeMemory.AllocZeroed(3 * sizeof(ulong));
        try
        {
            cell[1] = start + Week;                                 // the hello's reading: the seven days' last instant
            cell[2] = start + Week + 1000;                          // every later one: a second past them
            using TlsServerHarness server = Server(world, lifetime: 604_800, also: c =>
            {
                c->Time = &SteppedClock;
                c->TimeContext = cell;
            });
            using var client = new Tls12TestClient { SessionTicket = ticket, ResumeMaster = master };
            Assert.Equal(TlsEngine.EventResumed, Resume(server, client).Event.Flags);
            Assert.True(cell[0] >= 2, $"{cell[0]} readings");
            (uint lifetime, byte[] next) = Assert.Single(client.Tickets);
            Assert.True(lifetime == 0 && next.Length == 0, $"lifetime {lifetime}, {next.Length} octets");
        }
        finally
        {
            NativeMemory.Free(cell);
        }
    }

    /// <summary>
    /// A ticket judged by a clock set back (another server of the same keys behind this one): one created "after" now
    /// counts as just issued, and a chain authenticated "after" now as authenticated now - resumed.
    /// </summary>
    [Fact]
    public void TakesTicketsFromAClockSetBack()
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        byte[] ticket, master;
        using (TlsServerHarness server = Server(world))
        using (var client = new Tls12TestClient())
        {
            Tls12ServerTests.Complete(server, client);
            ticket = Assert.Single(client.Tickets).Ticket;
            master = client.Master;
        }

        world.Server.Now -= 60_000;
        using (TlsServerHarness server = Server(world))
        using (var client = new Tls12TestClient { SessionTicket = ticket, ResumeMaster = master })
        {
            Assert.Equal(TlsEngine.EventResumed, Resume(server, client).Event.Flags);
        }
    }

    /// <summary>
    /// The random source failing at the renewed ticket's draw (its seal's salt) in an abbreviated handshake: the ticket
    /// goes in our first flight there (RFC 5077 3.3), so the hello fails with internal_error, in the clear (our
    /// ChangeCipherSpec never went) - the server random drawn before it, nothing after.
    /// </summary>
    [Fact]
    public void FailsWhenTheRenewedTicketsDrawFails()
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        byte[] ticket, master;
        using (TlsServerHarness server = Server(world))
        using (var client = new Tls12TestClient())
        {
            Tls12ServerTests.Complete(server, client);
            ticket = Assert.Single(client.Tickets).Ticket;
            master = client.Master;
        }

        var script = new RandomScript { FailAt = 2 };
        using TlsServerHarness failing = Server(world, random: script);
        using var resuming = new Tls12TestClient { SessionTicket = ticket, ResumeMaster = master };
        TlsServerHarness.Received r = failing.Receive(resuming.Hello());
        Assert.True(r.Answer == -1 && r.Event.Alert == 80, $"answer {r.Answer}, alert {r.Event.Alert}");
        Assert.Equal(24, script.Lengths[0]);
        Assert.Equal(2, script.Lengths.Count);
        Assert.Equal(TlsTestClient.Plain(21, [2, 80]), failing.TakeOutput());
    }
}
