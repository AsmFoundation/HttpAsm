using System.Buffers.Binary;
using System.Security.Cryptography;

namespace HttpAsm.Tests;

/// <summary>
/// The engine's client (M2 step 4e) against the tests' own server (<see cref="TlsTestServer"/>,
/// whose PSK key schedule and resumption secret are written apart from the engine): a session
/// resumed with it (the client's binder-free key schedule checked by the script's Finished), the
/// tickets it sends saved with the PSKs the script derives on its side, and every refusal of a
/// resumption, of 0-RTT and of ticket_request where it does not belong, each by its alert; the
/// ticket_request a second hello keeps; NewSessionTickets of every shape (a lifetime past seven
/// days, none, unknown extensions, early_data cut short, too many in a record, a ticket past the
/// client's bound).
/// </summary>
public sealed class TlsClientPskTests
{
    /// <summary>The engine server's credential, for the sessions (P-256).</summary>
    private static readonly TlsInteropTests.Credential P256 = TlsClientTests.Credential("p256");

    /// <summary>A session from a full handshake with the engine's own server in a world (its first
    /// ticket).</summary>
    /// <param name="world">The world.</param>
    /// <param name="maxEarly">The 0-RTT allowance its tickets carry.</param>
    /// <param name="suite">The handshake's one suite.</param>
    /// <returns>The session.</returns>
    private static byte[] Session(TlsTickets world, uint maxEarly = 0, ushort suite = 0x1301)
    {
        using var server = new TlsServerHarness(P256.Key, [P256.Certificate], suites: [suite], configure: world.ServerSettings(maxEarlyData: maxEarly));
        using var client = new TlsClientHarness(suites: [suite], configure: world.ClientSettings());
        TlsPump.Seen seen = TlsPump.Run(client, server);
        Assert.True(seen.ClientConnected is not null, $"alerts {seen.ClientAlert}/{seen.ServerAlert}");
        return client.Sessions[0];
    }

    /// <summary>What a run against the script ended with.</summary>
    /// <param name="Client">The client (the caller disposes it).</param>
    /// <param name="Answers">Its receive answers, in order.</param>
    /// <param name="Server">The script.</param>
    private sealed record Outcome(TlsClientHarness Client, List<TlsServerHarness.Received> Answers, TlsTestServer Server) : IDisposable
    {
        /// <summary>The client's failure alert, or null.</summary>
        public uint? Alert => Answers.Where(r => r.Answer < 0).Select(r => (uint?)r.Event.Alert).FirstOrDefault();

        /// <summary>The CONNECTED event's flags, or null when it did not connect.</summary>
        public uint? Connected => Answers.Any(r => r.Event.Kind == TlsEngine.EventConnected)
            ? Answers.First(r => r.Event.Kind == TlsEngine.EventConnected).Event.Flags : null;

        /// <summary>Releases both sides.</summary>
        public void Dispose()
        {
            Client.Dispose();
            Server.Dispose();
        }
    }

    /// <summary>
    /// Runs the client (groups x25519 then secp256r1, one share, suites AES-128-GCM and
    /// AES-256-GCM, the world's clock, a session when given) against the script: its first flight
    /// answered (a change_cipher_spec and 0-RTT records in it are the script's to ignore), the
    /// script's records fed in, the client's output given back, until neither has more.
    /// </summary>
    /// <param name="world">The world.</param>
    /// <param name="session">The session offered, or null.</param>
    /// <param name="knob">What the script does differently.</param>
    /// <param name="resume">client_init's flags.</param>
    /// <param name="flags">The client configuration's flags.</param>
    /// <param name="settings">The client's 4e fields (null: the world's clock alone).</param>
    /// <param name="suites">The client's suites (null: AES-128-GCM and AES-256-GCM).</param>
    /// <returns>What happened.</returns>
    private static Outcome Run(TlsTickets world, byte[]? session, Action<TlsTestServer> knob, uint resume = 0, uint flags = 0, ClientConfigSetter? settings = null,
        ushort[]? suites = null)
    {
        var server = new TlsTestServer();
        knob(server);
        var client = new TlsClientHarness(groups: [TlsEngine.X25519, TlsEngine.Secp256r1], shareCount: 1, suites: suites ?? [0x1301, 0x1302], flags: flags,
            configure: settings ?? world.ClientSettings(), session: session, resumeFlags: resume);
        Assert.Equal(0, client.InitAnswer);
        var answers = new List<TlsServerHarness.Received>();
        byte[] flight = server.Answer(client.TakeOutput());
        for (int round = 0; round < 6 && flight.Length > 0; round++)
        {
            answers.AddRange(client.ReceiveAll(flight));
            byte[] back = client.TakeOutput();
            if (back.Length == 0)
            {
                break;
            }

            try
            {
                server.Take(back);
            }
            catch (CryptographicException) when (answers.Any(r => r.Answer < 0))
            {
                // the client failed while it still wrote under its early key (0-RTT offered, as
                // BoringSSL's client does until EncryptedExtensions settles it): the script has no
                // early key to open its alert with; the client's own event says what it sent
                break;
            }

            flight = server.TakeOutput();
        }

        return new Outcome(client, answers, server);
    }

    /// <summary>The script's knobs for taking a session's PSK: its key schedule from the PSK,
    /// pre_shared_key naming identity 0 in its ServerHello, a flight of EncryptedExtensions and
    /// Finished.</summary>
    /// <param name="session">The client's session.</param>
    /// <returns>The knob.</returns>
    private static Action<TlsTestServer> Resuming(byte[] session) => s =>
    {
        s.Psk = TlsSession.PskOf(session);
        s.HelloExtra.Add((41, [0, 0]));
        s.Order = [8, 20];
    };

    /// <summary>
    /// Resumed by the script: its ServerHello takes the PSK (selected_identity 0), its flight is
    /// EncryptedExtensions and Finished, and the client's Finished - under keys from the PSK's
    /// early secret - verifies at the script; CONNECTED with RESUMED, the session's server leaf
    /// reported. Then the script's tickets: each saved session holds the PSK the script derives
    /// from its own resumption secret and the ticket's nonce, the lifetime, age_add, ticket and
    /// 0-RTT allowance the ticket said, the client's clock as it came, and the leaf carried on.
    /// </summary>
    [Fact]
    [Requirement("RFC9846-4.7.1-2#1", "RFC9846-4.7.1-2#3", "RFC9846-4.3.11-9#1", "RFC9846-9.2-4.5.1")]
    public void ResumesWithTheTestServerAndSavesItsTickets()
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        byte[] session = Session(world);
        using Outcome run = Run(world, session, Resuming(session));
        Assert.True(run.Connected == TlsEngine.EventResumed, $"connected {run.Connected}, alert {run.Alert}");
        Assert.True(run.Server.ClientFinished);
        (int answer, byte[] leaf) = run.Client.Resumed();
        Assert.Equal(2, answer);
        Assert.Equal(SHA256.HashData(P256.Certificate), leaf);
        Assert.Equal(-1, run.Client.PeerCount());

        world.Client.Now += 1234;
        byte[] early = [0, 42, 0, 4, 0, 0, 0x10, 0];
        byte[] two = [.. TlsTestServer.TicketMessage(3600, 0xAABBCCDD, [7], [5, 5, 5, 5], early),
                      .. TlsTestServer.TicketMessage(60, 1, [8, 9], [6], [])];
        TlsServerHarness.Received r = run.Client.Receive(run.Server.Seal(22, two));
        Assert.Equal(TlsEngine.EventTicket, r.Event.Kind);
        Assert.Equal(2u, (uint)r.Event.Length);
        Assert.Equal(2, run.Client.Sessions.Count);
        byte[] first = run.Client.Sessions[0], second = run.Client.Sessions[1];
        Assert.Equal(run.Server.TicketPsk([7]), TlsSession.PskOf(first));
        Assert.Equal(run.Server.TicketPsk([8, 9]), TlsSession.PskOf(second));
        Assert.Equal(3600u, BitConverter.ToUInt32(first, TlsSession.Lifetime));
        Assert.Equal(0xAABBCCDDu, BitConverter.ToUInt32(first, TlsSession.AgeAdd));
        Assert.Equal(4096u, BitConverter.ToUInt32(first, TlsSession.Early));
        Assert.Equal(TlsEngine.TicketEarlyData, first[TlsSession.Flags]);
        Assert.Equal(world.Client.Now, BitConverter.ToUInt64(first, TlsSession.Received));
        Assert.Equal([5, 5, 5, 5], TlsSession.TicketOf(first));
        Assert.Equal(SHA256.HashData(P256.Certificate), first[TlsSession.Leaf..(TlsSession.Leaf + 32)]);
        Assert.Equal(0, second[TlsSession.Flags]);
        Assert.Equal([6], TlsSession.TicketOf(second));
    }

    /// <summary>
    /// What a client must refuse of a server's answer to its PSK, 0-RTT or ticket_request, each by
    /// its alert: selected_identity past our one PSK, a PSK under a suite of another hash, a PSK
    /// without key_share (we offer psk_dhe_ke alone: illegal_parameter, 4.3.11-9); pre_shared_key
    /// when we offered none (unsupported_extension); a Certificate or a server EndOfEarlyData in a
    /// resumed flight (unexpected_message: 4.6-2#4); early_data in EncryptedExtensions when we
    /// offered no 0-RTT (unsupported_extension), or with our PSK not taken (illegal_parameter);
    /// early_data or ticket_request in a ServerHello, ticket_request in a HelloRetryRequest
    /// (illegal_parameter: RFC 9149 3), ticket_request in EncryptedExtensions when we sent none
    /// (unsupported_extension).
    /// </summary>
    [Fact]
    [Requirement("RFC9846-4.3.11-9#1", "RFC9846-4.3.11-9#2", "RFC9846-4.3.11-10#1", "RFC9846-4.3.11-10#2", "RFC9846-4.6-2#3", "RFC9846-4.6-2#4",
        "RFC9149-3-12#2")]
    public void RefusesWhatItMustOfAResumption()
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        byte[] session = Session(world, 1024);
        var cases = new (string What, bool Offer, uint Resume, Action<TlsTestServer> Knob, uint Flags, uint Alert)[]
        {
            ("selected_identity 1", true, 0, s => { Resuming(session)(s); s.HelloExtra[0] = (41, [0, 1]); }, 0, 47),
            ("a PSK under SHA-384", true, 0, s => { Resuming(session)(s); s.Suite = 0x1302; }, 0, 47),
            ("a PSK without key_share", true, 0, s => { Resuming(session)(s); s.OmitKeyShare = true; }, 0, 47),
            ("a PSK not offered", false, 0, Resuming(session), 0, 110),
            ("a Certificate in a resumed flight", true, 0, s => { Resuming(session)(s); s.Order = [8, 11, 15, 20]; }, 0, 10),
            ("the server's EndOfEarlyData", true, TlsEngine.ResumeEarlyData, s => { Resuming(session)(s); s.EncryptedExtensions.Add((42, [])); s.Order = [8, 5, 20]; }, 0, 10),
            ("early_data not offered", false, 0, s => s.EncryptedExtensions.Add((42, [])), 0, 110),
            ("early_data with the PSK not taken", true, TlsEngine.ResumeEarlyData, s => s.EncryptedExtensions.Add((42, [])), 0, 47),
            ("early_data in the ServerHello", true, TlsEngine.ResumeEarlyData, s => s.HelloExtra.Add((42, [])), 0, 47),
            ("ticket_request in the ServerHello", false, 0, s => s.HelloExtra.Add((58, [1])), TlsEngine.ClientTicketRequest, 47),
            ("ticket_request in a retry", false, 0, s => { s.Retry = true; s.RetryGroup = TlsEngine.Secp256r1; s.RetryExtra.Add((58, [1])); }, TlsEngine.ClientTicketRequest, 47),
            ("ticket_request not sent", false, 0, s => s.EncryptedExtensions.Add((58, [1])), 0, 110),
        };
        foreach ((string what, bool offer, uint resume, Action<TlsTestServer> knob, uint flags, uint alert) in cases)
        {
            using Outcome run = Run(world, offer ? session : null, knob, resume, flags);
            Assert.True(run.Alert == alert, $"{what}: alert {run.Alert} (expected {alert}), connected {run.Connected}");
            if (resume == 0)
            {
                // (with 0-RTT offered the alert went under the early key: the script cannot read it)
                Assert.Contains((byte)alert, run.Server.Alerts);
            }
        }
    }

    /// <summary>
    /// EncryptedExtensions accepting our 0-RTT while the server chose another suite than the
    /// session's (one of its hash, so the PSK itself was taken): our early data went under the
    /// session's suite (4.3.10), so the acceptance is refused with illegal_parameter.
    /// </summary>
    [Fact]
    [Requirement("RFC9846-4.3.11-10#2")]
    public void RefusesEarlyDataAcceptedUnderAnotherSuite()
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        byte[] session = Session(world, 1024);
        using Outcome run = Run(world, session, s =>
        {
            Resuming(session)(s);
            s.Suite = 0x1303;
            s.EncryptedExtensions.Add((42, []));
        }, TlsEngine.ResumeEarlyData, suites: [0x1301, 0x1303]);
        Assert.Equal(47u, run.Alert);
    }

    /// <summary>
    /// 4f: EncryptedExtensions accepting our 0-RTT under another protocol than the session's (the
    /// session's protocol h2, white-box; the server choosing http/1.1, which we offered too): our
    /// early data was written for h2 (RFC 9846 4.3.10: 0-RTT goes under the PSK's protocol), so the
    /// acceptance is refused with illegal_parameter. (The acceptance under the session's protocol
    /// is TlsNamesTests.TakesEarlyDataUnderTheTicketsProtocolAlone's, with the engine's server: the
    /// script reads no early data.)
    /// </summary>
    [Fact]
    [Requirement("RFC9846-4.3.10-10#2")]
    public unsafe void RefusesEarlyDataAcceptedUnderAnotherProtocol()
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        byte[] session = Session(world, 1024);
        SHA256.HashData("h2"u8).CopyTo(session.AsSpan(TlsSession.Alpn));
        using var list = new NativeOctets(Protocols.List("h2", "http/1.1"));
        ClientConfigSetter settings = c =>
        {
            world.ClientSettings()(c);
            c->Alpn = list.Pointer;
            c->AlpnLength = (uint)list.Length;
        };
        using Outcome run = Run(world, session, s =>
        {
            Resuming(session)(s);
            s.EncryptedExtensions.Add((42, []));
            s.EncryptedExtensions.Add((16, Protocols.Extension("http/1.1")));
        }, TlsEngine.ResumeEarlyData, settings: settings);
        Assert.Equal(47u, run.Alert);
    }

    /// <summary>
    /// ticket_request (RFC 9149): a client configured with it sends new_session_count and
    /// resumption_count as configured, and its second hello after a retry carries the very same
    /// extension (3-13); a client not configured with it sends none.
    /// </summary>
    [Fact]
    [Requirement("RFC9149-3-3", "RFC9149-3-6", "RFC9149-3-13#1", "RFC9149-3-13#2")]
    public void KeepsItsTicketRequestInASecondHello()
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        using (Outcome run = Run(world, null, s => { s.Retry = true; s.RetryGroup = TlsEngine.Secp256r1; s.Group = TlsEngine.Secp256r1; }, flags: TlsEngine.ClientTicketRequest,
            settings: world.ClientSettings(true, 3, 1)))
        {
            Assert.True(run.Connected is not null, $"alert {run.Alert}");
            Assert.Equal(2, run.Server.Hellos.Count);
            foreach (byte[] hello in run.Server.Hellos)
            {
                Assert.Equal([3, 1], TlsClientTests.Extensions(hello).Single(e => e.Type == 58).Data);
            }
        }

        using (Outcome run = Run(world, null, _ => { }))
        {
            Assert.DoesNotContain(TlsClientTests.Extensions(run.Server.Hellos[0]), e => e.Type == 58);
        }
    }

    /// <summary>
    /// NewSessionTickets of every shape, once connected: a lifetime past seven days is
    /// illegal_parameter (4.7.1's MUST NOT, which Go enforces so too); a lifetime of 0 is dropped
    /// (no event); unknown extensions are ignored (4.7.1-9.10.1); early_data cut to 3 octets is
    /// decode_error; five in one record make a TICKET event of four (the rest dropped); a ticket
    /// of 4,097 octets is dropped (past the hello's room), one of 4,096 kept. session_save asks
    /// for its room (minus the octets), answers 0 past the count, and 0 again after the next
    /// receive call (the tickets are gone with the input).
    /// </summary>
    [Fact]
    [Requirement("RFC9846-4.7.1-9.2.1#1", "RFC9846-4.7.1-9.10.1", "RFC9846-4.7.1-2#4", "RFC9149-6-1#2", "RFC9846-9.3-4.2.1#2")]
    public void TakesTicketsOfEveryShape()
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        TlsServerHarness.Received Ticket(Outcome run, params byte[][] messages) => run.Client.Receive(run.Server.Seal(22, [.. messages.SelectMany(m => m)]));
        using (Outcome run = Run(world, null, _ => { }))
        {
            Assert.Equal(47u, Ticket(run, TlsTestServer.TicketMessage(604_801, 0, [0], [1], [])).Event.Alert);
        }

        using (Outcome run = Run(world, null, _ => { }))
        {
            Assert.Equal(TlsEngine.EventNone, Ticket(run, TlsTestServer.TicketMessage(0, 0, [0], [1], [])).Event.Kind);
            Assert.Empty(run.Client.Sessions);
            TlsServerHarness.Received r = Ticket(run, TlsTestServer.TicketMessage(604_800, 0, [0], [1], [0x12, 0x34, 0, 1, 9]));
            Assert.Equal(TlsEngine.EventTicket, r.Event.Kind);
            Assert.Equal(604_800u, BitConverter.ToUInt32(Assert.Single(run.Client.Sessions), TlsSession.Lifetime));
            Assert.Equal(-(TlsEngine.SessionHeader + 1), run.Client.SessionSaveAnswer(0, 10));
            Assert.Equal(0, run.Client.SessionSaveAnswer(1, 1000));
            Assert.Equal(TlsEngine.EventData, run.Client.Receive(run.Server.Seal(23, [1])).Event.Kind);
            Assert.Equal(0, run.Client.SessionSaveAnswer(0, 1000));
        }

        using (Outcome run = Run(world, null, _ => { }))
        {
            Assert.Equal(50u, Ticket(run, TlsTestServer.TicketMessage(60, 0, [0], [1], [0, 42, 0, 3, 0, 0, 1])).Event.Alert);
        }

        using (Outcome run = Run(world, null, _ => { }))
        {
            TlsServerHarness.Received r = Ticket(run, [.. Enumerable.Range(0, 5).Select(i => TlsTestServer.TicketMessage(60, 0, [(byte)i], [(byte)i], []))]);
            Assert.Equal(4u, (uint)r.Event.Length);
            Assert.Equal([0, 1, 2, 3], run.Client.Sessions.Select(s => TlsSession.TicketOf(s)[0]).ToArray());
            Assert.Equal(TlsEngine.EventNone, Ticket(run, TlsTestServer.TicketMessage(60, 0, [9], new byte[4097], [])).Event.Kind);
            r = Ticket(run, TlsTestServer.TicketMessage(60, 0, [9], new byte[4096], []));
            Assert.Equal(TlsEngine.EventTicket, r.Event.Kind);
            Assert.Equal(TlsEngine.SessionHeader + 4096, run.Client.Sessions[^1].Length);
        }
    }
}
