using System.Buffers.Binary;
using System.Security.Cryptography;

namespace HttpAsm.Tests;

/// <summary>
/// The engine's server (M2 step 4e) against the tests' own client (<see cref="TlsTestClient"/>,
/// whose binders, PSK key schedule and 0-RTT records are written apart from the engine): tickets
/// whose PSKs the test client derives on its own and resumes with, 0-RTT included; the first
/// usable PSK of several taken with only its binder checked; and the rules, each by its alert -
/// a binder that does not validate or is cut short, a PSK without psk_key_exchange_modes or not
/// last, early_data in a second hello, what may come under the early key - and psk_ke alone
/// answered with a full handshake and no ticket, ticket_request answered in EncryptedExtensions.
/// </summary>
public sealed class TlsServerPskTests
{
    /// <summary>The server's credential (P-256, made once).</summary>
    private static readonly TlsInteropTests.Credential P256 = TlsClientTests.Credential("p256");

    /// <summary>The age_add of the stored state.</summary>
    private const uint AgeAdd = 0x1234_5678;

    /// <summary>A store holding one state under "id-1": a PSK of AES-128-GCM-SHA256's hash, issued
    /// a second ago by the world's server clock, allowing 1,024 octets of 0-RTT, under the
    /// server_name the test client sends ("localhost": 4f's binding) and no protocol.</summary>
    /// <param name="world">The world (its server clock dates the state).</param>
    /// <param name="psk">The PSK (32 random octets: returned for the test client).</param>
    /// <param name="flags">The state's flags (0-RTT allowed by default).</param>
    /// <returns>The store (single use off: tests take its ticket more than once).</returns>
    private static unsafe TicketStore Store(TlsTickets world, out byte[] psk, byte flags = TlsEngine.TicketEarlyData)
    {
        psk = RandomNumberGenerator.GetBytes(32);
        var store = new TicketStore { SingleUse = false, Naming = _ => null };
        TicketState state = default;
        state.Version = TlsEngine.TicketVersion;
        state.Flags = flags;
        SHA256.HashData("localhost"u8).CopyTo(new Span<byte>(state.ServerName, 32));
        state.Suite = 0x1301;
        state.AgeAdd = AgeAdd;
        state.Created = world.Server.Now - 1000;
        state.Authenticated = state.Created;
        state.Lifetime = 7200;
        state.MaxEarlyData = 1024;
        psk.CopyTo(new Span<byte>(state.Psk, 48));
        store.Put("id-1"u8.ToArray(), state);
        return store;
    }

    /// <summary>A server of the world, its tickets the store's (or, with no store, sealed under the
    /// world's keys), 0-RTT allowed.</summary>
    /// <param name="world">The world.</param>
    /// <param name="store">The store, or null.</param>
    /// <param name="groups">The server's groups (null: the library's).</param>
    /// <returns>The server.</returns>
    private static TlsServerHarness Server(TlsTickets world, TicketStore? store, ushort[]? groups = null) =>
        new(P256.Key, [P256.Certificate], groups: groups, configure: world.ServerSettings(maxEarlyData: 1024, keys: store is null, also: store?.Settings));

    /// <summary>A test client offering the stored PSK as "id-1", its age a second (the
    /// obfuscation added).</summary>
    /// <param name="psk">The PSK.</param>
    /// <returns>The client.</returns>
    private static TlsTestClient Offering(byte[] psk)
    {
        var client = new TlsTestClient { Suites = [0x1301] };
        client.Psks.Add(("id-1"u8.ToArray(), unchecked(1000u + AgeAdd), psk));
        return client;
    }

    /// <summary>
    /// The first PSK the server can take, of two offered: the first an identity it does not hold
    /// (its binder garbage: only the chosen PSK's binder is checked), the second the store's -
    /// selected_identity 1, the resumed flight (no Certificate, no CertificateVerify), no
    /// psk_key_exchange_modes from the server in any message, a key share both ways (psk_dhe_ke),
    /// and the handshake completes resumed.
    /// </summary>
    [Fact]
    [Requirement("RFC9846-4.3.11-7#1", "RFC9846-4.3.11-8#3", "RFC9846-4.3.11-8#4", "RFC9846-4.3.9-2#3", "RFC9846-4.3.9-3", "RFC9846-4.3.9-5.4.1",
        "RFC9846-4.3.11-5#2")]
    public void TakesTheFirstPskItCanOpen()
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        using TicketStore store = Store(world, out byte[] psk);
        using TlsServerHarness server = Server(world, store);
        using var client = new TlsTestClient { Suites = [0x1301] };
        client.Psks.Add(("not-ours"u8.ToArray(), 7u, RandomNumberGenerator.GetBytes(32)));
        client.Psks.Add(("id-1"u8.ToArray(), unchecked(1000u + AgeAdd), psk));
        client.BinderEdit = (i, b) => i == 0 ? RandomNumberGenerator.GetBytes(b.Length) : b;
        TlsServerRulesTests.Complete(server, client);
        Assert.Equal(1, client.SelectedIdentity);
        Assert.Empty(client.Certificate);
        Assert.Equal(0, client.Scheme);
        Assert.DoesNotContain((ushort)45, TlsTestClient.ExtensionTypes(client.EncryptedExtensions[2..]));
        Assert.Equal(1, server.Resumed().Answer);
        Assert.Equal([.. "not-ours"u8, .. "id-1"u8], store.Asked.SelectMany(a => a).ToArray());
        TlsServerHarness.Received r = server.Receive(client.SealData("resumed"u8.ToArray()));
        Assert.Equal("resumed"u8.ToArray(), r.Data);
    }

    /// <summary>
    /// The binder decides (4.3.11-8#2): one that does not validate is decrypt_error; one of the
    /// hash's length plus 16 is decrypt_error too (another length cannot validate); one of 31
    /// octets breaks PskBinderEntry's syntax (32 at least): decode_error. Nothing resumes.
    /// </summary>
    [Fact]
    [Requirement("RFC9846-4.3.11-8#1", "RFC9846-4.3.11-8#2")]
    public void RefusesABinderThatDoesNotValidate()
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        using TicketStore store = Store(world, out byte[] psk);
        foreach ((Func<int, byte[], byte[]> edit, uint alert, string what) in new (Func<int, byte[], byte[]>, uint, string)[]
        {
            ((_, b) => { b[^1] ^= 1; return b; }, 51, "a flipped binder"),
            ((_, b) => [.. b, .. new byte[16]], 51, "a binder of 48 octets"),
            ((_, b) => b[..31], 50, "a binder of 31 octets"),
        })
        {
            using TlsServerHarness server = Server(world, store);
            using TlsTestClient client = Offering(psk);
            client.BinderEdit = edit;
            TlsServerHarness.Received r = server.Receive(client.Hello());
            TlsServerRulesTests.Refused(server, client, r, alert, what);
        }
    }

    /// <summary>
    /// psk_key_exchange_modes: a PSK offered without the extension is refused (4.3.9-2#2:
    /// missing_extension); psk_ke alone gets a full handshake (the engine takes PSKs only with a
    /// key exchange: 4.3.9-2#3) and no ticket after it (4.3.9-2#4: none the client could use);
    /// psk_ke then psk_dhe_ke resumes. The server never sends the extension (4.3.9-3).
    /// </summary>
    [Fact]
    [Requirement("RFC9846-4.3.9-2#2", "RFC9846-4.3.9-2#3", "RFC9846-4.3.9-2#4", "RFC9846-4.3.9-3", "RFC9846-4.3.9-5.2.1",
        "RFC9846-4.7.1-1", "RFC9846-4.2.1-4", "RFC9846-9.2-4.6.1")]
    public void KeepsToPskKeyExchangeModes()
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        using TicketStore store = Store(world, out byte[] psk);
        using (TlsServerHarness server = Server(world, store))
        using (TlsTestClient client = Offering(psk))
        {
            client.Omit.Add(45);
            TlsServerRulesTests.Refused(server, client, server.Receive(client.Hello()), 109, "a PSK without psk_key_exchange_modes");
        }

        // psk_ke alone, against a server sealing its own tickets: full, and no ticket
        using (TlsServerHarness server = Server(world, null))
        using (TlsTestClient client = Offering(psk))
        {
            client.PskModes = [0];
            TlsServerRulesTests.Complete(server, client);
            Assert.Null(client.SelectedIdentity);
            Assert.NotEmpty(client.Certificate);
            client.Take(server.TakeOutput());
            Assert.Empty(client.Tickets);
            Assert.Equal(0, server.Resumed().Answer);
        }

        using (TlsServerHarness server = Server(world, store))
        using (TlsTestClient client = Offering(psk))
        {
            client.PskModes = [0, 1];
            TlsServerRulesTests.Complete(server, client);
            Assert.Equal(0, client.SelectedIdentity);
        }
    }

    /// <summary>pre_shared_key anywhere but last is illegal_parameter (4.3.11-11#2).</summary>
    [Fact]
    [Requirement("RFC9846-4.3.11-11#1", "RFC9846-4.3.11-11#2", "RFC9846-4.3-13#2")]
    public void RefusesAPskThatIsNotLast()
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        using TicketStore store = Store(world, out byte[] psk);
        using TlsServerHarness server = Server(world, store);
        using TlsTestClient client = Offering(psk);
        client.PskNotLast = true;
        TlsServerRulesTests.Refused(server, client, server.Receive(client.Hello()), 47, "pre_shared_key not last");
    }

    /// <summary>
    /// The server's tickets, read by the test client: two after a full handshake, each with a
    /// lifetime of 7,200 s, a fresh ticket_age_add, a nonce of its own (0, 1), a 240-octet ticket
    /// and early_data's allowance; the PSK the test client derives from its own resumption secret
    /// is the one the server sealed (the ticket opened with .NET). Resumed with it by the test
    /// client, 0-RTT included: the early data arrives as EARLY_DATA, the client's EndOfEarlyData
    /// and Finished (under keys it computed itself) are taken, and the connection is RESUMED and
    /// EARLY_ACCEPTED.
    /// </summary>
    [Fact]
    [Requirement("RFC9846-4.7.1-1", "RFC9846-4.7.1-9.4.1", "RFC9846-4.3.10-1", "RFC9846-4.3.10-5", "RFC9846-4.6-2#1",
        "RFC9846-4.3.10-10#1", "RFC9846-4.3-8#2", "RFC9846-4.3.11.3-1")]
    public void IssuesTicketsATestClientResumesWith()
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        byte[] ticket, ticketPsk;
        using (TlsServerHarness server = Server(world, null))
        using (var client = new TlsTestClient { Suites = [0x1301] })
        {
            TlsServerRulesTests.Complete(server, client);
            client.Take(server.TakeOutput());
            Assert.Equal(2, client.Tickets.Count);
            for (int i = 0; i < 2; i++)
            {
                byte[] t = client.Tickets[i];
                Assert.Equal(7200u, BinaryPrimitives.ReadUInt32BigEndian(t));
                Assert.Equal([1, (byte)i], t[8..10]);
                Assert.Equal(TlsEngine.TicketLength, BinaryPrimitives.ReadUInt16BigEndian(t.AsSpan(10)));
                Assert.Equal([0, 8, 0, 42, 0, 4, 0, 0, 4, 0], t[(12 + TlsEngine.TicketLength)..]);
            }

            Assert.NotEqual(client.Tickets[0][4..8], client.Tickets[1][4..8]);
            ticket = client.Tickets[0][12..(12 + TlsEngine.TicketLength)];
            ticketPsk = client.TicketPsk(client.Tickets[0]);
            byte[] state = TlsResumptionTests.OpenTicket(ticket, world.Added[^1].Secret);
            Assert.Equal(ticketPsk, state[144..176]);
            uint ageAdd = BinaryPrimitives.ReadUInt32BigEndian(client.Tickets[0].AsSpan(4));
            world.Server.Now += 3000;

            using TlsServerHarness resumed = Server(world, null);
            using var again = new TlsTestClient { Suites = [0x1301], OfferEarlyData = true };
            again.Psks.Add((ticket, unchecked(3000u + ageAdd), ticketPsk));
            var early = new List<TlsServerHarness.Received>(resumed.ReceiveAll([.. again.Hello(), .. again.EarlySeal(23, "early bird"u8.ToArray())]));
            Assert.Equal("early bird"u8.ToArray(), early.Single(r => r.Event.Kind == TlsEngine.EventEarlyData).Data);
            again.Take(resumed.TakeOutput());
            Assert.True(again.ServerFinished);
            Assert.True(again.EarlyAccepted);
            Assert.Equal(0, again.SelectedIdentity);
            var last = resumed.ReceiveAll(again.Finished());
            Assert.Equal(TlsEngine.EventConnected, last[^1].Event.Kind);
            Assert.Equal(TlsEngine.EventResumed | TlsEngine.EventEarlyAccepted, last[^1].Event.Flags);
        }
    }

    /// <summary>
    /// Under the early key only 0-RTT data and EndOfEarlyData may come (4.6): an EndOfEarlyData
    /// with a body is decode_error; a Finished in its place unexpected_message; a flight without
    /// EndOfEarlyData (the Finished under the handshake key, which the server cannot open while
    /// it reads under the early key) bad_record_mac. A test client that offered 0-RTT the server
    /// rejected (its ticket not issued with it) sends no EndOfEarlyData, and its early records
    /// are skipped: the handshake completes.
    /// </summary>
    [Fact]
    [Requirement("RFC9846-4.6-2#1", "RFC9846-4.6-2#2", "RFC9846-4.3.10-14", "RFC9846-4.3.10-15#2")]
    public void TakesOnlyEarlyDataAndEndOfEarlyDataUnderTheEarlyKey()
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        using TicketStore store = Store(world, out byte[] psk);
        void Fails(Action<TlsTestClient> edit, uint alert, string what)
        {
            using TlsServerHarness server = Server(world, store);
            using TlsTestClient client = Offering(psk);
            client.OfferEarlyData = true;
            Assert.All(server.ReceiveAll(client.Hello()), r => Assert.True(r.Answer > 0, $"{what}: alert {r.Event.Alert}"));
            client.Take(server.TakeOutput());
            Assert.True(client.EarlyAccepted, what);
            edit(client);
            var answers = server.ReceiveAll(client.Finished());
            Assert.True(answers[^1].Answer == -1 && answers[^1].Event.Alert == alert, $"{what}: {answers[^1].Answer}, alert {answers[^1].Event.Alert}");
        }

        Fails(c => c.EndOfEarlyData = TlsTestClient.Message(5, [0]), 50, "an EndOfEarlyData with a body");
        Fails(c => c.OmitEndOfEarlyData = true, 20, "no EndOfEarlyData");
        using (TlsServerHarness server = Server(world, store))
        using (TlsTestClient client = Offering(psk))
        {
            client.OfferEarlyData = true;
            Assert.All(server.ReceiveAll(client.Hello()), r => Assert.True(r.Answer > 0));
            client.Take(server.TakeOutput());
            TlsServerHarness.Received r = server.Receive(client.EarlySeal(22, TlsTestClient.Message(20, new byte[32])));
            Assert.True(r.Answer == -1 && r.Event.Alert == 10, $"a Finished under the early key: alert {r.Event.Alert}");
        }

        using TicketStore without = Store(world, out byte[] other, flags: 0);
        using (TlsServerHarness server = Server(world, without))
        using (TlsTestClient client = Offering(other))
        {
            client.OfferEarlyData = true;
            var first = server.ReceiveAll([.. client.Hello(), .. client.EarlySeal(23, new byte[500])]);
            Assert.All(first, r => Assert.True(r.Answer > 0 && r.Event.Kind == TlsEngine.EventNone, $"alert {r.Event.Alert}"));
            client.Take(server.TakeOutput());
            Assert.False(client.EarlyAccepted);
            Assert.Equal(TlsEngine.EventResumed | TlsEngine.EventEarlyRejected, server.ReceiveAll(client.Finished())[^1].Event.Flags);
        }
    }

    /// <summary>
    /// early_data in a second hello (after a HelloRetryRequest) is illegal_parameter: a client MUST
    /// NOT send it (4.3.10), and the server, which rejected 0-RTT with its retry, refuses the hello.
    /// </summary>
    [Fact]
    [Requirement("RFC9846-4.3.10-9.2.1")]
    public void RefusesEarlyDataInASecondHello()
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        using TicketStore store = Store(world, out byte[] psk);
        using TlsServerHarness server = Server(world, store, [TlsEngine.Secp256r1]);
        using TlsTestClient client = Offering(psk);
        client.OfferEarlyData = true;
        Assert.True(server.Receive(client.Hello()).Answer > 0);
        client.Take(server.TakeOutput());
        Assert.True(client.Retried);
        client.Extra.Add((42, []));
        TlsServerRulesTests.Refused(server, client, server.Receive(client.Hello()), 47, "early_data in a second hello");
    }

    /// <summary>
    /// ticket_request (RFC 9149): the server answers it in EncryptedExtensions with the tickets it
    /// will send - the lesser of the client's count and its own (new_session_count 1: one; 0:
    /// none) - and sends that many; neither the ServerHello nor a HelloRetryRequest carries it.
    /// </summary>
    [Fact]
    [Requirement("RFC9149-3-9", "RFC9149-3-12#1", "RFC9149-3-8#1")]
    public void AnswersTicketRequestInEncryptedExtensions()
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        foreach (byte asked in new byte[] { 1, 0 })
        {
            using TlsServerHarness server = Server(world, null, [TlsEngine.Secp256r1]);
            using var client = new TlsTestClient();
            client.Extra.Add((58, [asked, 5]));
            Assert.True(server.Receive(client.Hello()).Answer > 0);
            byte[] retry = server.TakeOutput();
            int sid = retry[5 + 4 + 2 + 32];
            Assert.DoesNotContain((ushort)58, TlsTestClient.ExtensionTypes(retry[(5 + 4 + 2 + 32 + 1 + sid + 2 + 1 + 2)..]));
            client.Take(retry);
            Assert.True(client.Retried);
            Assert.True(server.Receive(client.Hello()).Answer > 0);
            byte[] flight = server.TakeOutput();
            client.Take(flight);
            List<ushort> ee = TlsTestClient.ExtensionTypes(client.EncryptedExtensions[2..]);
            Assert.Contains((ushort)58, ee);
            byte[] block = client.EncryptedExtensions[2..];
            int at = 0;
            while (BinaryPrimitives.ReadUInt16BigEndian(block.AsSpan(at)) != 58)
            {
                at += 4 + BinaryPrimitives.ReadUInt16BigEndian(block.AsSpan(at + 2));
            }

            Assert.Equal([0, 1, asked], block[(at + 2)..(at + 5)]);
            Assert.All(server.ReceiveAll(client.Finished()), r => Assert.True(r.Answer > 0));
            client.Take(server.TakeOutput());
            Assert.Equal(asked, client.Tickets.Count);
        }
    }
    /// <summary>
    /// A hello without signature_algorithms (RFC 9846 9.2: required only without a PSK): resumed
    /// when the server takes its PSK (the scheme left unchosen: no CertificateVerify is made), and
    /// missing_extension when the PSK it offers is not one the server holds (a full handshake would
    /// need the list).
    /// </summary>
    [Fact]
    [Requirement("RFC9846-4.3.11-7#2")]
    public void NeedsSignatureAlgorithmsOnlyWithoutAPsk()
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        using TicketStore store = Store(world, out byte[] psk);
        using (TlsServerHarness server = Server(world, store))
        using (TlsTestClient client = Offering(psk))
        {
            client.Omit.Add(13);
            TlsServerRulesTests.Complete(server, client);
            Assert.Equal(0, client.SelectedIdentity);
            Assert.Equal(1, server.Resumed().Answer);
        }

        using (TlsServerHarness server = Server(world, store))
        using (var client = new TlsTestClient { Suites = [0x1301] })
        {
            client.Psks.Add(("not-ours"u8.ToArray(), 0u, RandomNumberGenerator.GetBytes(32)));
            client.Omit.Add(13);
            TlsServerRulesTests.Refused(server, client, server.Receive(client.Hello()), 109, "no signature_algorithms and no PSK taken");
        }
    }

    /// <summary>
    /// After a HelloRetryRequest the second hello's binder is judged (over message_hash, the retry
    /// and that hello): resumed when it validates; decrypt_error when it does not.
    /// </summary>
    [Fact]
    [Requirement("RFC9846-4.3.11-8#1", "RFC9846-4.3.11-8#2")]
    public void JudgesTheBinderOfASecondHello()
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        using TicketStore store = Store(world, out byte[] psk);
        foreach (bool forged in new[] { false, true })
        {
            using TlsServerHarness server = Server(world, store, [TlsEngine.Secp256r1]);
            using TlsTestClient client = Offering(psk);
            Assert.True(server.Receive(client.Hello()).Answer > 0);
            client.Take(server.TakeOutput());
            Assert.True(client.Retried);
            if (forged)
            {
                client.BinderEdit = (_, b) => { b[0] ^= 0x80; return b; };
                TlsServerRulesTests.Refused(server, client, server.Receive(client.Hello()), 51, "a second hello's binder forged");
            }
            else
            {
                Assert.True(server.Receive(client.Hello()).Answer > 0);
                client.Take(server.TakeOutput());
                Assert.True(client.ServerFinished);
                Assert.Equal(0, client.SelectedIdentity);
            }
        }
    }

    /// <summary>
    /// A server that cannot take a PSK passes every offer over and completes a full handshake: one
    /// without any 4e configuration (no clock), and one with a clock but neither ticket keys nor a
    /// store (which also owes no ticket after it).
    /// </summary>
    [Fact]
    [Requirement("RFC9846-4.3.11-7#2")]
    public unsafe void PassesOverPsksItCannotTake()
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        byte[] psk = RandomNumberGenerator.GetBytes(32);
        foreach (bool clock in new[] { false, true })
        {
            ConfigSetter? withClock = clock
                ? c =>
                {
                    c->Time = &TlsClock.Read;
                    c->TimeContext = world.Server.Cell;
                }
                : null;
            using var server = new TlsServerHarness(P256.Key, [P256.Certificate], configure: withClock);
            using TlsTestClient client = Offering(psk);
            TlsServerRulesTests.Complete(server, client);
            Assert.Null(client.SelectedIdentity);
            Assert.NotEmpty(client.Certificate);
            client.Take(server.TakeOutput());
            Assert.Empty(client.Tickets);
        }
    }

    /// <summary>
    /// psk_key_exchange_modes read whole: psk_dhe_ke found wherever it stands in the list (here
    /// first, before psk_ke), and the PSK taken.
    /// </summary>
    [Fact]
    [Requirement("RFC9846-4.3.9-2#3")]
    public void FindsPskDheKeAnywhereInTheModes()
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        using TicketStore store = Store(world, out byte[] psk);
        using TlsServerHarness server = Server(world, store);
        using TlsTestClient client = Offering(psk);
        client.PskModes = [1, 0];
        TlsServerRulesTests.Complete(server, client);
        Assert.Equal(0, client.SelectedIdentity);
    }

    /// <summary>
    /// 0-RTT only under the first identity (4.3.10-10#1): early_data offered with two PSKs, the
    /// first one the server does not hold, the second taken - resumed, 0-RTT rejected, the early
    /// record skipped.
    /// </summary>
    [Fact]
    [Requirement("RFC9846-4.3.10-10#1", "RFC9846-4.3.10-5")]
    public void TakesEarlyDataOnlyUnderTheFirstIdentity()
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        using TicketStore store = Store(world, out byte[] psk);
        using TlsServerHarness server = Server(world, store);
        using var client = new TlsTestClient { Suites = [0x1301], OfferEarlyData = true };
        client.Psks.Add(("not-ours"u8.ToArray(), 0u, RandomNumberGenerator.GetBytes(32)));
        client.Psks.Add(("id-1"u8.ToArray(), unchecked(1000u + AgeAdd), psk));
        var first = server.ReceiveAll([.. client.Hello(), .. client.EarlySeal(23, new byte[100])]);
        Assert.All(first, r => Assert.True(r.Answer > 0 && r.Event.Kind == TlsEngine.EventNone, $"alert {r.Event.Alert}"));
        client.Take(server.TakeOutput());
        Assert.Equal(1, client.SelectedIdentity);
        Assert.False(client.EarlyAccepted);
        Assert.Equal(TlsEngine.EventResumed | TlsEngine.EventEarlyRejected, server.ReceiveAll(client.Finished())[^1].Event.Flags);
    }

    /// <summary>
    /// Early records under the accepted early key: an empty one brings nothing (no event: 5.4's
    /// zero-length application data), and application data inside a handshake message being
    /// gathered (EndOfEarlyData's first two octets came in a record of their own) is
    /// unexpected_message (5.1: no interleaving).
    /// </summary>
    [Fact]
    [Requirement("RFC9846-4.3.10-15#1")]
    public void KeepsTheRecordRulesUnderTheEarlyKey()
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        using TicketStore store = Store(world, out byte[] psk);
        using TlsServerHarness server = Server(world, store);
        using TlsTestClient client = Offering(psk);
        client.OfferEarlyData = true;
        Assert.All(server.ReceiveAll(client.Hello()), r => Assert.True(r.Answer > 0));
        TlsServerHarness.Received empty = server.Receive(client.EarlySeal(23, []));
        Assert.True(empty.Answer > 0 && empty.Event.Kind == TlsEngine.EventNone, $"an empty early record: {empty.Event.Kind}, alert {empty.Event.Alert}");
        Assert.True(server.Receive(client.EarlySeal(22, [5, 0])).Answer > 0);
        TlsServerHarness.Received inside = server.Receive(client.EarlySeal(23, [1]));
        Assert.True(inside.Answer == -1 && inside.Event.Alert == 10, $"data inside a message: {inside.Answer}, alert {inside.Event.Alert}");
    }
}
