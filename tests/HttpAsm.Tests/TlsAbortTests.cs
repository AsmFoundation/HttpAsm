namespace HttpAsm.Tests;

/// <summary>
/// What the engine has for a caller that judges its peer's certificates itself: the moment for it, which over TLS 1.2 is inside the handshake (HTTPASM_TLS_EVENT_AUTHENTICATED); httpasm_tls13_abort, which ends a connection with an alert of the
/// caller's; and session tickets that wait for its word (httpasm_tls13_hold_tickets, httpasm_tls13_give_tickets), for whoever comes back with one shows no certificate.
/// </summary>
/// <remarks>Both ends are the engine's, in one process, and no socket is between them: a test stops between any two records. <see cref="TlsJudgeTests"/> has the server that is built on it.</remarks>
public sealed class TlsAbortTests
{
    /// <summary>The versions of TLS, as httpasm_tls13_version says them.</summary>
    private const int Tls13 = 0x0304, Tls12 = 0x0303;

    /// <summary>TLS alerts.</summary>
    private const uint UnknownCa = 48, InternalError = 80;

    /// <summary>Either version.</summary>
    public static TheoryData<int> Versions => [Tls13, Tls12];

    /// <summary>
    /// A TLS 1.2 client's certificate is told as soon as its signature holds, once, with the handshake still under way: its ChangeCipherSpec is not read, nothing of ours waits to be sent, and the chain is there to be read. Whoever goes on finds the
    /// handshake ended as ever.
    /// </summary>
    /// <param name="kind">The kind of the client's key.</param>
    [Theory]
    [InlineData("p256")]
    [InlineData("p384")]
    [InlineData("rsa2048")]
    public void ATls12ClientsCertificateIsToldInsideItsHandshake(string kind)
    {
        Platform.RequireLinuxX64();
        using TlsServerHarness server = Server(Tls12);
        using TlsClientHarness client = Client(Tls12, kind);
        (uint told, byte[] rest) = Shown(client, server);
        Assert.Equal((TlsEngine.EventAuthenticated, 1, 0), (told, server.Progress(), server.Queued));
        Assert.Equal(20, rest[0]);                                      // a ChangeCipherSpec's record
        Assert.Equal(TlsClientTests.Credential(kind).Certificate, Assert.Single(server.PeerChain()));

        List<TlsServerHarness.Received> then = server.ReceiveAll(rest);
        Assert.Single(then, r => r.Event.Kind == TlsEngine.EventConnected);
        Assert.DoesNotContain(then, r => r.Event.Kind == TlsEngine.EventAuthenticated);
        Assert.Single(client.ReceiveAll(server.TakeOutput()), r => r.Event.Kind == TlsEngine.EventConnected);
        Talks(client, server);
    }

    /// <summary>A TLS 1.3 client's certificate comes with the flight that ends its handshake, so CONNECTED tells of it, and nothing before.</summary>
    [Fact]
    public void ATls13ClientsCertificateIsToldAsItConnects()
    {
        Platform.RequireLinuxX64();
        using TlsServerHarness server = Server(Tls13);
        using TlsClientHarness client = Client(Tls13);
        (uint told, byte[] rest) = Shown(client, server);
        Assert.Equal((TlsEngine.EventConnected, 2, 0), (told, server.Progress(), rest.Length));
        Assert.Equal(TlsClientTests.Credential("p384").Certificate, Assert.Single(server.PeerChain()));
        Talks(client, server);
    }

    /// <summary>Of a client that shows none there is nothing to tell but its connection.</summary>
    /// <param name="version">The version of TLS.</param>
    [Theory]
    [MemberData(nameof(Versions))]
    public void NobodyIsToldOfACertificateThatWasNotShown(int version)
    {
        Platform.RequireLinuxX64();
        using TlsServerHarness server = Server(version);
        using TlsClientHarness client = Client(version, kind: null);
        TlsPump.Seen seen = TlsPump.Run(client, server);
        Assert.NotNull(seen.ServerConnected);
        Assert.False(seen.ServerSaw(TlsEngine.EventAuthenticated));
        Assert.Equal(0, server.PeerCount());
    }

    /// <summary>
    /// An abort ends the connection with the caller's alert, whichever it is, as a failure of the engine's own does: the client reads it, over TLS 1.2 in the clear and with no connection to its name; the engine takes nothing more, sends nothing more and
    /// says the same alert to whoever asks. A second abort is refused.
    /// </summary>
    /// <param name="version">The version of TLS.</param>
    /// <param name="alert">The alert.</param>
    [Theory]
    [InlineData(Tls13, 1u)]
    [InlineData(Tls13, UnknownCa)]
    [InlineData(Tls13, 255u)]
    [InlineData(Tls12, 1u)]
    [InlineData(Tls12, UnknownCa)]
    [InlineData(Tls12, 255u)]
    public void AnAbortEndsTheConnectionWithTheCallersAlert(int version, uint alert)
    {
        Platform.RequireLinuxX64();
        using TlsServerHarness server = Server(version);
        using TlsClientHarness client = Client(version);
        (_, byte[] rest) = Shown(client, server);

        Assert.Equal(0, server.Abort(alert));
        Assert.Equal(-1, server.Progress());
        Assert.Equal(-1, server.Abort(UnknownCa));
        Assert.Equal(-1, server.Send("x"u8));
        TlsServerHarness.Received after = server.Receive(rest.Length > 0 ? rest : [23, 3, 3, 0, 1, 0]);
        Assert.Equal((-1L, TlsEngine.EventFailed, alert, 0u), (after.Answer, after.Event.Kind, after.Event.Alert, after.Event.Flags & TlsEngine.EventPeer));

        byte[] output = server.TakeOutput();
        if (version == Tls12)
        {
            Assert.Equal([21, 3, 3, 0, 2, 2, (byte)alert], output);
        }

        List<TlsServerHarness.Received> got = client.ReceiveAll(output);
        Assert.Equal((TlsEngine.EventFailed, alert, TlsEngine.EventPeer), (got[^1].Event.Kind, got[^1].Event.Alert, got[^1].Event.Flags & TlsEngine.EventPeer));
        Assert.DoesNotContain(got, r => r.Event.Kind == TlsEngine.EventConnected);
        Assert.Equal(-1, client.Progress());
    }

    /// <summary>A number that is no error alert - 0 is close_notify's, and an alert has one octet - ends nothing: the connection goes on.</summary>
    /// <param name="version">The version of TLS.</param>
    [Theory]
    [MemberData(nameof(Versions))]
    public void ANumberThatIsNoAlertEndsNothing(int version)
    {
        Platform.RequireLinuxX64();
        using TlsServerHarness server = Server(version);
        using TlsClientHarness client = Client(version);
        (_, byte[] rest) = Shown(client, server);
        foreach (uint none in new uint[] { 0, 256, 0x100 + UnknownCa, uint.MaxValue })
        {
            Assert.Equal(-1, server.Abort(none));
        }

        Assert.Equal(version == Tls13 ? 2 : 1, server.Progress());
        Assert.Equal(0, server.Queued);
        server.ReceiveAll(rest);
        client.ReceiveAll(server.TakeOutput());
        Talks(client, server);
    }

    /// <summary>Behind our close_notify an abort says nothing any more (RFC 9846 6.1), and the connection has failed all the same.</summary>
    /// <param name="version">The version of TLS.</param>
    [Theory]
    [MemberData(nameof(Versions))]
    public void BehindTheGoodbyeAnAbortSaysNothing(int version)
    {
        Platform.RequireLinuxX64();
        using TlsServerHarness server = Server(version);
        using TlsClientHarness client = Client(version);
        Assert.NotNull(TlsPump.Run(client, server).ServerConnected);
        Assert.Equal(0, server.Close());
        Assert.Contains(client.ReceiveAll(server.TakeOutput()), r => r.Event.Kind == TlsEngine.EventClosed);
        Assert.Equal(0, server.Abort(UnknownCa));
        Assert.Equal((0, -1), (server.Queued, server.Progress()));
        Assert.Equal(UnknownCa, server.Receive([23, 3, 3, 0, 1, 0]).Event.Alert);
    }

    /// <summary>A client may judge its server so, and a server may end a connection that has not said anything yet: in the clear.</summary>
    /// <param name="version">The version of TLS.</param>
    [Theory]
    [MemberData(nameof(Versions))]
    public void EitherEndMayAbortAtAnyTime(int version)
    {
        Platform.RequireLinuxX64();
        using (TlsServerHarness server = Server(version))
        using (TlsClientHarness client = Client(version))
        {
            Assert.NotNull(TlsPump.Run(client, server).ClientConnected);
            Assert.Equal(0, client.Abort(42));
            TlsServerHarness.Received heard = server.ReceiveAll(client.TakeOutput())[^1];
            Assert.Equal((TlsEngine.EventFailed, 42u, TlsEngine.EventPeer), (heard.Event.Kind, heard.Event.Alert, heard.Event.Flags & TlsEngine.EventPeer));
        }

        using TlsServerHarness fresh = Server(version);
        Assert.Equal(0, fresh.Abort(InternalError));
        Assert.Equal([21, 3, 3, 0, 2, 2, (byte)InternalError], fresh.TakeOutput());
    }

    /// <summary>On a QUIC connection nothing is sent: its caller closes it with CRYPTO_ERROR and the alert (RFC 9001 4.8). The engine takes no more all the same.</summary>
    [Fact]
    public void OverQuicTheCallerSaysIt()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        TlsInteropTests.Credential mine = TlsClientTests.Credential("p384");
        using TlsServerHarness server = world.Server(flags: TlsEngine.ClientAuthRequire);
        using TlsClientHarness client = world.Client(keyFile: mine.Key, chain: [mine.Certificate]);
        QuicPump.Run(client, server);
        Assert.Equal(2, server.Progress());
        Assert.Equal(mine.Certificate, Assert.Single(server.PeerChain()));
        Assert.Equal(0, server.Abort(UnknownCa));
        Assert.Equal(-1, server.Progress());
        Assert.Empty(server.QuicTake());
    }

    /// <summary>
    /// Tickets that are held back are not made with a TLS 1.3 handshake's end where its client showed a certificate; they come by the caller's word, as many as ever, once. With one the client comes back and shows no certificate, and gets its next
    /// tickets by themselves.
    /// </summary>
    [Fact]
    public void Tls13sTicketsWaitForTheCallersWord()
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        byte[]? session;
        using (TlsServerHarness server = Server(Tls13, world.ServerSettings()))
        using (TlsClientHarness client = Client(Tls13, configure: world.ClientSettings()))
        {
            server.HoldTickets();
            (uint told, _) = Shown(client, server);
            Assert.Equal((TlsEngine.EventConnected, 0), (told, server.Queued));
            Talks(client, server);
            Assert.Null(client.SessionSave(0));

            Assert.Equal(0, server.GiveTickets());
            Assert.Contains(client.ReceiveAll(server.TakeOutput()), r => r.Event.Kind == TlsEngine.EventTicket);
            session = client.SessionSave(0);
            Assert.NotNull(session);
            Assert.NotNull(client.SessionSave(1));                      // (two, as after any whole handshake)
            Assert.Null(client.SessionSave(2));
            Assert.Equal((0, 0), (server.GiveTickets(), server.Queued));
            Talks(client, server);
        }

        using TlsServerHarness next = Server(Tls13, world.ServerSettings());
        using TlsClientHarness back = Client(Tls13, configure: world.ClientSettings(), session: session);
        next.HoldTickets();
        TlsPump.Seen seen = TlsPump.Run(back, next);
        Assert.Equal(TlsEngine.EventResumed, seen.ServerConnected & TlsEngine.EventResumed);
        Assert.Equal((-1, 2), (next.PeerCount(), next.Resumed().Answer));
        Assert.NotNull(back.SessionSave(0));
    }

    /// <summary>
    /// TLS 1.2 has one place for a ticket, inside the handshake: with the caller's word as the certificate is told the client gets one, without it an empty one (RFC 5077 3.3), which it does not keep, and no other later.
    /// </summary>
    /// <param name="gives">Whether the caller says so in time.</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Tls12sTicketGoesOrGoesEmpty(bool gives)
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        using TlsServerHarness server = Server(Tls12, world.ServerSettings());
        using TlsClientHarness client = Client(Tls12, configure: world.ClientSettings());
        server.HoldTickets();
        (uint told, byte[] rest) = Shown(client, server);
        Assert.Equal(TlsEngine.EventAuthenticated, told);
        if (gives)
        {
            Assert.Equal((0, 0), (server.GiveTickets(), server.Queued));
        }

        Assert.Contains(server.ReceiveAll(rest), r => r.Event.Kind == TlsEngine.EventConnected);
        Assert.Contains(client.ReceiveAll(server.TakeOutput()), r => r.Event.Kind == TlsEngine.EventConnected);
        Assert.Equal(gives, client.SessionSave(0) is not null);
        Assert.Equal((0, 0), (server.GiveTickets(), server.Queued));
        Talks(client, server);
    }

    /// <summary>The hold is for clients that show a certificate: whoever was asked for one and has none, and whoever nobody asks, gets its tickets as ever.</summary>
    /// <param name="version">The version of TLS.</param>
    /// <param name="asks">Whether the server asks for a certificate.</param>
    [Theory]
    [InlineData(Tls13, true)]
    [InlineData(Tls13, false)]
    [InlineData(Tls12, true)]
    [InlineData(Tls12, false)]
    public void WhoShowsNoneGetsItsTicketsAsEver(int version, bool asks)
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        using TlsServerHarness server = Server(version, world.ServerSettings(), asks ? TlsEngine.ClientAuthRequest : 0);
        using TlsClientHarness client = Client(version, asks ? null : "p384", world.ClientSettings());
        server.HoldTickets();
        Assert.NotNull(TlsPump.Run(client, server).ServerConnected);
        Assert.Equal(asks ? 0 : -1, server.PeerCount());
        Assert.NotNull(client.SessionSave(0));
    }

    /// <summary>A hold that ends before there is anything to hold changes nothing: the tickets go with the handshake's end.</summary>
    /// <param name="version">The version of TLS.</param>
    [Theory]
    [MemberData(nameof(Versions))]
    public void AHoldMayEndBeforeTheHandshake(int version)
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        using TlsServerHarness server = Server(version, world.ServerSettings());
        using TlsClientHarness client = Client(version, configure: world.ClientSettings());
        server.HoldTickets();
        Assert.Equal((0, 0), (server.GiveTickets(), server.Queued));
        Assert.NotNull(TlsPump.Run(client, server).ServerConnected);
        Assert.Equal(1, server.PeerCount());
        Assert.NotNull(client.SessionSave(0));
    }

    /// <summary>
    /// A connection that failed gives no tickets, and says so; one that said goodbye gives none and has not failed; one whose random source fails while it makes them fails with internal_error, as at any other draw.
    /// </summary>
    [Fact]
    public void WhereNoTicketsCanGo()
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        using (TlsServerHarness server = Server(Tls13, world.ServerSettings()))
        using (TlsClientHarness client = Client(Tls13, configure: world.ClientSettings()))
        {
            server.HoldTickets();
            Shown(client, server);
            Assert.Equal(0, server.Abort(UnknownCa));
            client.ReceiveAll(server.TakeOutput());
            Assert.Equal((-1, 0), (server.GiveTickets(), server.Queued));
        }

        using (TlsServerHarness server = Server(Tls13, world.ServerSettings()))
        using (TlsClientHarness client = Client(Tls13, configure: world.ClientSettings()))
        {
            server.HoldTickets();
            Shown(client, server);
            Assert.Equal(0, server.Close());
            int goodbye = server.Queued;
            Assert.Equal((0, goodbye), (server.GiveTickets(), server.Queued));
            Assert.Contains(client.ReceiveAll(server.TakeOutput()), r => r.Event.Kind == TlsEngine.EventClosed);
            Assert.Null(client.SessionSave(0));
        }

        using (TlsServerHarness server = Server(Tls13, world.ServerSettings()))
        using (TlsClientHarness client = Client(Tls13, configure: world.ClientSettings()))
        {
            server.HoldTickets();
            Shown(client, server);
            server.Random.Broken = true;
            Assert.Equal((-1, -1), (server.GiveTickets(), server.Progress()));
            TlsServerHarness.Received heard = client.ReceiveAll(server.TakeOutput())[^1];
            Assert.Equal((TlsEngine.EventFailed, InternalError), (heard.Event.Kind, heard.Event.Alert));
            Assert.Null(client.SessionSave(0));
        }
    }

    /// <summary>A server that asks its clients for a certificate.</summary>
    /// <param name="version">The one version of TLS that it speaks.</param>
    /// <param name="configure">More of its configuration, or null.</param>
    /// <param name="auth">HTTPASM_TLS_CLIENT_AUTH_*, or 0: it asks nobody.</param>
    /// <returns>The server.</returns>
    private static TlsServerHarness Server(int version, ConfigSetter? configure = null, uint auth = TlsEngine.ClientAuthRequest)
    {
        TlsInteropTests.Credential c = TlsClientTests.Credential("p256");
        return new TlsServerHarness(c.Key, [c.Certificate], flags: auth | (version == Tls12 ? TlsEngine.Tls12Only : TlsEngine.Tls13Only), configure: configure);
    }

    /// <summary>A client with a certificate.</summary>
    /// <param name="version">The version of TLS: 1.3 alone, or 1.2 beside it, as a client of the engine's offers it always; the server says which then.</param>
    /// <param name="kind">The kind of its key; null: it has none, and shows none.</param>
    /// <param name="configure">More of its configuration, or null.</param>
    /// <param name="session">A session to go on with, or null.</param>
    /// <returns>The client.</returns>
    private static TlsClientHarness Client(int version, string? kind = "p384", ClientConfigSetter? configure = null, byte[]? session = null)
    {
        TlsInteropTests.Credential? c = kind is null ? null : TlsClientTests.Credential(kind);
        return new TlsClientHarness(c?.Key, c is null ? null : [c.Certificate], flags: version == Tls12 ? 0 : TlsEngine.Tls13Only, configure: configure, session: session, serverName: "localhost");
    }

    /// <summary>Brings two ends to the moment in which the server tells of the client's certificate, a record at a time.</summary>
    /// <param name="client">The client.</param>
    /// <param name="server">The server.</param>
    /// <returns>The event that tells, and what the client sent behind it.</returns>
    /// <exception cref="InvalidOperationException">The client's whole flight went by, and nothing told of a certificate.</exception>
    private static (uint Told, byte[] Left) Shown(TlsClientHarness client, TlsServerHarness server)
    {
        server.ReceiveAll(client.TakeOutput());
        client.ReceiveAll(server.TakeOutput());
        byte[] flight = client.TakeOutput();
        for (int at = 0; at < flight.Length;)
        {
            TlsServerHarness.Received r = server.Receive(flight.AsSpan(at));
            Assert.True(r.Answer > 0, $"alert {r.Event.Alert}");
            at += (int)r.Answer;
            if (r.Event.Kind is TlsEngine.EventAuthenticated or TlsEngine.EventConnected)
            {
                return (r.Event.Kind, flight[at..]);
            }

            Assert.Equal(TlsEngine.EventNone, r.Event.Kind);
        }

        throw new InvalidOperationException("nobody was told of the certificate");
    }

    /// <summary>A few octets each way over two connected ends.</summary>
    /// <param name="client">The client.</param>
    /// <param name="server">The server.</param>
    private static void Talks(TlsClientHarness client, TlsServerHarness server)
    {
        Assert.Equal(2, client.Send("up"u8));
        Assert.Equal("up"u8.ToArray(), server.ReceiveAll(client.TakeOutput()).SelectMany(r => r.Data));
        Assert.Equal(4, server.Send("down"u8));
        Assert.Equal("down"u8.ToArray(), client.ReceiveAll(server.TakeOutput()).SelectMany(r => r.Data));
    }
}
