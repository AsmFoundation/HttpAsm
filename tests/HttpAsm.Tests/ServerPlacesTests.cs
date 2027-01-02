using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace HttpAsm.Tests;

/// <summary>
/// How many clients a server has at once (httpasm_server_options.max_connections): who gets a place, who is sent away and who hears of that, and when a place is free again. And two settings of the sockets themselves: how many clients may wait to
/// be accepted (backlog), and Nagle's algorithm (HTTPASM_SERVER_NAGLE).
/// </summary>
/// <remarks>What the same does for an ASP.NET Core application, beside Kestrel, is <see cref="AspNetCoreConnectionsTests"/>'.</remarks>
public sealed partial class ServerPlacesTests
{
    /// <summary>-EINVAL.</summary>
    private const int Invalid = -22;

    /// <summary>CONNECTION_REFUSED (RFC 9000 20.1).</summary>
    private const ulong ConnectionRefused = 0x02;

    /// <summary>Whom a server sent away.</summary>
    /// <param name="Who">The client's address, as the server saw it.</param>
    /// <param name="Flags">HTTPASM_REFUSED_*.</param>
    private sealed record SentAway(IPEndPoint Who, uint Flags);

    /// <summary>A server with a limit, and the list of those whom it sent away.</summary>
    private sealed unsafe class Doorman : IDisposable
    {
        /// <summary>Keeps this reachable from the server's context.</summary>
        private GCHandle _self;

        /// <summary>The server.</summary>
        private readonly LoanServer _server;

        /// <summary>Makes and starts it.</summary>
        /// <param name="over">What its clients speak.</param>
        /// <param name="most">How many there may be at once (0: nobody counts).</param>
        /// <param name="workers">Its workers.</param>
        /// <param name="answer">Answers a request; null: "ok".</param>
        /// <param name="by">Who does that.</param>
        /// <param name="tells">Whether it says whom it sent away.</param>
        /// <param name="also">Changes its options last; null: nothing.</param>
        public Doorman(LentOver over, uint most, uint workers = 1, Action<Exchange>? answer = null, LentBy by = LentBy.Handler, bool tells = true, TestServer.OptionsEdit? also = null)
        {
            _self = GCHandle.Alloc(this);
            nint context = GCHandle.ToIntPtr(_self);
            _server = new LoanServer(over, by, answer ?? (static x => Assert.Equal(0, x.Respond(200, "ok"))), workers, edit: (ref ServerOptions options) =>
            {
                options.MaxConnections = most;
                if (tells)
                {
                    Tell(ref options, context);
                }

                also?.Invoke(ref options);
            });
        }

        /// <summary>Whom it sent away, in the order in which its workers said so.</summary>
        public ConcurrentQueue<SentAway> Refused { get; } = new();

        /// <summary>How many it has sent away by its own count, which needs nobody to listen.</summary>
        public int Counted => (int)Native.ServerConnectionsRefused(_server.Pointer);

        /// <summary>Its port.</summary>
        public int Port => _server.Port;

        /// <summary>Waits for a place, which somebody is about to leave (<see cref="Guest.Waits"/>).</summary>
        /// <param name="over">What the client speaks.</param>
        /// <returns>The client, served once.</returns>
        /// <exception cref="TimeoutException">Nobody left one.</exception>
        public Guest LetsIn(LentOver over) => Guest.Waits(over, Port);

        /// <summary>Has a server's options name this list.</summary>
        /// <param name="options">The options.</param>
        /// <param name="context">The handle.</param>
        private static void Tell(ref ServerOptions options, nint context)
        {
            options.ConnectionRefused = (nint)(delegate* unmanaged[Cdecl]<nint, HttpAsmAddress*, uint, void>)&OnRefused;
            options.ConnectionRefusedContext = context;
        }

        /// <summary>Ends the server.</summary>
        public void Dispose()
        {
            _server.Dispose();
            _self.Free();
        }

        /// <summary>httpasm_connection_refused_fn, on a worker.</summary>
        /// <param name="context">The handle.</param>
        /// <param name="peer">The client's address, for the length of the call.</param>
        /// <param name="flags">HTTPASM_REFUSED_*.</param>
        [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
        private static void OnRefused(nint context, HttpAsmAddress* peer, uint flags)
        {
            var address = new IPAddress(new ReadOnlySpan<byte>(peer->Address, peer->Family == 2 ? 4 : 16));     // (AF_INET; else AF_INET6)
            ((Doorman)GCHandle.FromIntPtr(context).Target!).Refused.Enqueue(new(new IPEndPoint(address, peer->Port), flags));
        }
    }

    /// <summary>
    /// As many clients as there are places are served, and one more is sent away: over TCP its connection closes, and over QUIC its handshake is refused. The others notice nothing. Once one of them leaves there is a place again, for one.
    /// </summary>
    /// <param name="over">What they speak.</param>
    [Theory]
    [InlineData(LentOver.Http1)]
    [InlineData(LentOver.Http1Tls)]
    [InlineData(LentOver.Http2)]
    [InlineData(LentOver.Http2Tls)]
    [InlineData(LentOver.Http3)]
    public void OneTooManyIsSentAway(LentOver over)
    {
        Platform.RequireLinuxX64();
        const int most = 3;
        using var doorman = new Doorman(over, most);
        List<Guest> inside = [];
        try
        {
            for (int i = 0; i < most; i++)
            {
                inside.Add(Assert.IsType<Guest>(Guest.Of(over, doorman.Port)));
            }

            for (int sent = 1; sent <= 2; sent++)
            {
                Assert.Null(Guest.Of(over, doorman.Port, out string goodbye));
                Assert.Equal(over == LentOver.Http3 ? "refused" : "closed", goodbye);
                Assert.Equal((sent, sent), (doorman.Refused.Count, doorman.Counted));
            }

            Assert.All(doorman.Refused, refused => Assert.Equal((IPAddress.Loopback, over == LentOver.Http3 ? ServerIo.RefusedQuic : 0u), (refused.Who.Address, refused.Flags)));
            Assert.All(inside, static guest => Assert.True(guest.Asks()));
            inside[0].Dispose();
            inside[0] = doorman.LetsIn(over);
            Assert.Null(Guest.Of(over, doorman.Port));
            Assert.All(inside, static guest => Assert.True(guest.Asks()));
        }
        finally
        {
            inside.ForEach(static guest => guest.Dispose());
        }
    }

    /// <summary>The places are the server's and not each worker's: of fifteen clients that come to four workers, wherever the kernel sends them, the first five are served.</summary>
    /// <param name="over">What they speak.</param>
    [Theory]
    [InlineData(LentOver.Http1)]
    [InlineData(LentOver.Http3)]
    public void AllWorkersShareThePlaces(LentOver over)
    {
        Platform.RequireLinuxX64();
        const int most = 5, come = 15;
        using var doorman = new Doorman(over, most, workers: 4);
        List<Guest?> all = [];
        try
        {
            for (int i = 0; i < come; i++)
            {
                all.Add(Guest.Of(over, doorman.Port));
            }

            Assert.Equal(Enumerable.Range(0, come).Select(static i => i < most), all.Select(static guest => guest is not null));
            Assert.Equal((come - most, come - most), (doorman.Refused.Count, doorman.Counted));
            Assert.All(all.Take(most), static guest => Assert.True(guest!.Asks()));
        }
        finally
        {
            all.ForEach(static guest => guest?.Dispose());
        }
    }

    /// <summary>
    /// A crowd that comes and goes at four workers at once: never are more clients inside than there are places, as each of them sees it between its first answer and its leaving, and none of the places is lost by that. At the end each of them has a client, and there is not one more. And the
    /// program hears of each that was sent away, once, and of no other: over QUIC many of these are asked to prove their address first, for places are always short here.
    /// </summary>
    /// <param name="over">What they speak.</param>
    [Theory]
    [InlineData(LentOver.Http1)]
    [InlineData(LentOver.Http3)]
    public async Task ACrowdLosesNoPlaceAndTakesNoneTwice(LentOver over)
    {
        Platform.RequireLinuxX64();
        const int most = 4, crowd = 12, rounds = 50;
        using var doorman = new Doorman(over, most, workers: 4);
        int inside = 0, served = 0, slow = 0;
        Task[] comers = [.. Enumerable.Range(0, crowd).Select(_ => OwnThread.Run(() =>
        {
            for (int i = 0; i < rounds; i++)
            {
                long began = Environment.TickCount64;
                using Guest? guest = Guest.Of(over, doorman.Port);
                if (Environment.TickCount64 - began >= 450)
                {
                    Interlocked.Increment(ref slow);                        // (a busy machine: a worker knows a hello for half a second, and takes the rest of this one for somebody new)
                }

                if (guest is not null)
                {
                    Assert.InRange(Interlocked.Increment(ref inside), 1, most);
                    Interlocked.Increment(ref served);
                    Interlocked.Decrement(ref inside);                      // (before it leaves: its place is its own until the server has heard of that)
                }
            }
        }))];
        await Task.WhenAll(comers);
        Assert.InRange(served + doorman.Refused.Count, crowd * rounds, (crowd * rounds) + slow);
        Assert.Equal(doorman.Refused.Count, doorman.Counted);                // (four workers count at once)
        List<Guest> last = [];
        try
        {
            while (last.Count < most)
            {
                last.Add(doorman.LetsIn(over));
            }

            Assert.Null(Guest.Of(over, doorman.Port));
            Assert.All(last, static guest => Assert.True(guest.Asks()));
        }
        finally
        {
            last.ForEach(static guest => guest.Dispose());
        }
    }

    /// <summary>
    /// Whoever sees that the server ended its connection, or is about to, may come back at once, whichever worker it meets: the place is free by then. Here there is one place, and an idle client has a tenth of a second.
    /// </summary>
    /// <param name="over">What they speak.</param>
    [Theory]
    [InlineData(LentOver.Http1)]
    [InlineData(LentOver.Http1Tls)]
    [InlineData(LentOver.Http2)]
    [InlineData(LentOver.Http2Tls)]
    [InlineData(LentOver.Http3)]
    public void APlaceIsFreeOnceItsClientHearsOfTheEnd(LentOver over)
    {
        Platform.RequireLinuxX64();
        using var doorman = new Doorman(over, 1, workers: 2, also: static (ref ServerOptions options) => options.Times = new() { KeepAliveMs = 100 });
        for (int i = 0, late = 0; i < 8; i++)
        {
            Guest? guest;
            while ((guest = Guest.Of(over, doorman.Port)) is null)
            {
                // (On a busy machine a client may need more than its tenth of a second for its first request, and then its connection ends for that. Nobody has refused it, and another one comes.)
                Assert.True(doorman.Refused.IsEmpty && ++late < 40, $"client {i + 1} was sent away, though there was nobody ({late} came too late for their own request)");
            }

            using (guest)
            {
                guest.AwaitEnd();
            }
        }

        Assert.Empty(doorman.Refused);
    }

    /// <summary>
    /// A client that goes while the program works on its request has its place until that is answered: the program has as many requests at a time as there are places, and no more, whoever waits for them. And then it is free, and the connection is put away: the program gets back what it kept with that, once.
    /// </summary>
    /// <param name="over">What they speak.</param>
    /// <param name="breaks">Whether the client resets its connection, which closes that at once. Else its end of it only closes, and the connection stays until the answer has left.</param>
    [Theory]
    [InlineData(LentOver.Http1, false)]
    [InlineData(LentOver.Http1, true)]
    [InlineData(LentOver.Http1Tls, false)]
    [InlineData(LentOver.Http1Tls, true)]
    [InlineData(LentOver.Http2, false)]
    [InlineData(LentOver.Http2, true)]
    [InlineData(LentOver.Http3, false)]
    public void WhoseRequestIsStillAnsweredKeepsItsPlace(LentOver over, bool breaks)
    {
        Platform.RequireLinuxX64();
        CancellationToken cancel = TestContext.Current.CancellationToken;
        using var goesOn = new ManualResetEventSlim();
        using var began = new ManualResetEventSlim();
        using var judge = new TlsJudge();                                   // (for what it hears of a connection's end)
        using var doorman = new Doorman(over, 1, by: LentBy.Thread, answer: x =>
        {
            if (x.Target == "/slow")
            {
                Assert.Equal(1, Native.ExchangeConnectionState(x.Pointer, 1));
                began.Set();
                Assert.True(goesOn.Wait(60_000, cancel));
            }

            _ = x.Respond(200, "ok");                                       // (its client is gone: the library may say so)
        }, also: judge.InstallEnd);
        Guest first = Assert.IsType<Guest>(Guest.Of(over, doorman.Port));
        first.Sends("/slow");
        Assert.True(began.Wait(20_000, cancel), "the request never came");
        if (breaks)
        {
            first.Breaks();
        }

        first.Dispose();
        int sentAway = 0;
        for (long end = Environment.TickCount64 + 300; Environment.TickCount64 < end; Pause.AtLeast(20))
        {
            Assert.Null(Guest.Of(over, doorman.Port));
            Assert.Equal(++sentAway, doorman.Counted);                      // (and not let in to wait for the same thread)
        }

        Assert.Empty(judge.Ended);
        goesOn.Set();
        doorman.LetsIn(over).Dispose();
        Assert.Equal([1], judge.EndedStates(1));
    }

    /// <summary>A client has its place from when it connects, and not from when it has said something: one that never makes its handshake holds it as well, for as long as the times let it.</summary>
    [Fact]
    public void WhoSaysNothingHasAPlaceToo()
    {
        Platform.RequireLinuxX64();
        using var doorman = new Doorman(LentOver.Http1Tls, 1);
        using (var silent = new RawConnection(doorman.Port))
        {
            Assert.Null(Guest.Of(LentOver.Http1Tls, doorman.Port));
            Assert.Single(doorman.Refused);
        }

        doorman.LetsIn(LentOver.Http1Tls).Dispose();
    }

    /// <summary>Where the program asks for nothing it hears nothing, and the clients are sent away all the same, and counted.</summary>
    /// <param name="over">What they speak.</param>
    [Theory]
    [InlineData(LentOver.Http1)]
    [InlineData(LentOver.Http3)]
    public void NobodyHearsOfThemWhereNobodyAsked(LentOver over)
    {
        Platform.RequireLinuxX64();
        using var doorman = new Doorman(over, 1, tells: false);
        using Guest inside = Assert.IsType<Guest>(Guest.Of(over, doorman.Port));
        Assert.Null(Guest.Of(over, doorman.Port));
        Assert.True(inside.Asks());
        Assert.Empty(doorman.Refused);
        Assert.Equal(1, doorman.Counted);
    }

    /// <summary>The program hears who it was: the client's address and its port, of either family and over either transport.</summary>
    /// <param name="over">What it speaks.</param>
    /// <param name="from">The client's address.</param>
    [Theory]
    [InlineData(LentOver.Http1, "127.0.0.9")]
    [InlineData(LentOver.Http1, "::1")]
    [InlineData(LentOver.Http3, "127.0.0.1")]
    [InlineData(LentOver.Http3, "::1")]
    public unsafe void TheProgramHearsWhoItWas(LentOver over, string from)
    {
        Platform.RequireLinuxX64();
        IPAddress local = IPAddress.Parse(from);
        IPAddress? remote = local.AddressFamily == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Loopback : null;
        using var doorman = new Doorman(over, 1, also: static (ref ServerOptions options) =>
        {
            options.Flags |= ServerIo.Ipv4 | ServerIo.Ipv6;
            options.Address6[15] = 1;                                       // ::1
        });
        using Guest inside = Assert.IsType<Guest>(Guest.Of(over, doorman.Port));
        int its;
        if (over == LentOver.Http3)
        {
            using var late = new H3Client(doorman.Port, at: local);
            Assert.False(late.Connect());
            its = late.Quic.Path.Local.Port;
        }
        else
        {
            using var late = new RawConnection(doorman.Port, local: local, remote: remote);
            Assert.True(late.ServerClosed(20_000));
            its = late.LocalPort;
        }

        Assert.Equal(new SentAway(new IPEndPoint(local, its), over == LentOver.Http3 ? ServerIo.RefusedQuic : 0), Assert.Single(doorman.Refused));
    }

    /// <summary>TCP's clients and QUIC's have as many places each, on one server: neither takes the other's.</summary>
    [Fact]
    public void EachTransportHasItsOwnPlaces()
    {
        Platform.RequireLinuxX64();
        using var quic = new QuicServerConfig(protocols: ["h3"]);
        TestServer.OptionsEdit udp = quic.Options();
        using var doorman = new Doorman(LentOver.Http2Tls, 1, also: (ref ServerOptions options) => udp(ref options));
        using Guest tcp = Assert.IsType<Guest>(Guest.Of(LentOver.Http2Tls, doorman.Port));
        using Guest three = Assert.IsType<Guest>(Guest.Of(LentOver.Http3, doorman.Port));
        Assert.Null(Guest.Of(LentOver.Http1Tls, doorman.Port));
        Assert.Null(Guest.Of(LentOver.Http3, doorman.Port));
        Assert.Equal([0u, ServerIo.RefusedQuic], doorman.Refused.Select(static refused => refused.Flags));
        Assert.Equal(2, doorman.Counted);
        Assert.True(tcp.Asks() && three.Asks());
    }

    // ---- QUIC ------------------------------------------------------------------------------------------------

    /// <summary>A server over QUIC for these, whose clients speak hq-interop: one handshake, and one stream for each request.</summary>
    /// <param name="quic">Its configuration.</param>
    /// <param name="most">Its places.</param>
    /// <param name="refused">Whom it sends away.</param>
    /// <param name="connections">options.quic_connections.</param>
    /// <param name="retryAbove">options.quic_retry_above.</param>
    /// <param name="workers">Its workers.</param>
    /// <returns>The server.</returns>
    private static TestServer HqServer(QuicServerConfig quic, uint most, Listener refused, uint connections = 0, uint retryAbove = 0, uint workers = 1)
    {
        TestServer.OptionsEdit options = quic.Options(connections, retryAbove);
        return new TestServer(static x => x.Respond(200, "ok"), workers: workers, edit: (ref ServerOptions o) =>
        {
            options(ref o);
            o.MaxConnections = most;
            refused.Tell(ref o);
        });
    }

    /// <summary>Counts the clients that a server sends away.</summary>
    private sealed unsafe class Listener : IDisposable
    {
        /// <summary>How many, and behind that the flags of all of them together.</summary>
        private readonly uint* _count = (uint*)NativeMemory.AllocZeroed(2, sizeof(uint));

        /// <summary>How many it were.</summary>
        public uint Count => Volatile.Read(ref _count[0]);

        /// <summary>HTTPASM_REFUSED_* of any of them.</summary>
        public uint Flags => Volatile.Read(ref _count[1]);

        /// <summary>Has a server's options name this.</summary>
        /// <param name="options">The options.</param>
        public void Tell(ref ServerOptions options)
        {
            options.ConnectionRefused = (nint)(delegate* unmanaged[Cdecl]<uint*, HttpAsmAddress*, uint, void>)&OnRefused;
            options.ConnectionRefusedContext = (nint)_count;
        }

        /// <summary>Frees the count: the server must be gone.</summary>
        public void Dispose() => NativeMemory.Free(_count);

        /// <summary>httpasm_connection_refused_fn.</summary>
        /// <param name="count">The count.</param>
        /// <param name="peer">The client's address.</param>
        /// <param name="flags">HTTPASM_REFUSED_*.</param>
        [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
        private static void OnRefused(uint* count, HttpAsmAddress* peer, uint flags)
        {
            Volatile.Write(ref count[1], count[1] | flags);
            Interlocked.Increment(ref count[0]);
        }
    }

    /// <summary>
    /// A hello may come in two datagrams, as a browser's does with its post-quantum key share, and again when its client did not hear the refusal. The program hears of that client once. Of the next one it hears too.
    /// </summary>
    /// <param name="own">Whether it is the worker's own number of connections that is full (quic_connections), and not the server's.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    [Requirement("RFC9000-5.2.2-5")]
    public void OneHelloIsToldOnce(bool own)
    {
        Platform.RequireLinuxX64();
        using var quic = new QuicServerConfig();
        using var refused = new Listener();
        using TestServer server = HqServer(quic, own ? 0u : 1u, refused, connections: own ? 1u : 0u);
        using var world = QuicServerTests.HqWorld();
        using var held = new QuicUdpClient(world, server.Port);
        Assert.True(held.Connect());
        for (uint i = 1; i <= 3; i++)
        {
            using var late = new QuicUdpClient(world, server.Port);
            List<byte[]> hello = late.Due();
            Assert.Equal(2, hello.Count);
            long began = Environment.TickCount64;
            for (int again = 0; again < 3; again++)
            {
                hello.ForEach(datagram => late.Socket.SendTo(datagram, new IPEndPoint(IPAddress.Loopback, server.Port)));
            }

            late.Pump(() => late.Closed is not null, what: "the refusal");
            Assert.Equal(ConnectionRefused, late.Closed!.A);
            late.TakeFor(50);
            Assert.DoesNotContain(late.Received, IsRetry);                  // (nobody has to prove an address first to hear that there is no place)
            // (The worker knows a refused hello for half a second. Who takes longer to send it again is somebody new.)
            Assert.True(refused.Count == i || Environment.TickCount64 - began >= 450, $"{refused.Count} of {i} clients");
        }

        Assert.Equal(ServerIo.RefusedQuic, refused.Flags);
        Assert.Equal("ok", System.Text.Encoding.ASCII.GetString(held.Get("/").Body));
    }

    /// <summary>
    /// First packets from addresses that never answer again take no place that a real client could have had: once as many handshakes are under way as places are left, a client has to prove its address (Retry), whatever number of handshakes the program has named for that. They are all workers'
    /// handshakes: with eight of these there are fewer places here than workers, and one that counted its own alone would let the first stranger in that comes to it. Told never to ask, the server gives each of them a place, and the real one is sent away: that shows that it is a flood.
    /// </summary>
    /// <param name="retryAbove">options.quic_retry_above.</param>
    /// <param name="tokens">Whether the strangers bring an octet as their token, which proves nothing.</param>
    /// <param name="workers">The server's workers.</param>
    /// <param name="served">Whether the real client gets in.</param>
    [Theory]
    [InlineData(0u, false, 1u, true)]
    [InlineData(0u, true, 1u, true)]
    [InlineData(100u, false, 1u, true)]
    [InlineData(100u, true, 1u, true)]
    [InlineData(0u, false, 8u, true)]
    [InlineData(ServerIo.QuicRetryNever, false, 1u, false)]
    public void InventedAddressesDoNotGetTheLastPlaces(uint retryAbove, bool tokens, uint workers, bool served)
    {
        Platform.RequireLinuxX64();
        const int places = 6;
        using var quic = new QuicServerConfig();
        using var refused = new Listener();
        using TestServer server = HqServer(quic, places, refused, retryAbove: retryAbove, workers: workers);
        using var world = QuicServerTests.HqWorld();
        List<QuicUdpClient> strangers = [];
        try
        {
            for (int i = 0; i < 3 * places; i++)
            {
                var stranger = new QuicUdpClient(world, server.Port);
                strangers.Add(stranger);
                Assert.Equal(0, tokens ? stranger.Connection.SetToken([0x5a]) : 0);
                stranger.Flush();
                Assert.True(stranger.Socket.Poll(5_000_000, SelectMode.SelectRead), "the server answered no Initial");      // (a handshake's flight, a Retry or a refusal: each is judged before the next comes)
            }

            using var client = new QuicUdpClient(world, server.Port);
            Assert.Equal(served, client.Connect());
            if (served)
            {
                Assert.Equal(0xF0, client.Received[0][0] & 0xF0);           // a Retry of version 1
                Assert.Equal("ok", System.Text.Encoding.ASCII.GetString(client.Get("/").Body));
                Assert.Equal(0u, refused.Count);
            }
            else
            {
                Assert.Equal(ConnectionRefused, client.Closed!.A);
                Assert.Equal((uint)(3 * places - places + 1), refused.Count);
            }
        }
        finally
        {
            strangers.ForEach(static stranger => stranger.Dispose());
        }
    }

    /// <summary>
    /// A hello of two datagrams whose first is answered with a Retry, and whose second comes as the server has no reason to ask any more, or no place: it opens no connection, for its client has been told to begin anew, and the program does not hear of it as sent away. The client comes back with its proof, and is served. (Before,
    /// the second datagram had a connection of its own, which nobody went on with, and held its place until the handshake's time was over: here it is the last one, and the client was sent away for it.)
    /// </summary>
    /// <param name="own">Whether it is the worker's own number of connections that is short (quic_connections), and not the server's.</param>
    /// <param name="full">Whether there is no place as the second datagram comes; else the handshake is over for which the server asked.</param>
    [Theory]
    [InlineData(false, false)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    [Requirement("RFC9000-5.2.2-5")]
    public void TheRestOfAHelloBehindARetryIsNobody(bool own, bool full)
    {
        Platform.RequireLinuxX64();
        for (int attempt = 1; !Round(own, full); attempt++)
        {
            Assert.True(attempt < 10, "in each of ten rounds the rest came later than the server knows whom it asked, or the client was sent away");
        }

        static bool Round(bool own, bool full)
        {
            using var quic = new QuicServerConfig();
            using var refused = new Listener();
            using TestServer server = HqServer(quic, own ? 0u : 2u, refused, connections: own ? 2u : 0u);
            using var world = QuicServerTests.HqWorld();
            using var first = new QuicUdpClient(world, server.Port);
            first.Flush();
            Assert.True(first.Socket.Poll(5_000_000, SelectMode.SelectRead), "the server answered no Initial");        // its handshake is under way, and has one of the two places: who comes next is asked
            using var client = new QuicUdpClient(world, server.Port);
            var to = new IPEndPoint(IPAddress.Loopback, server.Port);
            List<byte[]> hello = client.Due();
            Assert.Equal(2, hello.Count);
            long began = Environment.TickCount64;
            client.Socket.SendTo(hello[0], to);
            Assert.True(client.Socket.Poll(5_000_000, SelectMode.SelectRead), "the server answered no Initial");
            Assert.True(first.Connect());                                   // (its handshake is over now)
            Assert.Equal("ok", System.Text.Encoding.ASCII.GetString(first.Get("/").Body));
            using QuicUdpClient? second = full ? new QuicUdpClient(world, server.Port) : null;
            Assert.True(second?.Connect() != false);                        // (nor was this one asked, and it has the other place)
            client.Socket.SendTo(hello[1], to);
            bool inTime = Environment.TickCount64 - began < 450;
            first.TakeFor(50);                                              // (the worker has read it)
            second?.Close();
            second?.TakeFor(own ? 200 : 50);                                // (and its place is free again: the worker's own behind the closing period, some 100 ms)
            bool served = client.Connect();
            if (!inTime || (own && full && !served))
            {
                return false;                                               // (the closing period is three probe timeouts, as long as the machine is busy: the place may not be free yet. What this test looks for holds it for ten seconds, in every round)
            }

            Assert.True(served, $"it was sent away with {client.Closed}, though there was a place");
            Assert.Equal("ok", System.Text.Encoding.ASCII.GetString(client.Get("/").Body));
            Assert.Equal(0xF0, client.Received[0][0] & 0xF0);               // a Retry of version 1
            Assert.Equal(0u, refused.Count);
            return true;
        }
    }

    /// <summary>What looks like a client's first datagram and opens with no key has no place: behind forty of them a client gets the only one.</summary>
    [Fact]
    [Requirement("RFC9000-5.2.2-7")]
    public void NoiseTakesNoPlace()
    {
        Platform.RequireLinuxX64();
        using var quic = new QuicServerConfig();
        using var refused = new Listener();
        using TestServer server = HqServer(quic, 1, refused);
        using var world = QuicServerTests.HqWorld();
        using var raw = new RawUdp(server.Port);
        for (int i = 0; i < 40; i++)
        {
            raw.Send(QuicServerTests.LongHeader(0xC0, QuicApi.V1, [0xF2, (byte)i, 3, 4, 5, 6, 7, 8], 1200));
        }

        Assert.Empty(raw.Receive(200));
        using var client = new QuicUdpClient(world, server.Port);
        Assert.True(client.Connect());
        Assert.Equal("ok", System.Text.Encoding.ASCII.GetString(client.Get("/").Body));
        Assert.Equal(0u, refused.Count);
    }

    // ---- the sockets -----------------------------------------------------------------------------------------

    /// <summary>What a server's options say of its sockets, where a create has to refuse it.</summary>
    /// <param name="what">What is said ("nothing": such a server can be made, so what is refused is what the others say).</param>
    /// <param name="alone">What the server has: no listener at all ("none"), QUIC alone ("http3"), or TCP.</param>
    /// <param name="answer">create's answer: 0, it was made.</param>
    [Theory]
    [InlineData("nothing", "none", 0)]
    [InlineData("connections", "none", Invalid)]
    [InlineData("backlog", "none", Invalid)]
    [InlineData("nagle", "none", Invalid)]
    [InlineData("nothing", "http3", 0)]
    [InlineData("connections", "http3", 0)]
    [InlineData("backlog", "http3", Invalid)]
    [InlineData("nagle", "http3", Invalid)]
    [InlineData("connections", "tcp", 0)]
    [InlineData("backlog", "tcp", 0)]
    [InlineData("nagle", "tcp", 0)]
    public unsafe void CreateRefusesWhatHasNoSocket(string what, string alone, int answer)
    {
        Platform.RequireLinuxX64();
        using var quic = new QuicServerConfig();
        var options = new ServerOptions
        {
            Handler = alone == "none" ? 0 : (nint)(delegate* unmanaged[Cdecl]<nint, nint, void>)&NeverCalled,       // (who never listens has no handler either)
            Workers = 1,
            Flags = (ushort)((alone == "none" ? ServerIo.NoListen : alone == "http3" ? ServerIo.Http3Only : 0) | (what == "nagle" ? ServerIo.Nagle : 0)),
            Quic = alone == "http3" ? (nint)quic.Config : 0,
            MaxConnections = what == "connections" ? 7u : 0,
            Backlog = what == "backlog" ? 7u : 0,
        };
        int error = 0;
        nint server = Native.ServerCreate(&options, &error);
        Assert.Equal((answer, answer == 0), (error, server != 0));
        if (server != 0)
        {
            Native.ServerDestroy(server);
        }
    }

    /// <summary>The handler of servers that are never started.</summary>
    /// <param name="context">Nothing.</param>
    /// <param name="exchange">Never.</param>
    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static void NeverCalled(nint context, nint exchange)
    {
    }

    /// <summary>
    /// Each of a server's listeners over TCP has the backlog that the program asked for, 4,096 where it said nothing, and never more than the kernel allows (net.core.somaxconn). Asked of the kernel, by the listeners' own descriptors.
    /// </summary>
    /// <param name="asked">options.backlog.</param>
    [Theory]
    [InlineData(0u)]
    [InlineData(1u)]
    [InlineData(7u)]
    [InlineData(uint.MaxValue)]
    public void TheBacklogIsTheKernels(uint asked)
    {
        Platform.RequireLinuxX64();
        const int workers = 2;
        int allowed = int.Parse(File.ReadAllText("/proc/sys/net/core/somaxconn"), System.Globalization.CultureInfo.InvariantCulture);
        using var server = new TestServer(static x => x.Respond(200, "ok"), workers: workers, edit: (ref ServerOptions options) => options.Backlog = asked);
        Assert.Equal(Enumerable.Repeat((int)Math.Min((uint)allowed, asked == 0 ? 4_096 : asked), workers), OwnSocket.Listeners(server.Port).Select(OwnSocket.Backlog));
    }

    /// <summary>A server's connections send what they have at once (TCP_NODELAY), unless it was made with Nagle's algorithm.</summary>
    /// <param name="nagle">Whether it was.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void NagleIsOffUnlessAskedFor(bool nagle)
    {
        Platform.RequireLinuxX64();
        using var server = new TestServer(static x => x.Respond(200, "ok"), workers: 1, flags: nagle ? ServerIo.Nagle : (ushort)0);
        using var client = new RawConnection(server.Port);
        client.Send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
        Assert.Equal(200, client.ReadResponse().Status);
        Assert.Equal(!nagle, OwnSocket.SendsAtOnce(OwnSocket.To(client.LocalPort, server.Port)));
    }
}
