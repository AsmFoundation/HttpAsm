using System.Net;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Authentication;

namespace HttpAsm.Tests;

/// <summary>When a place is another client's again, to the moment; and whether the count stays right where several workers come to it at once.</summary>
public sealed partial class ServerPlacesTests
{
    /// <summary>How many connections may wait for their client's end behind their last answer where there are fewer places than that (HA_LINGERERS).</summary>
    private const int Lingerers = 64;

    /// <summary>How long the server waits so, in milliseconds (HA_LINGER_MS).</summary>
    private const int LingerMs = 2_000;

    /// <summary>A datagram of a server's that asks its client to prove its address.</summary>
    /// <param name="datagram">The datagram.</param>
    /// <returns>Whether it is a Retry of version 1 (RFC 9000 17.2.5).</returns>
    private static bool IsRetry(byte[] datagram) => (datagram[0] & 0xF0) == 0xF0;

    /// <summary>A client that asks once, is told that its connection ends with that, and reads it to its end.</summary>
    /// <param name="over">HTTP/1.1, with TLS or without.</param>
    /// <param name="port">The server's port.</param>
    /// <param name="asks">What stands behind its request's target.</param>
    /// <returns>The client, its own side open still.</returns>
    /// <exception cref="IOException">It was sent away.</exception>
    private static RawConnection AsksForTheLastTime(LentOver over, int port, string asks)
    {
        RawConnection client = over == LentOver.Http1Tls ? TlsVisitor.Connect(port, protocols: "http/1.1").Http1() : new RawConnection(port);
        client.Send($"GET / {asks}\r\n\r\n");
        Assert.Equal(200, client.ReadResponse().Status);
        Assert.True(client.ServerClosed(20_000), "its connection stays");
        return client;
    }

    /// <summary>
    /// A client that read its last answer to the end of the connection keeps nobody out, though its own side is open still and the server waits for the end of that, two seconds at the most: with one place sixty-five such clients are served one behind the other. As many as there are
    /// places may wait so, and sixty-four at the least: whoever comes behind these keeps the place that it has, and only once all are taken somebody is sent away: with a hundred places the two hundred and first. Once one of them goes there is a place. And all of it again, so none of these places is
    /// lost either.
    /// </summary>
    /// <param name="over">Whether they have TLS.</param>
    /// <param name="asks">How they ask, and say that the connection ends.</param>
    /// <param name="most">How many places there are.</param>
    [Theory]
    [InlineData(LentOver.Http1, "HTTP/1.1\r\nHost: t\r\nConnection: close", 1)]
    [InlineData(LentOver.Http1, "HTTP/1.1\r\nHost: t\r\nConnection: close", 100)]
    [InlineData(LentOver.Http1, "HTTP/1.0", 1)]
    [InlineData(LentOver.Http1Tls, "HTTP/1.1\r\nHost: t\r\nConnection: close", 1)]
    public void WhoseLastAnswerIsOutLeavesItsPlace(LentOver over, string asks, int most)
    {
        Platform.RequireLinuxX64();
        using var doorman = new Doorman(over, (uint)most);
        for (int rounds = 0, attempts = 0; rounds < 2; attempts++)
        {
            Assert.True(attempts < 10, "in each of ten rounds so many clients took longer than the server waits for the first of them");
            List<RawConnection> gone = [];
            try
            {
                // (The guest at the end of the round before has hung up, and nobody knows whether the server has read that: the first client of a round waits for its place.)
                long began = 0;
                for (long end = Environment.TickCount64 + 20_000; gone.Count == 0; Pause.AtLeast(5))
                {
                    began = Environment.TickCount64;
                    try
                    {
                        gone.Add(AsksForTheLastTime(over, doorman.Port, asks));
                    }
                    catch (Exception e) when (e is IOException or SocketException or AuthenticationException && Environment.TickCount64 < end)
                    {
                        // (Sent away: again.)
                    }
                }

                int before = doorman.Refused.Count;
                while (gone.Count < Math.Max(most, Lingerers) + most)
                {
                    gone.Add(AsksForTheLastTime(over, doorman.Port, asks));
                }

                Assert.Equal(before, doorman.Refused.Count);
                Guest? late = Guest.Of(over, doorman.Port);
                late?.Dispose();
                if (Environment.TickCount64 - began < LingerMs)
                {
                    Assert.Null(late);
                    Assert.Equal(before + 1, doorman.Refused.Count);
                    gone[^1].Dispose();
                    doorman.LetsIn(over).Dispose();
                    rounds++;
                }
            }
            finally
            {
                gone.ForEach(static client => client.Dispose());
            }

            doorman.LetsIn(over).Dispose();                                 // (the server has read all of these ends)
        }
    }

    /// <summary>
    /// Whose connection ends for its own fault, a broken frame, has its place all the same until the program is done with the request that it works on: the server has said its last word by then and waits for the client's end, but what the program has of that client is as much memory and work as
    /// of any other.
    /// </summary>
    [Fact]
    public void WhoBreaksARuleHasItsPlaceUntilTheProgramIsDone()
    {
        Platform.RequireLinuxX64();
        CancellationToken cancel = TestContext.Current.CancellationToken;
        using var goesOn = new ManualResetEventSlim();
        using var began = new ManualResetEventSlim();
        using var doorman = new Doorman(LentOver.Http2, 1, by: LentBy.Thread, answer: x =>
        {
            if (x.Target == "/slow")
            {
                began.Set();
                Assert.True(goesOn.Wait(60_000, cancel));
            }

            _ = x.Respond(200, "ok");                                       // (nobody waits for the slow one any more: the library may say so)
        });
        try
        {
            using var client = new H2Connection(doorman.Port);
            client.SendRequest(1, path: "/slow");
            Assert.True(began.Wait(20_000, cancel), "the request never came");
            client.SendFrame(H2Connection.Data, 0, 0, []);                  // (content of no stream: RFC 9113 6.1)
            Assert.Equal(H2Connection.ProtocolError, client.ExpectGoAway());
            for (long end = Environment.TickCount64 + 200; Environment.TickCount64 < end; Pause.AtLeast(20))
            {
                Assert.Null(Guest.Of(LentOver.Http2, doorman.Port));
            }
        }
        finally
        {
            goesOn.Set();
        }

        doorman.LetsIn(LentOver.Http2).Dispose();
    }

    /// <summary>Holds a worker up over the end of a connection, where the program gets back what it kept with that (httpasm_connection_end_fn).</summary>
    private sealed unsafe class Farewell : IDisposable
    {
        /// <summary>Keeps this reachable from the server's context.</summary>
        private GCHandle _self;

        /// <summary>1: the next end is held up.</summary>
        private int _holds;

        /// <summary>Keeps itself for the server's calls.</summary>
        public Farewell() => _self = GCHandle.Alloc(this);

        /// <summary>Set once a worker is held up.</summary>
        public ManualResetEventSlim Began { get; } = new();

        /// <summary>Which one that is, once <see cref="Began"/> is set: its thread's number.</summary>
        public int Worker { get; private set; }

        /// <summary>Lets it go on.</summary>
        public ManualResetEventSlim GoesOn { get; } = new();

        /// <summary>Has the next end held up, until <see cref="GoesOn"/>, twenty seconds at the most.</summary>
        public void Holds()
        {
            Began.Reset();
            GoesOn.Reset();
            Volatile.Write(ref _holds, 1);
        }

        /// <summary>Holds nobody up any more.</summary>
        public void LetsGo()
        {
            Volatile.Write(ref _holds, 0);
            GoesOn.Set();
        }

        /// <summary>Has a server's options name this.</summary>
        /// <param name="options">The options.</param>
        public void Tell(ref ServerOptions options)
        {
            options.ConnectionEnd = (nint)(delegate* unmanaged[Cdecl]<nint, nint, void>)&OnEnd;
            options.ConnectionEndContext = GCHandle.ToIntPtr(_self);
        }

        /// <summary>Frees the handle: the server must be gone.</summary>
        public void Dispose()
        {
            _self.Free();
            Began.Dispose();
            GoesOn.Dispose();
        }

        /// <summary>httpasm_connection_end_fn, on a worker.</summary>
        /// <param name="context">The handle.</param>
        /// <param name="state">What was kept.</param>
        [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
        private static void OnEnd(nint context, nint state)
        {
            var self = (Farewell)GCHandle.FromIntPtr(context).Target!;
            if (Interlocked.Exchange(ref self._holds, 0) != 0)
            {
                self.Worker = Environment.CurrentManagedThreadId;
                self.Began.Set();
                self.GoesOn.WaitHandle.WaitOne(20_000);
            }
        }
    }

    /// <summary>
    /// A place is free as its connection closes, and not once the worker has put away all that there was of it, for of that the program has a part, which may take long. Two idle clients of one worker leave together, and the program holds the worker up over the first of them. Two others who come meanwhile
    /// are served by the other worker.
    /// </summary>
    /// <exception cref="TimeoutException">No client found a place for twenty seconds.</exception>
    [Fact]
    public void APlaceIsFreeBeforeItsConnectionIsPutAway()
    {
        Platform.RequireLinuxX64();
        using var farewell = new Farewell();
        using var doorman = new Doorman(LentOver.Http1, 2, workers: 2, answer: static x =>
        {
            Assert.Equal(1, Native.ExchangeConnectionState(x.Pointer, 1));  // (who kept nothing hears of no end)
            Assert.Equal(0, x.Respond(200, $"{Environment.CurrentManagedThreadId}"));
        }, also: (ref ServerOptions options) =>
        {
            options.Times = new() { KeepAliveMs = 300 };
            farewell.Tell(ref options);
        });
        int rounds = 1;
        while (!Round())
        {
            Assert.True(++rounds <= 60, "two idle clients never met one worker, or never left it together");
        }

        bool Round()
        {
            (RawConnection one, string its) = Comes();
            (RawConnection two, string other) = Comes();
            List<RawConnection> late = [];
            try
            {
                if (its != other)
                {
                    return false;
                }

                farewell.Holds();
                one.Send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");              // (both idle from the same moment on, as good as)
                two.Send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
                Assert.Equal((its, its), (one.ReadResponse().Text, two.ReadResponse().Text));
                Assert.True(farewell.Began.Wait(20_000, TestContext.Current.CancellationToken), "no connection ended");
                if (its != $"{farewell.Worker}")
                {
                    return false;                                           // (it was one of the last round's clients, and the other worker)
                }

                if (!one.ServerClosed(200) || !two.ServerClosed(200))
                {
                    return false;                                           // (the second has its end in the next turn)
                }

                int served = 0;
                for (int i = 0; i < 40 && served < 2; i++)
                {
                    late.Add(new RawConnection(doorman.Port));
                    late[^1].Send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
                    if (late[^1].QuietFor(100))
                    {
                        continue;                                           // (the kernel gave it to the worker that is held up)
                    }

                    Assert.NotEqual(its, late[^1].ReadResponse().Text);     // (an IOException: it was sent away)
                    served++;
                }

                return served == 2;
            }
            finally
            {
                farewell.LetsGo();
                one.Dispose();
                two.Dispose();
                late.ForEach(static client => client.Dispose());
            }
        }

        // A client, once there is a place for it, and the worker that serves it.
        (RawConnection Client, string Worker) Comes()
        {
            for (long end = Environment.TickCount64 + 20_000; Environment.TickCount64 < end; Pause.AtLeast(5))
            {
                var client = new RawConnection(doorman.Port);
                try
                {
                    client.Send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
                    return (client, client.ReadResponse().Text);
                }
                catch (Exception e) when (e is IOException or SocketException)
                {
                    client.Dispose();                                       // (the last round's clients are on their way out)
                }
            }

            throw new TimeoutException("no place within twenty seconds");
        }
    }

    /// <summary>
    /// Four workers come to the count at once, thousands of times: sixteen threads have clients that ask once and go. While there are places for all nobody is sent away, and while there is none everybody is, and each of them is counted. So whoever finds the count changed under its hands looks again,
    /// and takes that neither for a full house nor for nothing.
    /// </summary>
    /// <param name="most">How many places there are: for all, or for the one client who is there already.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(100_000u)]
    [InlineData(1u)]
    public async Task ACrowdAtSeveralWorkersIsCountedToTheLast(uint most)
    {
        Platform.RequireLinuxX64();
        const int crowd = 16, rounds = 250;
        using var doorman = new Doorman(LentOver.Http1, most, workers: 4, tells: false);
        using Guest inside = Assert.IsType<Guest>(Guest.Of(LentOver.Http1, doorman.Port));
        int served = 0;
        await Task.WhenAll(Enumerable.Range(0, crowd).Select(_ => OwnThread.Run(() =>
        {
            for (int i = 0; i < rounds; i++)
            {
                using Guest? guest = Guest.Of(LentOver.Http1, doorman.Port);
                if (guest is not null)
                {
                    Interlocked.Increment(ref served);
                }
            }
        })));
        Assert.Equal(most == 1 ? (0, crowd * rounds) : (crowd * rounds, 0), (served, doorman.Counted));
        Assert.True(inside.Asks());
    }

    // ---- QUIC ------------------------------------------------------------------------------------------------

    /// <summary>
    /// Once as many handshakes are under way as places are left a client has to prove its address. One that is over is none of these any more, whether a client came of it or not: behind twice as many as there are places, one after the other, nobody is asked.
    /// </summary>
    /// <param name="made">Whether these clients make their handshakes; else they give them up in the middle.</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void AHandshakeThatIsOverCountsNoMore(bool made)
    {
        Platform.RequireLinuxX64();
        const int places = 4;
        using var quic = new QuicServerConfig();
        using var refused = new Listener();
        using TestServer server = HqServer(quic, places, refused);
        using var world = QuicServerTests.HqWorld();
        for (int i = 0; i <= 2 * places; i++)
        {
            using var client = new QuicUdpClient(world, server.Port);
            if (made || i == 2 * places)
            {
                Assert.True(client.Connect(), $"client {i + 1} was sent away with {client.Closed}");
                Assert.Equal("ok", System.Text.Encoding.ASCII.GetString(client.Get("/").Body));
            }
            else
            {
                client.Flush();
                Assert.True(client.Socket.Poll(5_000_000, SelectMode.SelectRead), "the server answered no Initial");
                var answer = new byte[2_048];
                Assert.NotEqual(0, client.Socket.Receive(answer));          // (past the client, which stays in the middle of its handshake)
                Assert.False(IsRetry(answer));
            }

            Assert.DoesNotContain(client.Received, IsRetry);
            client.Close();
            client.TakeFor(20);                                             // (the server has read it)
        }

        Assert.Equal(0u, refused.Count);
    }

    /// <summary>
    /// The last place goes to one client alone, however many come for it in the same moment, at several workers: each of these sees that there is one before it begins with a handshake, and is busy with that for longer than the others need to come. So it looks again behind it. Who was too late by then
    /// is refused, and told of, as anybody.
    /// </summary>
    [Fact]
    public void TheLastPlaceIsForOneAlone()
    {
        Platform.RequireLinuxX64();
        const int come = 8;
        var to = new IPEndPoint(IPAddress.Loopback, 0);
        for (int round = 0; round < 10; round++)
        {
            using var quic = new QuicServerConfig();
            using var refused = new Listener();
            using TestServer server = HqServer(quic, 1, refused, retryAbove: ServerIo.QuicRetryNever, workers: 4);      // (asked for a proof of their addresses they would come one after the other)
            using var world = QuicServerTests.HqWorld();
            to.Port = server.Port;
            QuicUdpClient[] all = [.. Enumerable.Range(0, come).Select(_ => new QuicUdpClient(world, server.Port))];
            try
            {
                List<byte[]>[] hellos = [.. all.Select(static client => client.Due())];
                long began = Environment.TickCount64;
                for (int datagram = 0; datagram < 2; datagram++)
                {
                    for (int i = 0; i < come; i++)
                    {
                        all[i].Socket.SendTo(hellos[i][datagram], to);
                    }
                }

                bool[] served = [.. all.Select(static client => client.Connect())];
                Assert.Single(served, static one => one);
                Assert.All(all.Zip(served).Where(static one => !one.Second), static one => Assert.Equal(ConnectionRefused, one.First.Closed!.A));
                // (A worker knows a refused hello for half a second. Who sends it again behind that is somebody new.)
                Assert.True(refused.Count == come - 1 || Environment.TickCount64 - began >= 450, $"{refused.Count} of {come - 1} were told of");
            }
            finally
            {
                Array.ForEach(all, static client => client.Dispose());
            }
        }
    }
}
