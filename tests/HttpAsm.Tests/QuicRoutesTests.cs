using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// How a worker finds whose a QUIC datagram is: a table of every connection ID of every connection it holds, which is as large as those ask for (src/HttpAsm/quic_driver.asm: qd_table_room, qd_remove).
/// </summary>
/// <remarks>
/// <para>
/// Until 2027-01-01 it was made for all the connections that the worker might ever have, and every start cleared it, which took its memory for real. An ASP.NET Core app with one HTTPS endpoint had 722 MiB on a machine of 16 processors before
/// its first client, where Kestrel has 83. So two things are held here: what a server takes for those who may come, and that everybody is found whatever size the table has just got.
/// </para>
/// <para>
/// What the table does in each of its states, and where there is no memory for a larger one, is not this class's to show: tests/fuzz/quic_table.c holds every step of it to a model, and the case "routes" of tests/native/buffers.c looks at the
/// machine's memory itself.
/// </para>
/// </remarks>
[Collection(nameof(SerialCollection))]
public sealed class QuicRoutesTests
{
    /// <summary>A client that takes four of the server's connection IDs, as browsers do, and has as many of its own, so that it can move.</summary>
    /// <param name="world">Whom it may meet.</param>
    /// <param name="port">The server's port.</param>
    /// <returns>The client, connected.</returns>
    private static unsafe QuicUdpClient Come(QuicWorld world, int port)
    {
        var client = new QuicUdpClient(world, port, configure: c =>
        {
            c->Ids = 4;
            c->Params.ActiveConnectionIdLimit = 4;
            c->Params.Present |= 1UL << 0x0e;                       // (active_connection_id_limit's present bit)
        });
        Assert.True(client.Connect(timeoutMs: 20_000), "a client does not get in");
        return client;
    }

    /// <summary>A client asks for something that is its own, and gets that: its datagrams have gone to its connection, and to no one else's.</summary>
    /// <param name="client">The client.</param>
    /// <param name="what">What it asks for.</param>
    private static void Ask(QuicUdpClient client, string what) => Assert.Equal(what, Encoding.ASCII.GetString(client.Get(what, timeoutMs: 20_000).Body));

    /// <summary>The library's memory at its lowest over ten looks: what a worker is about to give back is in one of them and not in a later one.</summary>
    /// <param name="heap">The count.</param>
    /// <returns>The octets.</returns>
    private static long Settled(OwnHeap heap)
    {
        long least = long.MaxValue;
        for (int i = 0; i < 10; i++)
        {
            least = Math.Min(least, heap.InUse);
            Pause.AtLeast(30);
        }

        return least;
    }

    /// <summary>
    /// The library's memory once nobody who went has anything there any more: the least of many looks. A QUIC connection that was closed keeps its memory for three times as long as its server would have waited before it sent something again
    /// (RFC 9000 10.2), and that is no fixed time: on a machine with more to do than processors it was seconds (2027-01-02), so a fixed pause in front of one look called that a leak.
    /// </summary>
    /// <param name="heap">The count.</param>
    /// <param name="enough">What ends the looks at once: so few octets, or fewer. Until then they go on for twenty seconds. Null: nobody knows yet how few there will be, and the looks end once none has found fewer for two seconds.</param>
    /// <returns>The octets.</returns>
    private static long AtRest(OwnHeap heap, long? enough)
    {
        long least = heap.InUse, began = Environment.TickCount64, fell = began;
        while (enough is { } few ? least > few && Environment.TickCount64 - began < 20_000 : Environment.TickCount64 - fell < 2_000)
        {
            Pause.AtLeast(30);
            if (heap.InUse is var now && now < least)
            {
                (least, fell) = (now, Environment.TickCount64);
            }
        }

        return least;
    }

    /// <summary>
    /// A server to which 65,536 connections may come for each worker asks for no memory for them before they are there, nor more than one to which 64 may. (What it asks for are the areas that its datagrams come to and go from,
    /// some 3 MiB a worker, and eight octets for each connection that may have a timer: pages that nobody touches before they are used. The table would be 40 MiB.)
    /// </summary>
    /// <param name="allowed">How many connections may come to each worker.</param>
    /// <param name="workers">The server's workers.</param>
    [Theory]
    [InlineData(64, 1)]
    [InlineData(65_536, 1)]
    [InlineData(65_536, 4)]
    public void AServerTakesNothingForThoseWhoMayCome(uint allowed, uint workers)
    {
        Platform.RequireLinuxX64();
        using var quic = new QuicServerConfig();
        using var heap = new OwnHeap();
        long before = Settled(heap);
        using var server = new TestServer(x => x.Respond(200, x.Target), workers: workers, edit: quic.Options(connections: allowed));
        long took = Settled(heap) - before;
        Assert.True(took < workers * (6L << 20), $"{took >> 10} KiB for {workers} workers to each of which {allowed} connections may come");
        using var world = QuicServerTests.HqWorld();
        using QuicUdpClient client = Come(world, server.Port);
        Ask(client, "/first");
    }

    /// <summary>
    /// Crowds come to one worker and go again, and the table of their connection IDs grows and shrinks with them, through five sizes each time. Everybody is found in each of them: who has been there since before the first crowd, whoever comes
    /// while it grows, those who go on under an ID that they were given later, because they moved, and those who stay while the others leave. And no crowd leaves anything behind: a table that was not given back as the next one took its place
    /// would be 37 KiB a crowd.
    /// </summary>
    [Fact]
    public void ACrowdIsFoundAndLeavesNothingBehind()
    {
        Platform.RequireLinuxX64();
        const int Crowds = 4, Many = 96, Stay = 12;                 // (four IDs each: a table of 1,024 slots)
        const long Crumbs = 24 * 1024;                              // (less than one table that was not given back)
        using var quic = new QuicServerConfig();
        using var heap = new OwnHeap();
        using var server = new TestServer(x => x.Respond(200, x.Target), workers: 1, edit: quic.Options(connections: 65_536));
        using var world = QuicServerTests.HqWorld();
        using QuicUdpClient always = Come(world, server.Port);
        var left = new List<long>();
        for (int crowd = 0; crowd < Crowds; crowd++)
        {
            var clients = new List<QuicUdpClient>();
            try
            {
                for (int i = 0; i < Many; i++)
                {
                    clients.Add(Come(world, server.Port));
                    Ask(clients[i], $"/{crowd}/comes/{i}");
                    if (i % 16 == 0)
                    {
                        Ask(always, $"/{crowd}/always/{i}");
                    }
                }

                for (int k = 0; k < Many; k++)
                {
                    int i = k * 7 % Many;                           // (an order that has nothing to do with the one in which they came)
                    if (i % 3 == 0)
                    {
                        clients[i].Move();                          // from here on under another of the IDs that it was given
                    }

                    Ask(clients[i], $"/{crowd}/again/{i}");
                }

                // Most of them go, in that order again, and those who stay are asked for in between: the table has another size each time.
                for (int k = Stay; k < Many; k++)
                {
                    int i = k * 7 % Many;
                    clients[i].Close();
                    if (k % 12 == 0)
                    {
                        int one = k / 12 % Stay * 7 % Many;
                        Ask(clients[one], $"/{crowd}/stays/{one}");
                        Ask(always, $"/{crowd}/always/{k}");
                    }
                }

                Pause.AtLeast(400);                                 // (the server answers for a moment what may still be on its way from those who went, and has their IDs until then)
                for (int k = 0; k < Stay; k++)
                {
                    Ask(clients[k * 7 % Many], $"/{crowd}/last/{k}");
                    clients[k * 7 % Many].Close();
                }
            }
            finally
            {
                clients.ForEach(static client => client.Dispose());
            }

            Ask(always, $"/{crowd}/alone");
            left.Add(AtRest(heap, crowd == 0 ? null : left[0] + Crumbs));
        }

        // (The first crowd leaves what a server makes once. Each of the others would leave its tables.)
        Assert.True(left.TrueForAll(octets => octets - left[0] <= Crumbs), $"behind its crowds the library holds {string.Join(", ", left.Select(octets => octets - left[0]))} octets more than behind the first");
    }
}
