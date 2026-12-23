using System.Globalization;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C4b's CI run 51201372686 of 2026-12-23) Uploads over a network that loses one datagram in three, to their last
/// octet: 600 KB written at once, the server's answer - its FIN - early, and what the server has not acknowledged by then
/// detached from the caller's buffer, as the HTTP/3 upstream client does it. Virtual time, so an upload takes milliseconds, and
/// its whole course is its seed's: the one-way delay, when the server looks at its socket, which datagram is the first lost.
/// An upload that nothing moves any more - no datagram on its way, no timer but the idle timeout's - failed, whatever the reason.
/// The seeds named stood still before the fix of that day: the last octets waited behind a lost DPLPMTUD probe, which filled the
/// window alone and which nothing timed (<see cref="QuicPmtuTests.HoldsNoDataBehindALostProbe"/> has its exact cases).
/// </summary>
public sealed unsafe class QuicTailTests
{
    /// <summary>The octets of an upload: the request's head of 64, then its content.</summary>
    private const int Length = 600_064;

    /// <summary>
    /// Every upload ends whole, with probes for a link MTU of 1,500, of 3,000 - one that fills the least window - and of 9,000.
    /// HTTPASM_QUIC_TAILS=FIRST,COUNT in the environment runs those seeds instead: a hunt (48,000 a minute on 24 threads).
    /// </summary>
    /// <param name="mtu">The client's link MTU (config.mtu); the network carries any datagram.</param>
    /// <param name="stood">Seeds that stood still once.</param>
    [Theory]
    [InlineData(1500, new[] { 10377, 36579, 45734, 50015, 56206, 78750 })]
    [InlineData(3000, new[] { 7060, 10017, 37599, 38416, 45734, 56206, 62636, 65115, 78750 })]
    [InlineData(9000, new[] { 26535, 36139, 56206, 64845, 65673, 72739, 73465, 76386 })]
    public void EndsEveryUploadWhateverIsLost(int mtu, int[] stood)
    {
        Platform.RequireLinuxX64();
        IEnumerable<int> seeds = stood.Concat(Enumerable.Range(0, 60));
        if (Environment.GetEnvironmentVariable("HTTPASM_QUIC_TAILS") is { Length: > 0 } hunt)
        {
            int[] range = [.. hunt.Split(',').Select(v => int.Parse(v, CultureInfo.InvariantCulture))];
            seeds = Enumerable.Range(range[0], range[1]);
        }

        using var world = new QuicWorld();
        using var server = new QuicSide(world, server: true, parameters: QuicSide.DefaultParams(), configure: c =>
        {
            c->Streams = 64;
            c->Mtu = 1500;
        });
        using var client = new QuicSide(world, server: false, parameters: QuicSide.DefaultParams(), configure: c =>
        {
            c->Streams = 64;
            c->Segments = 32;
            c->Flight = 1024;
            c->Reassembly = 1 << 20;
            c->Mtu = (uint)mtu;
        });
        byte[] content = GC.AllocateArray<byte>(Length, pinned: true);
        new Random(1).NextBytes(content);
        byte[] lent = GC.AllocateArray<byte>(Length, pinned: true), copy = GC.AllocateArray<byte>(Length, pinned: true);
        var stalls = new List<string>();
        foreach (int seed in seeds)
        {
            content.CopyTo(lent, 0);
            using var link = new QuicLink(client, server, now: 1_000_000) { ServerConsumes = true };
            link.Client.AutoConsume = true;
            QuicPaths.Drive(link);
            Assert.True(link.Client.State == QuicApi.StateConnected && link.Server!.State == QuicApi.StateConnected, link.Describe());
            if (Upload(link, new Random(seed), content, lent, copy) is { } stall)
            {
                stalls.Add($"seed {seed}: {stall}");
            }
        }

        Assert.True(stalls.Count == 0, $"{stalls.Count} stood still:\n{string.Join('\n', stalls.Take(5))}");
    }

    /// <summary>One upload, from its write to the server's FIN.</summary>
    /// <param name="link">The connection.</param>
    /// <param name="random">What the seed decides.</param>
    /// <param name="content">What the server must get.</param>
    /// <param name="lent">The same, lent to the client's stream - scribbled over once it was detached.</param>
    /// <param name="copy">Room for what is detached.</param>
    /// <returns>Null; or, for an upload nothing moves any more, both sides' states.</returns>
    private static string? Upload(QuicLink link, Random random, byte[] content, byte[] lent, byte[] copy)
    {
        QuicEndpoint c = link.Client, s = link.Server!;
        Assert.Equal(0, c.OpenStream());
        fixed (byte* octets = lent)
        {
            Assert.Equal(0, c.WriteNative(0, octets, 64, false));
            Assert.Equal(0, c.WriteNative(0, octets + 64, Length - 64, true));
        }

        int sent = random.Next(3), got = 0;
        int oneWay = random.Next(20, 400), pause = random.Next(3) == 0 ? 10_000 : random.Next(50, 3_000);
        bool answered = false, detached = false, ended = false;
        var toServer = new Queue<(ulong At, byte[] Datagram)>();
        var toClient = new Queue<(ulong At, byte[] Datagram)>();
        ulong now = link.Now, start = now, look = now;              // (when the server next looks at its socket)
        void Took(List<QuicSeen> events)
        {
            foreach (QuicSeen e in events.Where(e => e.Kind == QuicApi.EventStream && e.A == 0))
            {
                byte[] data = e.Data ?? [];
                Assert.True(data.AsSpan().SequenceEqual(content.AsSpan(got, data.Length)), $"other octets than were written at {got}");
                got += data.Length;
                ended |= (e.Flags & QuicApi.EfFin) != 0;
            }
        }

        while (!ended)
        {
            foreach (byte[] datagram in c.Send(now))
            {
                if (++sent % 3 != 0)
                {
                    toServer.Enqueue((now + (ulong)oneWay, datagram));
                }
            }

            if (look <= now)
            {
                while (toServer.TryPeek(out (ulong At, byte[] Datagram) due) && due.At <= now)
                {
                    Took(s.Receive(toServer.Dequeue().Datagram, now));
                }

                if (s.Deadline() <= now)
                {
                    Took(s.Expire(now));
                }

                if (!answered && got >= 64)
                {
                    answered = true;
                    Assert.Equal(0, s.Write(0, new byte[80], true));
                }

                foreach (byte[] datagram in s.Send(now))
                {
                    toClient.Enqueue((now + (ulong)oneWay, datagram));
                }

                look = now + (ulong)random.Next(1, pause);
            }

            bool moved = false;
            while (toClient.TryPeek(out (ulong At, byte[] Datagram) due) && due.At <= now)
            {
                List<QuicSeen> events = c.Receive(toClient.Dequeue().Datagram, now);
                moved = true;
                if (!detached && events.Exists(e => e.Kind == QuicApi.EventStream && e.A == 0 && (e.Flags & QuicApi.EfFin) != 0))
                {
                    detached = true;
                    fixed (byte* room = copy)
                    {
                        Native.QuicStreamDetach(c.Connection, 0, room, Length);
                    }

                    lent.AsSpan().Fill(0xEE);
                }
            }

            if (c.Deadline() <= now)
            {
                c.Expire(now);
                moved = true;
            }

            if (moved)
            {
                now++;                                              // the client's turn ends with what it may send
                continue;
            }

            ulong next = Math.Min(c.TimerDeadline(), s.TimerDeadline());
            next = toServer.TryPeek(out (ulong At, byte[] Datagram) up) ? Math.Min(next, Math.Max(look, up.At)) : next;
            next = toClient.TryPeek(out (ulong At, byte[] Datagram) down) ? Math.Min(next, down.At) : next;
            if (next >= start + 120_000_000)                        // (none at all is the largest; 0: something waits for now)
            {
                return $"{got} of {Length} octets after {(now - start) / 1000} ms\n  client {QuicLoss.Describe(c.Connection, now)}\n"
                    + $"  {QuicLoss.Sends(c.Connection)}\n  server {QuicLoss.Describe(s.Connection, now)}";
            }

            now = Math.Max(now + 1, next);
        }

        Assert.Equal(Length, got);
        return null;
    }
}
