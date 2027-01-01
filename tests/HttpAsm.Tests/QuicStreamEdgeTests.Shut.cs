namespace HttpAsm.Tests;

/// <summary>
/// For how long a stream's octets wait at the peer's limit for it, by the connection's clock: what an HTTP/3 server counts against a client that leaves an answer where it is. The core keeps it, and only the server's judge can ask (ha_quic_shut), so it is read from the stream here.
/// </summary>
public sealed unsafe partial class QuicStreamEdgeTests
{
    /// <summary>A stream as the peer's limit has it: what a model knows of it.</summary>
    private sealed class Waiting
    {
        /// <summary>The octets written to it, and how far the peer lets it go.</summary>
        public ulong Written, Limit;

        /// <summary>Since when some of them wait, or null: none do.</summary>
        private ulong? _since;

        /// <summary>For how long some did before.</summary>
        private ulong _before;

        /// <summary>Something happened to it, or time passed.</summary>
        /// <param name="now">What time it is.</param>
        /// <returns>For how long octets have waited there, all of it together.</returns>
        public ulong At(ulong now)
        {
            bool waits = Written > Limit;
            if (waits)
            {
                _since ??= now;
            }
            else if (_since is { } since)
            {
                _before += now - since;
                _since = null;
            }

            return _before + (_since is { } from ? now - from : 0);
        }
    }

    /// <summary>
    /// The time is all of a stream's spells together: each begins when octets first wait, whether they came to a limit that was used up already, to the last octet, or went past it themselves; neither more octets nor a limit that says nothing new begins it anew; and it ends with the limit that lets them all go, or goes on
    /// where some still wait. Three streams are written to and let go further at random, and a model says for how long each has waited, after every step.
    /// </summary>
    [Fact]
    public void HowLongAStreamWaitsAtItsLimitIsAllOfItsSpells()
    {
        Platform.RequireLinuxX64();
        const int streams = 3, steps = 150, first = 300;
        using var world = new QuicWorld();
        QuicParams narrow = QuicSide.DefaultParams();
        narrow.InitialMaxStreamDataBidiRemote = first;
        using var server = new QuicSide(world, true, parameters: narrow);
        using var client = new QuicSide(world, false);
        for (int seed = 1; seed <= 20; seed++)
        {
            var random = new Random(seed);
            using QuicLink link = Connected(server, client);
            var track = new QuicWire.Track();
            var model = new Waiting[streams];
            for (int i = 0; i < streams; i++)
            {
                model[i] = new Waiting { Limit = first };
                Assert.Equal(4 * i, link.Client.OpenStream());
            }

            var sent = new List<ulong>();
            int exact = 0, spells = 0;
            for (int step = 0; step < steps; step++)
            {
                link.Now += (ulong)random.Next(0, 20_000);
                link.Client.Expire(link.Now);                               // (writing says no time: it goes by the last call's that did)
                if (sent.Count > 0)
                {
                    Forge(link, Ack([.. sent]));                            // (so that nothing but a stream's own limit ever holds it back)
                    sent.Clear();
                }

                int its = random.Next(streams);
                Waiting stream = model[its];
                bool waited = stream.Written > stream.Limit;
                switch (random.Next(4))
                {
                    case 0 or 1:
                        int octets = random.Next(3) == 0 && stream.Written < stream.Limit ? (int)(stream.Limit - stream.Written) : random.Next(1, 200);
                        exact += stream.Written == stream.Limit ? 1 : 0;    // (they come to a limit that was used up to the last octet)
                        if (link.Client.Write((ulong)its * 4, new byte[octets]) == 0)
                        {
                            stream.Written += (ulong)octets;
                        }

                        break;
                    case 2:
                        ulong limit = random.Next(3) == 0 ? Math.Max(stream.Limit, stream.Written) : stream.Limit + (ulong)random.Next(0, 250);
                        Forge(link, Frame(0x11, (ulong)its * 4, limit));
                        stream.Limit = limit;
                        break;
                }

                sent.AddRange(Drain(link, link.Now, track).Select(static packet => packet.Pn));
                spells += !waited && stream.Written > stream.Limit ? 1 : 0;
                for (int i = 0; i < streams; i++)
                {
                    Assert.True(model[i].At(link.Now) == QuicLoss.ShutFor((byte*)link.Client.Tls, (ulong)i * 4, link.Now),
                        $"seed {seed}, step {step}, stream {i * 4}: {QuicLoss.ShutFor((byte*)link.Client.Tls, (ulong)i * 4, link.Now)} µs, and the model has {model[i].At(link.Now)}; {model[i].Written} written, {model[i].Limit} let through");
                }
            }

            Assert.True(spells > streams && exact > 0, $"seed {seed}: {spells} spells, {exact} of them begun at a limit that was used up");
        }
    }
}
