using HttpAsm.AspNetCore.Kestrel.Internal;

namespace HttpAsm.Tests;

/// <summary>The thread that looks after answers whose app goes on for long behind a flush: whoever asks is looked at, once for each time, however long nobody had asked before.</summary>
public sealed class CaretakerTests
{
    /// <summary>The running test's cancellation.</summary>
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    /// <summary>An answer that counts its looks, and may ask for the next as it is looked at.</summary>
    /// <param name="more">How often it does.</param>
    private sealed class Answer(int more = 0) : AppRuns.IKeeps
    {
        /// <summary>How often it was looked at.</summary>
        private int _looked;
        /// <summary>The numbers of the first look and of the last.</summary>
        private int _first, _last;

        /// <summary>How often it was looked at.</summary>
        public int Looked => Volatile.Read(ref _looked);

        /// <summary>How many looks there were from its first to its last.</summary>
        public int Between => _last - _first;

        /// <inheritdoc/>
        public AppRuns.IKeeps? NextLookedAfter { get; set; }

        /// <summary>No run of this one's is anybody's business here.</summary>
        /// <exception cref="InvalidOperationException">Always.</exception>
        public void RunIsOver() => throw new InvalidOperationException("no run was kept");

        /// <inheritdoc/>
        public void LookAt(int look)
        {
            if (_looked == 0)
                _first = look;
            _last = look;
            if (_looked < more)
                Caretaker.LookAfter(this);
            Interlocked.Increment(ref _looked);
        }

        /// <summary>Waits until it was looked at so often.</summary>
        /// <param name="times">How often.</param>
        /// <param name="when">What the test was doing, for who reads that it never came.</param>
        public void Until(int times, string when) => Assert.True(SpinWait.SpinUntil(() => Looked >= times, 20_000), $"{when}: looked at {Looked} times, and not {times}");
    }

    /// <summary>Who asks once is looked at once, and who asks again as it is looked at by each next look.</summary>
    [Fact]
    public void WhoAsksIsLookedAtOnceForEachTime()
    {
        Answer once = new(), again = new(more: 4);
        int before = Caretaker.Looks;
        Caretaker.LookAfter(once);
        Caretaker.LookAfter(again);
        again.Until(5, "one that asks again");
        Assert.InRange(Caretaker.Looks - before, 5, int.MaxValue);
        Assert.Equal((1, 4), (once.Looked, again.Between));
        Assert.Null(once.NextLookedAfter);
        Thread.Sleep(5 * Caretaker.Every);
        Assert.Equal((1, 5), (once.Looked, again.Looked));
    }

    /// <summary>It goes to sleep when nobody has asked for a while, and the next one wakes it: also one who asks in the very moment in which it does.</summary>
    [Fact]
    public void WhoeverAsksWakesIt()
    {
        for (int pause = 0; pause <= 100; pause += 2)
        {
            var one = new Answer();
            Caretaker.LookAfter(one);
            one.Until(1, $"behind a pause of {pause} ms");
            Ct.ThrowIfCancellationRequested();
            Thread.Sleep(pause);
        }
    }

    /// <summary>Many ask at once, from several threads that do nothing else meanwhile: each is looked at, once, and holds on to no other behind that.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task ManyAskAtOnce()
    {
        const int threads = 6;
        for (int round = 0; round < 10; round++)
        {
            Answer[][] all = [.. Enumerable.Range(0, threads).Select(static _ => Enumerable.Range(0, 3000).Select(static _ => new Answer()).ToArray())];
            using var together = new Barrier(threads);
            await Task.WhenAll(all.Select(mine => OwnThread.Run(() =>
            {
                together.SignalAndWait(Ct);
                foreach (Answer one in mine)
                    Caretaker.LookAfter(one);
                return 0;
            })));
            foreach (Answer one in all.SelectMany(static mine => mine))
                one.Until(1, "one of many");
            Thread.Sleep(3 * Caretaker.Every);
            Assert.All(all.SelectMany(static mine => mine), static one => Assert.Equal((1, null), (one.Looked, one.NextLookedAfter)));
        }
    }
}
