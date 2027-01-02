using HttpAsm.AspNetCore.Kestrel.Internal;

namespace HttpAsm.Tests;

/// <summary>The lock that stands before everything an app does to its answer: one thread at a time has it, and whoever waits gets it once it is free.</summary>
public sealed class ShortLockTests
{
    /// <summary>Several threads count what nobody else keeps in order, and nothing is lost: also where one rests for a moment with the lock, as a thread may that the kernel puts aside.</summary>
    /// <param name="rests">After how many turns a thread rests with the lock; 0: never.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(0)]
    [InlineData(1000)]
    public async Task OneAtATimeHasIt(int rests)
    {
        const int threads = 6, turns = 20_000;
        var one = new ShortLock();
        int counted = 0, inside = 0, most = 0;
        await Task.WhenAll(Enumerable.Range(0, threads).Select(number => OwnThread.Run(() =>
        {
            for (int i = 1; i <= turns; i++)
            {
                one.Take();
                most = Math.Max(most, ++inside);
                counted++;                                      // (neither is atomic: two threads at once would lose some)
                if (rests != 0 && (i + number) % rests == 0)
                    Thread.Sleep(1);
                inside--;
                one.LetGo();
            }
        })));
        Assert.Equal((threads * turns, 0, 1), (counted, inside, most));
    }

    /// <summary>Whoever waits waits until it is free, and no longer than a moment behind that, however long it was held.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task WhoWaitsGetsItOnceItIsFree()
    {
        var one = new ShortLock();
        bool isFree = false;
        one.Take();
        Task<bool>[] others = [.. Enumerable.Range(0, 3).Select(_ => OwnThread.Run(() =>
        {
            one.Take();
            bool was = Volatile.Read(ref isFree);
            one.LetGo();
            return was;
        }))];
        await Task.Delay(100, TestContext.Current.CancellationToken);
        Assert.All(others, static other => Assert.False(other.IsCompleted));
        Volatile.Write(ref isFree, true);
        one.LetGo();
        Assert.All(await Task.WhenAll(others).WaitAsync(TimeSpan.FromSeconds(20), TestContext.Current.CancellationToken), Assert.True);
    }
}
