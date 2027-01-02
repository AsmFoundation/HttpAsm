using HttpAsm.AspNetCore.Kestrel.Internal;

namespace HttpAsm.Tests;

/// <summary>The words by which the library names a request that waits for its client: each names one and no other, and nobody once it was taken back.</summary>
public sealed class EventWordsTests
{
    /// <summary>A word finds whom it was given to, until it is taken back; the place that it had goes to the next, under another word; and nobody has a word 0, which stands for none.</summary>
    [Fact]
    public void AWordNamesOneUntilItIsTakenBack()
    {
        var words = new EventWords<string>();
        Assert.Null(words.Find(0));
        nint first = words.Give("first"), second = words.Give("second");
        Assert.Equal(3, new HashSet<nint> { 0, first, second }.Count);
        Assert.Equal(("first", "second"), (words.Find(first), words.Find(second)));
        words.TakeBack(first);
        Assert.Null(words.Find(first));
        Assert.Equal("second", words.Find(second));
        nint third = words.Give("third");
        Assert.NotEqual(first, third);
        Assert.Equal((uint)(long)first, (uint)(long)third);         // (the same place)
        Assert.Equal((null, "third", "second"), (words.Find(first), words.Find(third), words.Find(second)));
        // (What nobody was given finds nobody, whatever it is.)
        foreach (long never in new[] { 3, 1000, -1, long.MinValue, uint.MaxValue, 1L << 32, (1L << 32) | 3 })
            Assert.Null(words.Find((nint)never));
    }

    /// <summary>As many wait at once as there are, and come and go in any order: each word finds its own.</summary>
    [Fact]
    public void ManyComeAndGo()
    {
        var words = new EventWords<object>();
        var random = new Random(3);
        var given = new List<(nint Word, object Whose)>();
        var old = new List<nint>();
        for (int i = 0; i < 20_000; i++)
        {
            if (given.Count == 0 || random.Next(100) < (i < 10_000 ? 60 : 40))
            {
                object whose = new();
                given.Add((words.Give(whose), whose));
            }
            else
            {
                int at = random.Next(given.Count);
                words.TakeBack(given[at].Word);
                old.Add(given[at].Word);
                given.RemoveAt(at);
            }
        }
        Assert.InRange(given.Count, 1, 20_000);
        Assert.Equal(given.Count + old.Count, given.Select(static one => one.Word).Concat(old).Distinct().Count());
        Assert.All(given, one => Assert.Same(one.Whose, words.Find(one.Word)));
        Assert.All(old, word => Assert.Null(words.Find(word)));
    }

    /// <summary>Several threads give, find and take back at once, as the apps' threads and the workers do.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task SeveralThreadsAtOnce()
    {
        var words = new EventWords<object>();
        int wrong = 0;
        await Task.WhenAll(Enumerable.Range(0, 4).Select(number => OwnThread.Run(() =>
        {
            var random = new Random(number);
            for (int i = 0; i < 20_000; i++)
            {
                object whose = new();
                nint word = words.Give(whose);
                if (!ReferenceEquals(words.Find(word), whose))
                    Interlocked.Increment(ref wrong);
                if (random.Next(8) == 0)
                    Thread.Yield();
                words.TakeBack(word);
                if (ReferenceEquals(words.Find(word), whose))
                    Interlocked.Increment(ref wrong);
            }
        })));
        Assert.Equal(0, wrong);
    }
}
