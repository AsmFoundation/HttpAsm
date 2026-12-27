namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) What rounds of the same work leave of the library's and the handler's memory (<see cref="OwnHeap"/>), judged by the middle one of the last seven. What leaks does so in every round, and the middle one shows it; a round that needs more at once than any before
/// it, and leaves a pool with it, is one of a few.
/// </summary>
/// <remarks>
/// <para>
/// The smallest of a few rounds does not: one large gift back hides any leak from it. With a library that never freed a trailer section the process's heap, which was read here until 2026-12-27, grew by 345,360, 345,648, -662,720, -380,400 and 323,840 octets, and the test that
/// looked at the smallest passed (a mutant that lived, 2026-12-25).
/// </para>
/// <para>
/// For the serial collection (<see cref="SerialCollection"/>) alone: the count is the whole process's, and what other tests free at the same time hides as much.
/// </para>
/// </remarks>
internal static class HeapRounds
{
    /// <summary>How many of the last rounds are judged.</summary>
    private const int Judged = 7;

    /// <summary>How many rounds there are at the most: what leaks still does so in the last.</summary>
    private const int Most = 30;

    /// <summary>Runs rounds until the middle one of the last seven stays below a bound, which it never does where every round leaves something behind.</summary>
    /// <param name="bound">In octets: well below what the smallest leak that is looked for adds to a round.</param>
    /// <param name="round">The work, the same each time, whose every memory is given back when it returns. It runs once before anything is measured, for what is made once and kept.</param>
    /// <returns>When the library's memory was found not to grow.</returns>
    public static async Task AssertNoGrowthAsync(long bound, Func<Task> round)
    {
        using var heap = new OwnHeap();
        await round();
        var grown = new List<long>();
        long last = heap.InUse;
        while (grown.Count < Judged || grown[^Judged..].Order().ElementAt(Judged / 2) >= bound)
        {
            Assert.True(grown.Count < Most, $"the library's memory grew with every round, by {string.Join(", ", grown)} octets, and {bound} are borne");
            await round();
            // (read once a round: what a round leaves for a moment only is gone by the next one's end)
            long now = heap.InUse;
            grown.Add(now - last);
            last = now;
        }
    }

    /// <summary>The same, for work that holds its thread.</summary>
    /// <param name="bound">In octets.</param>
    /// <param name="round">The work.</param>
    public static void AssertNoGrowth(long bound, Action round) => AssertNoGrowthAsync(bound, () =>
    {
        round();
        return Task.CompletedTask;
    }).GetAwaiter().GetResult();                                        // (every step of it has ended when it returns)
}
