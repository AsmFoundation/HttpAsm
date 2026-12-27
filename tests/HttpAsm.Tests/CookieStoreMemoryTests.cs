namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) What the cookie store (src/HttpAsm/cookies.asm) does with its memory, counted at the library's own calls (<see cref="OwnHeap"/>). In the serial collection,
/// as that count is the whole process's.
/// </summary>
[Collection(nameof(SerialCollection))]
public sealed class CookieStoreMemoryTests
{
    /// <summary>What goes makes room for what comes: a store at its limits, whose cookies of every size and whose domains change all the time, takes no more memory. (Were the
    /// blocks not used again, the 10,000 cookies of a round would take some 10 MB, and their domains 3.)</summary>
    [Fact]
    public void UsesItsMemoryAgain()
    {
        Platform.RequireLinuxX64();
        using var store = new CookieStore(maxCookies: 50, maxPerDomain: 10);
        var random = new Random(50);
        int now = 0;
        void Receive(int count)
        {
            for (int i = 0; i < count; i++)
            {
                store.Receive($"http://h{random.Next(200)}.example/", $"n{random.Next(3)}={new string('v', random.Next(4) switch { 0 => 10, 1 => 100, 2 => 700, _ => 3000 })}", now++);
            }
        }

        Receive(5_000);
        HeapRounds.AssertNoGrowth(1_000, () => Receive(10_000));
    }
}
