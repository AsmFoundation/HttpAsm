namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) What the cookie store (src/HttpAsm/cookies.asm) does with its memory, measured as the process's malloc'd memory (<see cref="Native.MallocInUse"/>). In the serial
/// collection, as that measure is the whole process's: run beside 26 other classes, the test once saw it grow by 8.9 MB of their allocations.
/// </summary>
[Collection(nameof(SerialCollection))]
public sealed class CookieStoreMemoryTests
{
    /// <summary>What goes makes room for what comes: a store at its limits, whose cookies of every size and whose domains change all the time, takes no more memory. (Were the
    /// blocks not used again, the 10,000 cookies of a round would take some 10 MB, and their domains 3.)</summary>
    /// <remarks>The smallest growth of five rounds is the store's: .NET's runtime allocates beside the test - its compiler works through what the tests before this one called -, but
    /// that comes and goes, where a block not used again is one more in every round. Measured once from end to end, in one piece, it was 4.9 MB of the runtime's after 2,600 other tests.</remarks>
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
        long smallest = long.MaxValue;
        for (int round = 0; round < 5; round++)
        {
            long before = Native.MallocInUse();
            Receive(10_000);
            smallest = Math.Min(smallest, Native.MallocInUse() - before);
        }

        Assert.True(smallest < 200_000, $"malloc's memory grew by {smallest} octets at least in each round of 10,000 cookies");
    }
}
