using HttpAsm.Net.Http.Internal;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) A program's limit on its connections by itself (<see cref="ConnectionLimit"/>), with requests that only note when their slot came: as many slots as it says, whatever threads come and go at once, those that wait in the order they came, and no slot lost with one who
/// gives up or cannot go. What the engine makes of it is <see cref="HttpClientLimitTests"/>'.
/// </summary>
public sealed class ConnectionLimitTests
{
    /// <summary>A request that notes when its slot came.</summary>
    /// <param name="order">Where: its name, behind those of the ones that went before.</param>
    /// <param name="name">Its name.</param>
    /// <param name="goes">Whether it goes then, or finds that it cannot.</param>
    private sealed class Noted(List<int> order, int name, bool goes = true) : ConnectionLimit.Waiter
    {
        /// <inheritdoc/>
        internal override bool Go()
        {
            // (what it is linked to is let go of by then: it may be reachable for as long as its answer is read)
            Assert.Equal((null, null, false), (Previous, Next, Waits));
            order.Add(name);
            return goes;
        }
    }

    /// <summary>A limit whose slots are all taken, and the requests 0, 1, 2 ... that wait for one.</summary>
    /// <param name="most">The limit.</param>
    /// <param name="waiting">How many wait.</param>
    /// <param name="goes">Which of them can go; null: all.</param>
    /// <returns>It, the requests, and the names of those that went.</returns>
    private static (ConnectionLimit Limit, Noted[] Waiting, List<int> Went) Taken(int most, int waiting, Func<int, bool>? goes = null)
    {
        var limit = new ConnectionLimit(most);
        for (int i = 0; i < most; i++)
        {
            Assert.True(limit.TryEnter());
        }

        var went = new List<int>();
        Noted[] all = [.. Enumerable.Range(0, waiting).Select(i => new Noted(went, i, goes?.Invoke(i) ?? true))];
        Assert.All(all, waiter => Assert.True(limit.Wait(waiter)));
        return (limit, all, went);
    }

    /// <summary>There are as many slots as it says; each that is left is there again.</summary>
    /// <param name="most">The limit.</param>
    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(100)]
    public void HasAsManySlotsAsItSays(int most)
    {
        var limit = new ConnectionLimit(most);
        for (int round = 0; round < 3; round++)
        {
            for (int i = 0; i < most; i++)
            {
                Assert.Equal(most - i, limit.Free);
                Assert.True(limit.TryEnter());
            }

            Assert.False(limit.TryEnter());
            Assert.Equal(0, limit.Free);
            for (int i = 0; i < most; i++)
            {
                limit.Leave();
            }

            Assert.Equal(most, limit.Free);
        }
    }

    /// <summary>A slot that is left goes to the one that has waited longest and never lies free meanwhile, so that whoever comes later cannot pass those that wait; behind the last of them it is free.</summary>
    [Fact]
    public void GoesInTheOrderTheyCame()
    {
        (ConnectionLimit limit, _, List<int> went) = Taken(most: 2, waiting: 5);
        for (int i = 0; i < 5; i++)
        {
            Assert.Equal(Enumerable.Range(0, i), went);
            limit.Leave();
            Assert.False(limit.TryEnter());
        }

        Assert.Equal([0, 1, 2, 3, 4], went);
        limit.Leave();
        limit.Leave();
        Assert.Equal(2, limit.Free);
        // (and the row is empty, not broken)
        Assert.True(limit.TryEnter() && limit.TryEnter());
        Assert.True(limit.Wait(new Noted(went, 5)));
        limit.Leave();
        Assert.Equal([0, 1, 2, 3, 4, 5], went);
    }

    /// <summary>A slot that comes free between the look for one and the wait is the one's who would have waited: it is told so, and nobody calls it.</summary>
    [Fact]
    public void WaitsForNoneThatIsFree()
    {
        var went = new List<int>();
        var limit = new ConnectionLimit(1);
        Assert.False(limit.Wait(new Noted(went, 0)));
        Assert.Equal(0, limit.Free);
        limit.Leave();
        Assert.Empty(went);
        Assert.Equal(1, limit.Free);
    }

    /// <summary>One that gives up leaves the row, wherever it stands in it, and the others go in their order; a second time, or once its slot came, there is nothing to leave.</summary>
    /// <param name="waiting">How many wait.</param>
    /// <param name="gives">Which one gives up.</param>
    [Theory]
    [InlineData(1, 0)]
    [InlineData(2, 0)]
    [InlineData(2, 1)]
    [InlineData(5, 0)]
    [InlineData(5, 2)]
    [InlineData(5, 4)]
    public void LetsGoOfOneThatGivesUp(int waiting, int gives)
    {
        (ConnectionLimit limit, Noted[] all, List<int> went) = Taken(most: 1, waiting);
        Assert.True(limit.Withdraw(all[gives]));
        Assert.False(limit.Withdraw(all[gives]));
        for (int i = 0; i < waiting; i++)
        {
            limit.Leave();
        }

        Assert.Equal(Enumerable.Range(0, waiting).Where(i => i != gives), went);
        Assert.Equal(1, limit.Free);
        Assert.All(all, waiter => Assert.False(limit.Withdraw(waiter)));
        Assert.Equal(1, limit.Free);
    }

    /// <summary>All of them give up, in any order: the slot is free behind them, and the next one waits as the first did.</summary>
    [Fact]
    public void IsEmptyOnceAllGaveUp()
    {
        (ConnectionLimit limit, Noted[] all, List<int> went) = Taken(most: 1, waiting: 6);
        Assert.All(new[] { 3, 0, 5, 1, 4, 2 }, i => Assert.True(limit.Withdraw(all[i])));
        Assert.True(limit.Wait(new Noted(went, 6)));
        Assert.True(limit.Wait(new Noted(went, 7)));
        limit.Leave();
        limit.Leave();
        Assert.Equal([6, 7], went);
        limit.Leave();
        Assert.Equal(1, limit.Free);
    }

    /// <summary>One that finds it cannot go leaves the slot to the next, and so on to one that can: a hundred thousand in a row, on a thread with little stack, for each is asked by whoever left the slot and none from within another.</summary>
    /// <param name="can">Whether one behind them can go; else the slot is free again.</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void PassesOnWhatOneCannotUse(bool can)
    {
        const int Cannot = 100_000;
        (ConnectionLimit limit, _, List<int> went) = Taken(most: 1, waiting: Cannot + (can ? 2 : 0), goes: i => i >= Cannot);
        Exception? failure = null;
        var thread = new Thread(() =>
        {
            try
            {
                limit.Leave();
            }
            catch (Exception e)
            {
                failure = e;
            }
        }, maxStackSize: 128 * 1024);
        thread.Start();
        thread.Join();
        Assert.Null(failure);
        Assert.Equal(can ? Cannot + 1 : Cannot, went.Count);
        Assert.Equal(can ? 0 : 1, limit.Free);
    }

    /// <summary>A slot for whoever sends by itself: at once where one is free, else when it comes, and never on the thread that left it, which is a worker's.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task ComesToOneThatSendsByItself()
    {
        CancellationToken token = TestContext.Current.CancellationToken;
        var limit = new ConnectionLimit(1);
        Assert.True(limit.EnterAsync(token).IsCompletedSuccessfully);
        async Task<int> ThreadBehindAsync()
        {
            await limit.EnterAsync(token).ConfigureAwait(false);
            return Environment.CurrentManagedThreadId;
        }

        Task<int> first = ThreadBehindAsync(), second = ThreadBehindAsync();
        Assert.False(first.IsCompleted || second.IsCompleted);
        int left = 0;
        var worker = new Thread(() =>
        {
            left = Environment.CurrentManagedThreadId;
            limit.Leave();
        });
        worker.Start();
        worker.Join();
        Assert.NotEqual(left, await first.WaitAsync(TimeSpan.FromSeconds(10), token));
        Assert.False(second.IsCompleted);
        limit.Leave();
        await second.WaitAsync(TimeSpan.FromSeconds(10), token);
        limit.Leave();
        Assert.Equal(1, limit.Free);
    }

    /// <summary>Its token ends the wait, with the token's own exception, and its place in the row; one that was cancelled before it came waits for nothing either, but takes a slot that is free: nothing was waited for.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task EndsItsWaitWithItsToken()
    {
        var limit = new ConnectionLimit(1);
        Assert.True(limit.TryEnter());
        using var gone = new CancellationTokenSource();
        Task wait = limit.EnterAsync(gone.Token), other = limit.EnterAsync(CancellationToken.None);
        gone.Cancel();
        OperationCanceledException e = await Assert.ThrowsAnyAsync<OperationCanceledException>(() => wait);
        Assert.Equal(gone.Token, e.CancellationToken);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => limit.EnterAsync(gone.Token));
        Assert.False(other.IsCompleted);
        limit.Leave();
        await other.WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken);
        Assert.Equal(0, limit.Free);
        limit.Leave();
        Assert.True(limit.EnterAsync(gone.Token).IsCompletedSuccessfully);
        limit.Leave();
        Assert.Equal(1, limit.Free);
    }

    /// <summary>
    /// Eight threads that come, wait, give up and go as they like: never more inside than there are slots, and all of them free at the end. (A count read and written with nothing around it loses one within a few hundred rounds.)
    /// </summary>
    /// <param name="most">The limit.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(1)]
    [InlineData(3)]
    public async Task CountsWhateverComesAtOnce(int most)
    {
        var limit = new ConnectionLimit(most);
        for (int i = 0; i < most; i++)
        {
            Assert.True(limit.TryEnter());                                  // (until somebody gave up, below: a pool that has one thread for them runs one to its end before the next, and then nobody ever waits)
        }

        int inside = 0, highest = 0, gaveUp = 0;
        async Task ComeAsync(int seed)
        {
            var random = new Random(seed);
            for (int i = 0; i < 4_000; i++)
            {
                using var token = new CancellationTokenSource();
                Task entered = random.Next(3) == 0 && limit.TryEnter() ? Task.CompletedTask : limit.EnterAsync(token.Token);
                if (random.Next(4) == 0)
                {
                    token.Cancel();
                }

                try
                {
                    await entered.ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    Interlocked.Increment(ref gaveUp);
                    continue;
                }

                int now = Interlocked.Increment(ref inside);
                for (int seen = Volatile.Read(ref highest); now > seen && Interlocked.CompareExchange(ref highest, now, seen) != seen; seen = Volatile.Read(ref highest))
                {
                }

                if (random.Next(8) == 0)
                {
                    await Task.Yield();
                }

                Interlocked.Decrement(ref inside);
                limit.Leave();
            }
        }

        Task all = Task.WhenAll(Enumerable.Range(0, 8).Select(seed => Task.Run(() => ComeAsync(seed))));
        Assert.True(SpinWait.SpinUntil(() => Volatile.Read(ref gaveUp) != 0, 60_000), "nobody gave up");
        for (int i = 0; i < most; i++)
        {
            limit.Leave();
        }

        await all.WaitAsync(TimeSpan.FromSeconds(60), TestContext.Current.CancellationToken);
        Assert.Equal((0, most), (inside, limit.Free));
        Assert.InRange(highest, 1, most);
    }
}
