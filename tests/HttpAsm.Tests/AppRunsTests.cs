using HttpAsm.AspNetCore.Kestrel.Internal;

namespace HttpAsm.Tests;

/// <summary>The end of an app's run, as an answer hears of it that keeps something until then: once, on the run's own thread, and only where somebody will say so.</summary>
public sealed class AppRunsTests
{
    /// <summary>Something that an app puts into a request's flow.</summary>
    private static readonly AsyncLocal<string?> s_ofTheApp = new();

    /// <summary>An answer that counts how often it heard of a run's end.</summary>
    private sealed class Answer : AppRuns.IKeeps
    {
        /// <summary>How often.</summary>
        public int Heard { get; private set; }

        /// <summary>The thread on which it did last; 0: it never did.</summary>
        public int On { get; private set; }

        /// <inheritdoc/>
        public void RunIsOver() => (Heard, On) = (Heard + 1, Environment.CurrentManagedThreadId);

        /// <inheritdoc/>
        public AppRuns.IKeeps? NextLookedAfter { get; set; }

        /// <summary>Nobody asks to be looked at here: <see cref="CaretakerTests"/> has those who do.</summary>
        /// <param name="look">The look's number.</param>
        /// <exception cref="InvalidOperationException">Always.</exception>
        public void LookAt(int look) => throw new InvalidOperationException("nobody asked for a look");
    }

    /// <summary>A flow as a request's begins in: that of a thread which has marked it, as a lane does.</summary>
    /// <returns>The flow.</returns>
    private static async Task<ExecutionContext> Marked() => await OwnThread.Run(static () =>
    {
        AppRuns.MarkThisThread();
        return ExecutionContext.Capture()!;
    });

    /// <summary>In a request's flow an answer hears of the end of the run, once; what it lets go of it does not hear of; and in nobody's flow it is told at once that it would not.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task ARunsEndIsHeardOfOnce()
    {
        ExecutionContext flow = await Marked();
        await OwnThread.Run(() =>
        {
            Answer one = new(), two = new();
            Assert.False(AppRuns.EndIsHeardOf(one));
            ExecutionContext.Run(flow, _ =>
            {
                Assert.True(AppRuns.EndIsHeardOf(one));
                Assert.True(AppRuns.EndIsHeardOf(one));
                Assert.False(AppRuns.EndIsHeardOf(two));        // (one at a time: the other's leaves at once)
                Assert.Equal(0, one.Heard);
            }, null);
            Assert.Equal((1, Environment.CurrentManagedThreadId, 0), (one.Heard, one.On, two.Heard));
            ExecutionContext.Run(flow, static _ => { }, null);
            Assert.Equal(1, one.Heard);
            ExecutionContext.Run(flow, _ =>
            {
                Assert.True(AppRuns.EndIsHeardOf(one));
                AppRuns.LetGo(two);
                Assert.False(AppRuns.EndIsHeardOf(two));        // (the place is the other's still)
                AppRuns.LetGo(one);
                Assert.True(AppRuns.EndIsHeardOf(two));
            }, null);
            Assert.Equal((1, 1), (one.Heard, two.Heard));
            Assert.False(AppRuns.EndIsHeardOf(one));
        });
    }

    /// <summary>A lane's thread has the mark in whatever it runs, and says itself where a run is over: what is kept there is kept with the lane, and nobody hears of a flow's end.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task ALaneKeepsItsOwn()
    {
        ExecutionContext nobodys = ExecutionContext.Capture()!;
        await OwnThread.Run(() =>
        {
            Lane lane = Lane.Open(null!, onWorker: false);      // (no request comes here that would ask for its dispatcher)
            Answer one = new(), two = new();
            ExecutionContext.Run(lane.Clean, _ =>
            {
                Assert.True(AppRuns.EndIsHeardOf(one));
                Assert.Same(one, lane.Kept);
                Assert.False(AppRuns.EndIsHeardOf(two));
                ExecutionContext.Run(nobodys, _ => Assert.True(AppRuns.EndIsHeardOf(one)), null);
            }, null);
            Assert.Equal(0, one.Heard);
            AppRuns.Over(ref lane.Kept);
            Assert.Equal((1, (AppRuns.IKeeps?)null), (one.Heard, lane.Kept));
            AppRuns.Over(ref lane.Kept);
            Assert.Equal(1, one.Heard);
            Assert.True(AppRuns.EndIsHeardOf(two));
            AppRuns.LetGo(one);
            Assert.Same(two, lane.Kept);
            AppRuns.LetGo(two);
            Assert.Null(lane.Kept);
        });
    }

    /// <summary>A run within a run, another request's or the same one's with something of the app's in its flow, is a part of it: the end comes once, behind both. One in nobody's flow ends it there: what was kept leaves sooner than it had to.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task ARunWithinARunIsAPartOfIt()
    {
        ExecutionContext flow = await Marked(), another = await Marked(), nobodys = ExecutionContext.Capture()!;
        ExecutionContext changed = null!;
        ExecutionContext.Run(flow, _ =>
        {
            s_ofTheApp.Value = "a tenant";
            changed = ExecutionContext.Capture()!;
        }, null);
        await OwnThread.Run(() =>
        {
            foreach (ExecutionContext within in new[] { another, changed })
            {
                var one = new Answer();
                ExecutionContext.Run(flow, _ =>
                {
                    Assert.True(AppRuns.EndIsHeardOf(one));
                    ExecutionContext.Run(within, _ => Assert.False(AppRuns.EndIsHeardOf(new Answer())), null);
                    Assert.Equal(0, one.Heard);
                }, null);
                Assert.Equal(1, one.Heard);
                ExecutionContext.Run(flow, _ =>
                {
                    ExecutionContext.Run(within, _ => Assert.True(AppRuns.EndIsHeardOf(one)), null);
                    Assert.Equal(1, one.Heard);
                }, null);
                Assert.Equal(2, one.Heard);
            }
            var other = new Answer();
            ExecutionContext.Run(flow, _ =>
            {
                Assert.True(AppRuns.EndIsHeardOf(other));
                ExecutionContext.Run(nobodys, _ =>
                {
                    Assert.Equal(1, other.Heard);
                    Assert.False(AppRuns.EndIsHeardOf(other));
                }, null);
                Assert.True(AppRuns.EndIsHeardOf(other));
            }, null);
            Assert.Equal(2, other.Heard);
        });
    }

    /// <summary>An app that goes on behind a wait is in its flow on every thread that it comes to, and each of them ends with the run: behind the pool's own turns as on a timer's thread, and where somebody ends a wait right in the middle of other work.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task EveryThreadThatGoesOnWithAnAppTellsItsEnd()
    {
        ExecutionContext flow = await Marked();
        Answer[] answers = [.. Enumerable.Range(0, 4).Select(static _ => new Answer())];
        var ends = new TaskCompletionSource();                  // (whoever ends it goes on with the app right there)
        Task app = null!;
        await OwnThread.Run(() => ExecutionContext.Run(flow, _ => app = App(), null));
        await OwnThread.Run(() =>
        {
            ends.SetResult();
            Assert.Equal((1, Environment.CurrentManagedThreadId), (answers[0].Heard, answers[0].On));
        });
        await app;
        // (The last of them is told as the app's last thread lets go of it, a moment behind the app's end.)
        Assert.True(SpinWait.SpinUntil(() => answers.All(static answer => answer.Heard == 1), 20_000), string.Join(" ", answers.Select(static answer => answer.Heard)));

        async Task App()
        {
            await ends.Task;                                    // (first: as the call that begins this returns, it waits for that)
            Assert.True(AppRuns.EndIsHeardOf(answers[0]));
            await Task.Yield();
            Assert.True(AppRuns.EndIsHeardOf(answers[1]));
            await Task.Delay(1);
            Assert.True(AppRuns.EndIsHeardOf(answers[2]));
            await Task.Delay(1).ConfigureAwait(false);
            Assert.True(AppRuns.EndIsHeardOf(answers[3]));
        }
    }
}
