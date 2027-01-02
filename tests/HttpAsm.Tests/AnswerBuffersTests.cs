using HttpAsm.AspNetCore.Kestrel.Internal;

namespace HttpAsm.Tests;

/// <summary>
/// The memory of the ASP.NET Core server's larger answers by itself (<see cref="AnswerBuffers"/>), the tests standing in for the library: which buffer who asks gets, when one that the library had is
/// somebody's again, and when one that nobody needs goes.
/// </summary>
/// <remarks>What a server does with it is <see cref="AspNetCoreLentTests"/>' matter. Here nothing waits for a timer, and a buffer is over at the very moment that a test says so.</remarks>
public sealed unsafe class AnswerBuffersTests
{
    /// <summary>The longest body that a buffer of the first size has room for: a page less the octets behind it.</summary>
    private const int FirstRoom = 4096 - AnswerBuffer.Behind;

    /// <summary>A body gets the smallest size that has room for it, and nothing that is too small: about every bound where the next size begins.</summary>
    [Fact]
    public void ABodyGetsTheSmallestSizeThatHasRoom()
    {
        for (int size = 0; size < AnswerBuffers.Sizes; size++)
        {
            int room = (4096 << size) - AnswerBuffer.Behind;
            Assert.Equal((size, size, size + 1), (AnswerBuffers.SizeOf(room - 1), AnswerBuffers.SizeOf(room), AnswerBuffers.SizeOf(room + 1)));
        }
        Assert.Equal((0, 0, AnswerBuffers.Sizes), (AnswerBuffers.SizeOf(0), AnswerBuffers.SizeOf(1), AnswerBuffers.SizeOf(int.MaxValue)));
        var buffers = new AnswerBuffers(new Looks());
        foreach (int octets in (int[])[1, FirstRoom, FirstRoom + 1, 8184, 8185, 1_000_000])
        {
            AnswerBuffer buffer = buffers.Rent(octets);
            Assert.InRange(octets, 1, buffer.Room);
            Assert.Equal((4096 << AnswerBuffers.SizeOf(octets), buffer.Octets.Length - AnswerBuffer.Behind), (buffer.Octets.Length, buffer.Room));
            // Its memory is where the library is told that it is, and the number behind the body is not a part of it.
            fixed (byte* first = buffer.Octets)
                Assert.True(first == buffer.First && buffer.Over == (uint*)(first + buffer.Room), "the buffer is not where it says that it is");
        }
    }

    /// <summary>A body that is larger than the last size gets memory made to measure, and that is used once: nobody gets it again, and nothing of it lies here for the timer.</summary>
    /// <remarks>The array has a gibibyte. The kernel gives the process none of its pages but those that somebody writes to: the last one, here.</remarks>
    [Fact]
    public void WhatIsLargerThanAnySizeIsUsedOnce()
    {
        const int octets = (1 << 30) - AnswerBuffer.Behind + 1;                 // (one more than the last size has room for)
        var buffers = new AnswerBuffers(new Looks());
        AnswerBuffer buffer = buffers.Rent(octets);
        Assert.Equal(AnswerBuffers.Sizes, buffer.Size);
        Assert.InRange(buffer.Room, octets, octets + 7);
        Assert.Equal((0, buffer.Octets.Length - AnswerBuffer.Behind), (buffer.Octets.Length % 8, buffer.Room));
        *buffer.Over = 1;
        buffers.Return(buffer);
        Assert.False(buffers.Look(), "nothing is out and nothing lies here, and the timer goes on");
    }

    /// <summary>What came back is given out again, the last one first, which is in the processor's caches if any is; and to nobody who needs a larger one, or a smaller.</summary>
    [Fact]
    public void WhatCameBackLastIsGivenOutFirst()
    {
        var looks = new Looks();
        var buffers = new AnswerBuffers(looks);
        AnswerBuffer one = buffers.Rent(1), two = buffers.Rent(1), larger = buffers.Rent(FirstRoom + 1);
        Assert.NotSame(one, two);
        Assert.Equal(0, looks.Asked);
        buffers.Return(one);
        buffers.Return(larger);
        buffers.Return(two);
        Assert.Equal(3, looks.Asked);           // (or what lies there would do so for good)
        Assert.Same(larger, buffers.Rent(FirstRoom + 1));
        Assert.Same(two, buffers.Rent(1));
        Assert.Same(one, buffers.Rent(FirstRoom));
        Assert.NotSame(one, buffers.Rent(1));
        Assert.Equal(0, buffers.Out);
    }

    /// <summary>A lent buffer is nobody's until the library is done with it, and then the next one's who asks.</summary>
    [Fact]
    public void ALentBufferIsNobodysUntilItIsOver()
    {
        var looks = new Looks();
        var buffers = new AnswerBuffers(looks);
        AnswerBuffer lent = Lend(buffers);
        Assert.Equal((1, 1), (buffers.Out, looks.Asked));
        AnswerBuffer other = buffers.Rent(1);
        Assert.NotSame(lent, other);
        Assert.True(buffers.Look(), "one is out, and the timer has nothing to look for");
        Assert.Equal(1, buffers.Out);
        *lent.Over = 1;
        Assert.Same(lent, buffers.Rent(1));
        Assert.Equal(0, buffers.Out);
    }

    /// <summary>
    /// Who asks takes back what has been out longest, and looks no further than to the first that is still read behind it: that one is over the next time, most likely. The timer looks at all of them.
    /// </summary>
    [Fact]
    public void WhoAsksLooksAtWhatHasBeenOutLongest()
    {
        var buffers = new AnswerBuffers(new Looks());
        AnswerBuffer[] lent = [.. Enumerable.Range(0, 6).Select(_ => Lend(buffers))];
        *lent[0].Over = 1;
        *lent[1].Over = 1;
        *lent[3].Over = 1;                      // (behind one that is read still)
        Assert.Same(lent[1], buffers.Rent(1));
        Assert.Equal(4, buffers.Out);           // (it stopped at the third)
        Assert.Same(lent[3], buffers.Rent(1));  // (which this one found read still, and so looked at the fourth)
        Assert.Equal(3, buffers.Out);
        Assert.Same(lent[0], buffers.Rent(1));
        *lent[2].Over = *lent[4].Over = 1;      // (they are out in this order: the fifth, the sixth, the third)
        Assert.True(buffers.Look(), "one is out, and the timer has nothing to look for");
        Assert.Equal(1, buffers.Out);           // (the timer looked behind it)
        *lent[5].Over = 1;
        Assert.True(buffers.Look(), "three lie here, and the timer has nothing to look for");
        Assert.Equal(0, buffers.Out);
    }

    /// <summary>Clients that read slowly do not keep the others' buffers from going round: who asks looks at a few of those that are out, and at others the next time.</summary>
    [Fact]
    public void SlowClientsDoNotStandInTheWay()
    {
        var buffers = new AnswerBuffers(new Looks());
        for (int i = 0; i < 40; i++)
            Lend(buffers);                      // (these are read for as long as the test lasts)
        AnswerBuffer over = Lend(buffers);
        *over.Over = 1;
        int asked = 1;
        while (!ReferenceEquals(buffers.Rent(1), over))
            asked++;
        Assert.InRange(asked, 1, 40 / AnswerBuffers.Few + 1);
        Assert.Equal(40, buffers.Out);
    }

    /// <summary>One in which the app may still write is nobody's again: when the library is done with it, it is let go of.</summary>
    [Fact]
    public void WhatTheAppMayStillWriteToIsNobodysAgain()
    {
        var buffers = new AnswerBuffers(new Looks());
        AnswerBuffer lent = Lend(buffers, again: false);
        *lent.Over = 1;
        Assert.NotSame(lent, buffers.Rent(1));
        Assert.Equal(0, buffers.Out);
        Assert.False(buffers.Look(), "nothing is out and nothing lies here, and the timer goes on");
    }

    /// <summary>
    /// What nobody needs goes back to the collector, and what is needed now and then stays: of five that lie here some are taken and brought back all the time, and just the others go.
    /// </summary>
    /// <param name="needed">How many are taken at a time.</param>
    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(4)]
    public void WhatNobodyNeedsGoes(int needed)
    {
        var buffers = new AnswerBuffers(new Looks());
        AnswerBuffer[] five = [.. Enumerable.Range(0, 5).Select(_ => buffers.Rent(1))];
        Array.ForEach(five, buffers.Return);
        for (int look = 0; look < 3 * AnswerBuffers.Patience; look++)
        {
            Assert.True(buffers.Look(), $"at look {look} nothing was left");
            AnswerBuffer[] taken = [.. Enumerable.Range(0, needed).Select(_ => buffers.Rent(1))];
            Assert.True(taken.All(five.Contains), $"at look {look} fewer than {needed} were left");
            Array.ForEach(taken, buffers.Return);
        }
        AnswerBuffer[] left = [.. Enumerable.Range(0, five.Length).Select(_ => buffers.Rent(1))];
        Assert.Equal(needed, left.Count(five.Contains));
    }

    /// <summary>
    /// What lies here unused waits for the load's next wave: it goes behind ten of the timer's looks at the soonest and twenty at the latest, whenever it came. With nobody left who asks everything goes, and the timer has nothing more to do.
    /// </summary>
    /// <remarks>Several waves: what was thinned out once must not go faster from then on.</remarks>
    [Fact]
    public void WhatLiesHereWaitsForTheNextWave()
    {
        var buffers = new AnswerBuffers(new Looks());
        for (int wave = 0; wave < AnswerBuffers.Patience; wave += 3)
        {
            for (int before = 0; before < wave; before++)
                Assert.False(buffers.Look(), "nothing is out and nothing lies here, and the timer goes on");
            AnswerBuffer[] two = [buffers.Rent(1), buffers.Rent(1)];
            Array.ForEach(two, buffers.Return);
            int looks = 1;
            while (buffers.Look())
                looks++;
            Assert.InRange(looks, AnswerBuffers.Patience, 2 * AnswerBuffers.Patience);
            Assert.DoesNotContain(buffers.Rent(1), two);
        }
    }

    /// <summary>What is said of the last answer's length is what the next one is likely to need: nothing where it was short, and no more than so much where it was long.</summary>
    [Fact]
    public void TheLastAnswersLengthIsTold()
    {
        var buffers = new AnswerBuffers(new Looks());
        Assert.Equal(0, buffers.Usual);
        foreach ((int length, int usual) in ((int, int)[])[(AnswerBuffers.Least, AnswerBuffers.Least), (AnswerBuffers.Least - 1, 0), (20_000, 20_000), (0, 0), (65_528, 65_528), (int.MaxValue, 65_528)])
        {
            buffers.WasOf(length);
            Assert.Equal(usual, buffers.Usual);
        }
    }

    /// <summary>Lends a buffer to nobody, as <see cref="AnswerBuffers.Respond"/> lends one to the library.</summary>
    /// <param name="buffers">Whose.</param>
    /// <param name="again">Whether somebody else may have it behind that.</param>
    /// <returns>The buffer, which is over once its number is 1.</returns>
    private static AnswerBuffer Lend(AnswerBuffers buffers, bool again = true)
    {
        var buffer = new AnswerBuffer(4096, 0) { Again = again };
        *buffer.Over = 0;
        buffers.IsOut(buffer);
        return buffer;
    }

    /// <summary>A dispatcher that has no server, and counts how often it is asked to have somebody look.</summary>
    private sealed class Looks : Dispatcher
    {
        /// <summary>How often it was.</summary>
        public int Asked { get; private set; }

        /// <inheritdoc/>
        public override long InFlight => 0;

        /// <inheritdoc/>
        public override NativeDelivery Delivery => NativeDelivery.Handler;

        /// <inheritdoc/>
        public override int RefusalStatus => 503;

        /// <inheritdoc/>
        public override ushort RefusalRetryAfterSeconds => 0;

        /// <inheritdoc/>
        public override int LentBuffers => 0;

        /// <inheritdoc/>
        public override int WordsOut => 0;

        /// <inheritdoc/>
        public override void LookLater() => Asked++;

        /// <inheritdoc/>
        /// <exception cref="NotSupportedException">Always: it has no server.</exception>
        public override void OnRequest(nint exchange) => throw new NotSupportedException();

        /// <inheritdoc/>
        /// <exception cref="NotSupportedException">Always: it has no server.</exception>
        public override void OnEvent(nint word) => throw new NotSupportedException();

        /// <inheritdoc/>
        /// <exception cref="NotSupportedException">Always: it has no server.</exception>
        public override void StartTakers(nint server) => throw new NotSupportedException();

        /// <inheritdoc/>
        public override bool JoinTakers(TimeSpan timeout) => true;

        /// <inheritdoc/>
        public override void ServerIsGone()
        {
        }
    }
}
