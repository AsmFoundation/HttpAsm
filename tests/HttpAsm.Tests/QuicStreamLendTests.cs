// Licensed to the AsmFoundation under the Apache License, Version 2.0.

using System.Runtime.InteropServices;

namespace HttpAsm.Tests;

/// <summary>
/// The three calls M5's client asks of the QUIC core (C4a; quic_stream.asm, quic_conn.asm), over the I/O-free link:
/// httpasm_quic_stream_detach, which gives a lent buffer back before the peer acknowledged its octets by moving them to a copy;
/// httpasm_quic_streams_left, how many streams may open now, asked without telling the peer anything; and
/// httpasm_quic_idle_timeout, the timeout in force once both sides said theirs.
/// </summary>
public sealed unsafe class QuicStreamLendTests
{
    /// <summary>A buffer lent to a stream, in native memory so that nothing moves it: scribbled over when it comes back, so an
    /// octet read from it afterwards shows on the other side.</summary>
    private sealed class Lent : IDisposable
    {
        /// <summary>Its octets.</summary>
        public byte* Pointer { get; }

        /// <summary>Their count.</summary>
        public int Length { get; }

        /// <summary>Copies octets into a buffer of their own.</summary>
        /// <param name="octets">The octets.</param>
        public Lent(ReadOnlySpan<byte> octets)
        {
            Length = octets.Length;
            Pointer = (byte*)NativeMemory.Alloc((nuint)Math.Max(octets.Length, 1));
            octets.CopyTo(new Span<byte>(Pointer, Length));
        }

        /// <summary>The caller's again: every octet overwritten, as its next use would.</summary>
        public void Scribble() => new Span<byte>(Pointer, Length).Fill(0xEE);

        /// <summary>Frees it. Footgun: only once no stream reads it.</summary>
        public void Dispose() => NativeMemory.Free(Pointer);
    }

    /// <summary>A connected client and server, the server taking what comes at once.</summary>
    /// <param name="client">The client's configuration.</param>
    /// <param name="server">The server's.</param>
    /// <returns>The link.</returns>
    private static QuicLink Connected(QuicSide client, QuicSide server)
    {
        var link = new QuicLink(client, server) { ServerConsumes = true };
        link.Client.AutoConsume = true;
        QuicPaths.Drive(link);
        Assert.True(link.Client.State == QuicApi.StateConnected && link.Server!.State == QuicApi.StateConnected, link.Describe());
        return link;
    }

    /// <summary>httpasm_quic_stream_detach's count: what of a stream is written and not acknowledged.</summary>
    /// <param name="e">The connection.</param>
    /// <param name="stream">The stream.</param>
    /// <returns>The octets, or -1.</returns>
    private static long Unacknowledged(QuicEndpoint e, ulong stream) => Native.QuicStreamDetach(e.Connection, stream, null, 0);

    /// <summary>
    /// A stream detached from three lent buffers, part of the first acknowledged: the copy holds exactly what was not, in
    /// order; the buffers are the caller's at once - scribbled over - and the peer still receives every octet as it was
    /// written, what was lost before the detach included. The three writes had taken every segment the configuration gives
    /// (config.segments), so a fourth was refused; detached, they are one and more may be written. Asking with no copy, or
    /// with one an octet too small, changes nothing. A second detach gives the first copy back the same way.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-2.2-4#1")]
    public void GivesLentBuffersBackBeforeTheirAcknowledgment()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true);
        using QuicSide client = QuicPaths.Side(world, false, more: c => c->Segments = 3);
        using QuicLink link = Connected(client, server);
        QuicEndpoint c = link.Client;
        byte[] data = [.. Enumerable.Range(0, 60_000).Select(i => (byte)((i * 31) ^ (i >> 8)))];
        using var first = new Lent(data.AsSpan(0, 10_000));
        using var second = new Lent(data.AsSpan(10_000, 20_000));
        using var third = new Lent(data.AsSpan(30_000, 25_000));
        using var fourth = new Lent(data.AsSpan(55_000, 5_000));
        Assert.Equal(0, c.OpenStream());
        Assert.Equal(0, Unacknowledged(c, 0));
        Assert.Equal(0, c.WriteNative(0, first.Pointer, (nuint)first.Length));
        Assert.Equal(0, c.WriteNative(0, second.Pointer, (nuint)second.Length));
        Assert.Equal(0, c.WriteNative(0, third.Pointer, (nuint)third.Length));
        Assert.Equal(-1, c.WriteNative(0, fourth.Pointer, (nuint)fourth.Length, fin: true));
        Assert.Equal(55_000, Unacknowledged(c, 0));

        // the first two datagrams arrive and are acknowledged, the rest of the window is lost
        List<(byte[] Datagram, QuicPath Path)> window = c.SendAll(link.Now);
        Assert.True(window.Count > 4, link.Describe());
        foreach (((byte[] d, QuicPath p), int i) in window.Select((x, i) => (x, i)))
        {
            if (i < 2)
            {
                link.Cross(true, d, p);
            }
            else
            {
                QuicPaths.Lose(link, true, d, p);
            }
        }

        link.Now += link.Delay;
        foreach ((byte[] d, QuicPath p) in link.Server!.SendAll(link.Now))
        {
            link.Cross(false, d, p);
        }

        link.Now += link.Delay;
        long left = Unacknowledged(c, 0);
        Assert.InRange(left, 55_000 - 2 * QuicApi.MinDatagram, 55_000 - 1_000);
        using var copy = new Lent(new byte[left]);
        Assert.Equal(-1, Native.QuicStreamDetach(c.Connection, 0, copy.Pointer, (nuint)left - 1));
        Assert.True(new ReadOnlySpan<byte>(copy.Pointer, copy.Length).IndexOfAnyExcept((byte)0) < 0, "a refused detach wrote");
        Assert.Equal(-1, c.WriteNative(0, fourth.Pointer, (nuint)fourth.Length, fin: true));    // nothing changed
        Assert.Equal(left, Native.QuicStreamDetach(c.Connection, 0, copy.Pointer, (nuint)left));
        Assert.True(new ReadOnlySpan<byte>(copy.Pointer, copy.Length).SequenceEqual(data.AsSpan(55_000 - (int)left, (int)left)));
        first.Scribble();
        second.Scribble();
        third.Scribble();
        Assert.Equal(left, Unacknowledged(c, 0));
        Assert.Equal(0, c.WriteNative(0, fourth.Pointer, (nuint)fourth.Length, fin: true));     // one segment now: room for more
        using var again = new Lent(new byte[left + fourth.Length]);
        Assert.Equal(left + fourth.Length, Native.QuicStreamDetach(c.Connection, 0, again.Pointer, (nuint)again.Length));
        copy.Scribble();
        fourth.Scribble();
        QuicPaths.Drive(link, rounds: 400);
        (byte[] got, bool fin) = link.Server.Delivered(0);
        Assert.True(fin && got.AsSpan().SequenceEqual(data), $"{got.Length} of {data.Length}, fin {fin}");
        Assert.Equal(-1, Unacknowledged(c, 0));                     // all acknowledged, the stream done: no buffer is its own
    }

    /// <summary>
    /// What a detach refuses, each -1 with nothing changed: a stream never opened, the peer's unidirectional one (no sending
    /// side), one reset, any on a closed connection; and one whose octets are all acknowledged answers 0, its copy unused.
    /// </summary>
    [Fact]
    public void DetachesOnlyWhatASendingSideStillReads()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true);
        using QuicSide client = QuicPaths.Side(world, false);
        using QuicLink link = Connected(client, server);
        QuicEndpoint c = link.Client, s = link.Server!;
        byte* copy = stackalloc byte[2000];
        new Span<byte>(copy, 2000).Clear();
        Assert.Equal(-1, Native.QuicStreamDetach(c.Connection, 0, copy, 2000));
        Assert.Equal(3, s.OpenStream(unidirectional: true));
        Assert.Equal(0, s.Write(3, new byte[100]));
        Assert.Equal(0, c.OpenStream());
        Assert.Equal(0, c.Write(0, new byte[1000]));                // (no FIN: the side stays open)
        QuicPaths.Drive(link);
        Assert.Equal(-1, Native.QuicStreamDetach(c.Connection, 3, copy, 2000));
        Assert.Equal(0, Native.QuicStreamDetach(c.Connection, 0, copy, 2000));
        Assert.True(new ReadOnlySpan<byte>(copy, 2000).IndexOfAnyExcept((byte)0) < 0, "an acknowledged stream's copy was written");
        Assert.Equal(4, c.OpenStream());
        Assert.Equal(0, c.Write(4, new byte[1000]));
        Assert.Equal(0, c.ResetStream(4, 1));
        Assert.Equal(-1, Native.QuicStreamDetach(c.Connection, 4, copy, 2000));
        Assert.Equal(8, c.OpenStream());
        Assert.Equal(0, c.Write(8, new byte[1000]));
        Assert.Equal(1000, Unacknowledged(c, 8));
        Assert.Equal(0, c.Close(0, application: true));
        Assert.Equal(-1, Native.QuicStreamDetach(c.Connection, 8, copy, 2000));
    }

    /// <summary>
    /// Detached at random moments over a link that loses one datagram in seven, 60 patterns a case: a client writes a stream
    /// of 1 to 100,000 octets in lent buffers of random sizes, and now and then detaches it, every buffer it had lent
    /// scribbled over at once and the copy lent in their place. Whatever was in flight, acknowledged out of order or lost,
    /// the server receives the stream as it was written, whole.
    /// </summary>
    /// <param name="first">The first seed.</param>
    [Theory]
    [InlineData(0)]
    [InlineData(60)]
    [InlineData(120)]
    public void DeliversWhatWasWrittenWheneverItIsDetached(int first)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true);
        using QuicSide client = QuicPaths.Side(world, false, more: c => c->Segments = 4);
        for (int seed = first; seed < first + 60; seed++)
        {
            var random = new Random(seed);
            using QuicLink link = Connected(client, server);
            QuicEndpoint c = link.Client;
            byte[] data = new byte[random.Next(1, 100_000)];
            random.NextBytes(data);
            Assert.Equal(0, c.OpenStream());
            var lent = new List<Lent>();
            int written = 0, detached = 0;
            bool Deliver(bool fromClient, byte[] d, QuicPath p) => random.Next(7) != 0;
            for (int round = 0; round < 3000 && !link.Server!.Delivered(0).Fin; round++)
            {
                if (written < data.Length && random.Next(3) == 0)
                {
                    var buffer = new Lent(data.AsSpan(written, Math.Min(random.Next(1, 30_000), data.Length - written)));
                    bool last = written + buffer.Length == data.Length;
                    if (c.WriteNative(0, buffer.Pointer, (nuint)buffer.Length, last) == 0)
                    {
                        written += buffer.Length;
                        lent.Add(buffer);
                    }
                    else
                    {
                        buffer.Dispose();                           // (every segment in use: an acknowledgment or a detach frees them)
                    }
                }

                long left = random.Next(4) == 0 ? Unacknowledged(c, 0) : 0;
                if (left > 0)
                {
                    var copy = new Lent(new byte[left]);
                    Assert.Equal(left, Native.QuicStreamDetach(c.Connection, 0, copy.Pointer, (nuint)left));
                    foreach (Lent buffer in lent)
                    {
                        buffer.Scribble();
                        buffer.Dispose();
                    }

                    lent.Clear();
                    lent.Add(copy);
                    detached++;
                }

                QuicPaths.Drive(link, rounds: 1, deliver: Deliver);
            }

            (byte[] got, bool fin) = link.Server!.Delivered(0);
            Assert.True(fin && got.AsSpan().SequenceEqual(data),
                $"seed {seed}: {got.Length} of {data.Length}, fin {fin}, first difference at {got.AsSpan().CommonPrefixLength(data)}, {detached} detached");
            lent.ForEach(b => b.Dispose());
        }
    }

    /// <summary>
    /// How many streams may open: none before a client knows the server's limits; then the smaller of the peer's limit's rest
    /// and the slots left of config.streams, which both kinds share; one more once a stream is done on both sides and the
    /// peer raised its limit; none once closing. Asking at the limit tells the peer nothing, where an open refused there owes
    /// it a STREAMS_BLOCKED (RFC 9000 4.6).
    /// </summary>
    [Fact]
    public void CountsTheStreamsThatMayOpen()
    {
        Platform.RequireLinuxX64();
        const uint blocked = 0x10 | 0x20;                           // conn.inc's CO_BLOCKED_BIDI and CO_BLOCKED_UNI
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true, more: c =>
        {
            c->Params.InitialMaxStreamsBidi = 3;
            c->Params.InitialMaxStreamsUni = 2;
        });
        using QuicSide client = QuicPaths.Side(world, false);
        static (ulong Bidi, ulong Uni) Left(QuicEndpoint e) => (Native.QuicStreamsLeft(e.Connection, 0), Native.QuicStreamsLeft(e.Connection, 1));
        using (var link = new QuicLink(client, server) { ServerConsumes = true })
        {
            QuicEndpoint c = link.Client;
            c.AutoConsume = true;
            Assert.Equal((0UL, 0UL), Left(c));
            QuicPaths.Drive(link);
            Assert.Equal((3UL, 2UL), Left(c));
            Assert.Equal(0, c.OpenStream());
            Assert.Equal((2UL, 2UL), Left(c));
            Assert.Equal(2, c.OpenStream(unidirectional: true));
            Assert.Equal((2UL, 1UL), Left(c));
            Assert.Equal(4, c.OpenStream());
            Assert.Equal(8, c.OpenStream());
            Assert.Equal((0UL, 1UL), Left(c));
            Assert.Equal(0u, QuicLoss.ConnOwed(c) & blocked);
            Assert.Equal(-1, c.OpenStream());
            Assert.NotEqual(0u, QuicLoss.ConnOwed(c) & blocked);
            Assert.Equal(0, c.Write(0, new byte[10], fin: true));
            Assert.Equal(0, c.Write(4, new byte[10]));              // (a server learns of a stream from what comes on it, and
            Assert.Equal(0, c.Write(8, new byte[10]));              // gives credit once half its slots or fewer are left)
            QuicPaths.Drive(link);
            Assert.Equal((0UL, 1UL), Left(c));
            Assert.Equal(0, link.Server!.Write(0, new byte[10], fin: true));
            QuicPaths.Drive(link);
            Assert.Equal((1UL, 1UL), Left(c));                      // the server's MAX_STREAMS
            Assert.Equal(12, c.OpenStream());
            Assert.Equal((0UL, 1UL), Left(c));
            Assert.Equal(0, c.Close(0, application: true));
            Assert.Equal((0UL, 0UL), Left(c));
        }

        // two slots of our own for both kinds, under limits of three and two
        using QuicSide narrow = QuicPaths.Side(world, false, more: c => c->Streams = 2);
        using QuicLink small = Connected(narrow, server);
        Assert.Equal((2UL, 2UL), Left(small.Client));
        Assert.Equal(0, small.Client.OpenStream());
        Assert.Equal((1UL, 1UL), Left(small.Client));
        Assert.Equal(2, small.Client.OpenStream(unidirectional: true));
        Assert.Equal((0UL, 0UL), Left(small.Client));
        Assert.Equal(0, small.Client.Write(2, new byte[10], fin: true));
        QuicPaths.Drive(small);
        Assert.Equal((1UL, 1UL), Left(small.Client));               // its slot free again once all of it was acknowledged
    }

    /// <summary>
    /// The idle timeout in force (RFC 9000 10.1): a client's own until the server's parameters came, then the smaller of the
    /// two; the one there is when the other side has none; none when neither has.
    /// </summary>
    /// <param name="ours">The client's max_idle_timeout, milliseconds (0: none).</param>
    /// <param name="theirs">The server's.</param>
    [Theory]
    [InlineData(30_000UL, 5_000UL)]
    [InlineData(5_000UL, 30_000UL)]
    [InlineData(0UL, 7_000UL)]
    [InlineData(7_000UL, 0UL)]
    [InlineData(0UL, 0UL)]
    public void SaysTheIdleTimeoutInForce(ulong ours, ulong theirs)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true, more: c => c->Params.MaxIdleTimeout = theirs);
        using QuicSide client = QuicPaths.Side(world, false, more: c => c->Params.MaxIdleTimeout = ours);
        using var link = new QuicLink(client, server);
        Assert.Equal(ours * 1000, Native.QuicIdleTimeout(link.Client.Connection));
        QuicPaths.Drive(link);
        Assert.Equal(QuicApi.StateConnected, link.Client.State);
        ulong both = ours == 0 ? theirs : theirs == 0 ? ours : Math.Min(ours, theirs);
        Assert.Equal((both * 1000, both * 1000),
            (Native.QuicIdleTimeout(link.Client.Connection), Native.QuicIdleTimeout(link.Server!.Connection)));
    }
}
