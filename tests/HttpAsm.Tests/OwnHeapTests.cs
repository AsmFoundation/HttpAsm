using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Xunit.Sdk;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) The measures that the tests of what stays behind go by (<see cref="OwnHeap"/>, <see cref="HeapRounds"/>, <see cref="ManagedHeap"/>): what they count, what they leave out, and that a judge who goes by them can say no. In the serial collection, as whoever uses them.
/// </summary>
[Collection(nameof(SerialCollection))]
public sealed unsafe class OwnHeapTests
{
    /// <summary>Makes a look at single octets again until it finds them right, five times at the most: something that an earlier test left to the garbage collector may go back in its midst.</summary>
    /// <param name="look">The look, the same each time.</param>
    private static void Soon(Action look)
    {
        for (int time = 1; ; time++)
        {
            try
            {
                look();
                return;
            }
            catch (XunitException) when (time < 5)
            {
                GC.Collect();
                GC.WaitForPendingFinalizers();
            }
        }
    }

    /// <summary>What the handler takes memory by, each function that there is for it: a block counts with its room from its making on, a larger one in its place with the difference, and nothing is left of it once it is freed.</summary>
    [Fact]
    public void CountsWhatDotNetsCodeTakes()
    {
        Platform.RequireLinuxX64();
        using var heap = new OwnHeap();
        Soon(() =>
        {
            long before = heap.InUse;
            void* block = NativeMemory.Alloc(1000);
            Assert.InRange(heap.InUse - before, 1000, 1023);                                    // (malloc's blocks have sizes 16 octets apart)
            block = NativeMemory.Realloc(block, 100_000);
            Assert.InRange(heap.InUse - before, 100_000, 100_023);
            block = NativeMemory.Realloc(block, 200);
            Assert.InRange(heap.InUse - before, 200, 223);
            void* zeros = NativeMemory.AllocZeroed(10, 100);
            Assert.InRange(heap.InUse - before, 1200, 1246);
            void* aligned = NativeMemory.AlignedAlloc(4096, 256);
            Assert.InRange(heap.InUse - before, 5296, 5296 + 46 + 256);
            nint task = Marshal.AllocCoTaskMem(500);
            Assert.InRange(heap.InUse - before, 5796, 5796 + 69 + 256);
            NativeMemory.Free(block);
            NativeMemory.Free(zeros);
            NativeMemory.AlignedFree(aligned);
            Marshal.FreeCoTaskMem(task);
            NativeMemory.Free(null);
            Assert.Equal(0, heap.InUse - before);
        });
    }

    /// <summary>What the library takes for its objects, on the caller's thread and on its workers', and that all of it goes with them.</summary>
    [Fact]
    public void CountsWhatTheLibraryTakes()
    {
        Platform.RequireLinuxX64();
        using var heap = new OwnHeap();
        Soon(() =>
        {
            long before = heap.InUse;
            nint cookies = Native.CookiesCreate(null, null), upstream = TestProxy.Upstream(ScriptedUpstream.ClosedPort());
            Assert.NotEqual(0, cookies);
            Assert.InRange(heap.InUse - before, 1000, 10_000_000);
            Native.CookiesDestroy(cookies);
            Native.UpstreamDestroy(upstream);
            Assert.Equal(0, heap.InUse - before);
        });
        Soon(() =>
        {
            long before = heap.InUse;
            using (var server = new TestServer(exchange => exchange.Respond(200, "ok"), workers: 2))
            using (var client = new RawConnection(server.Port))
            {
                client.Send("GET / HTTP/1.1\r\nHost: a\r\n\r\n");
                Assert.Equal(200, client.ReadResponse().Status);
                Assert.InRange(heap.InUse - before, 10_000, 100_000_000);
            }

            Assert.Equal(0, heap.InUse - before);
        });
    }

    /// <summary>What everybody else takes from the same heap is not in it: here OpenSSL, for two hundred contexts of a hash.</summary>
    [Fact]
    public void LeavesOutWhatOthersTake()
    {
        Platform.RequireLinuxX64();
        using var heap = new OwnHeap();
        Soon(() =>
        {
            long before = heap.InUse;
            IncrementalHash[] hashes = [.. Enumerable.Range(0, 200).Select(_ => IncrementalHash.CreateHash(HashAlgorithmName.SHA256))];
            Assert.Equal(0, heap.InUse - before);
            Array.ForEach(hashes, hash => hash.Dispose());
            Assert.Equal(0, heap.InUse - before);
        });
    }

    /// <summary>(<see cref="ManagedHeap"/>) The arrays that .NET's shared pool keeps are no part of what a test left behind; one that somebody holds is, whether it came from the pool or not.</summary>
    [Fact]
    public void LeavesOutWhatTheSharedPoolKeeps()
    {
        const int Many = 6, Octets = 1 << 20;
        // (in a method of its own, so that nobody holds an array on behind it)
        [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.NoInlining)]
        static void Fill()
        {
            byte[][] rented = [.. Enumerable.Range(0, Many).Select(_ => System.Buffers.ArrayPool<byte>.Shared.Rent(Octets))];
            Array.ForEach(rented, array => System.Buffers.ArrayPool<byte>.Shared.Return(array));
        }

        Soon(() =>
        {
            long before = ManagedHeap.InUse();
            Fill();
            long after = ManagedHeap.InUse(), whole = GC.GetTotalMemory(true);
            Assert.InRange(after - before, -200_000, 200_000);
            Assert.InRange(whole - after, Octets - 200_000, long.MaxValue);     // (the pool has them all and what it had before; on a machine short of memory it lets some of them go at each collection, and five of six were left once)
            byte[] held = System.Buffers.ArrayPool<byte>.Shared.Rent(Octets), other = new byte[Octets];
            Assert.InRange(ManagedHeap.InUse() - before, (2 * Octets) - 200_000, (2 * Octets) + 200_000);
            GC.KeepAlive(held);
            GC.KeepAlive(other);
        });
    }

    /// <summary>One counts at a time, for there is one count; its end leads every call back, so that nothing is counted any more, and the next one can begin.</summary>
    [Fact]
    public void EndsWithItsObject()
    {
        Platform.RequireLinuxX64();
        var heap = new OwnHeap();
        void* block;
        long then;
        using (heap)
        {
            Assert.Throws<InvalidOperationException>(() => new OwnHeap());
            Soon(() =>
            {
                long before = heap.InUse;
                NativeMemory.Free(NativeMemory.Alloc(1000));
                Assert.Equal(before, heap.InUse);
                void* held = NativeMemory.Alloc(1000);
                long with = heap.InUse;
                NativeMemory.Free(held);
                Assert.InRange(with - before, 1000, 1023);                                      // (the one that was refused took nothing from it)
            });
        }

        then = heap.InUse;
        block = NativeMemory.Alloc(1000);
        Assert.Equal(then, heap.InUse);
        using (var next = new OwnHeap())
        {
            long before = next.InUse;
            NativeMemory.Free(block);
            Assert.InRange(before - next.InUse, 1000, 1023);                                    // (from before: it counts below nothing)
        }
    }

    /// <summary>A judge that goes by it says no where every round leaves one thing, the smallest block there is of .NET's code or a cookie store of the library's, and says yes to rounds that leave nothing.</summary>
    /// <param name="library">Whether the library took what stays, else .NET's code.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void ItsJudgeCanSayNo(bool library)
    {
        Platform.RequireLinuxX64();
        var left = new List<nint>();
        nint Take() => library ? Native.CookiesCreate(null, null) : (nint)NativeMemory.Alloc(1);
        void Free(nint block)
        {
            if (library)
            {
                Native.CookiesDestroy(block);
            }
            else
            {
                NativeMemory.Free((void*)block);
            }
        }

        try
        {
            HeapRounds.AssertNoGrowth(16, () => Free(Take()));
            var refused = Assert.ThrowsAny<XunitException>(() => HeapRounds.AssertNoGrowth(16, () => left.Add(Take())));
            Assert.Contains("grew with every round", refused.Message, StringComparison.Ordinal);
        }
        finally
        {
            left.ForEach(Free);
        }
    }
}
