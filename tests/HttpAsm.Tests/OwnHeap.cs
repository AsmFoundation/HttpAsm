using System.Runtime.InteropServices;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) The octets of the C library's heap that libhttpasm.so and <see cref="HttpAsm.Net.Http.HttpAsmHandler"/> hold, counted at their own calls: while one of these lives, whatever they ask of malloc and its kin, and give back, goes through here. For a test
/// that judges what its work leaves behind, to the octet.
/// </summary>
/// <remarks>
/// <para>
/// Until 2026-12-27 these tests read the whole process's heap (glibc's mallinfo2), which is no measure for a small leak. .NET keeps its records there of every method that it compiles anew, and on a slow machine it does so for as long as a test takes. And glibc counts as in use
/// what a thread freed and keeps for its next need: rounds of 150 connections in which nothing was compiled and no block stayed grew by up to 9,000 octets in the middle, and by nothing with those caches switched off (GLIBC_TUNABLES=glibc.malloc.tcache_count=0). A run of CI's
/// saw 101 and 103 octets a connection that way, where the smallest leak that was looked for has 160.
/// </para>
/// <para>
/// How: a shared object calls the C library through a table of addresses that the loader filled, a word for each function. Those words lead to the counters below while this lives: the library's, and those of .NET's libSystem.Native.so, which
/// <see cref="NativeMemory"/> and <see cref="Marshal"/> go through. So what the test itself takes by those two counts as well. .NET's runtime, OpenSSL and whatever else the process has loaded do not.
/// </para>
/// <para>
/// Footguns. A block from before that is freed meanwhile counts below nothing: only the difference between two readings says something. The counters are .NET code, so each thread of the library's becomes known to the runtime and waits for its collections: nothing that is
/// timed belongs beside them. And the leak tracker (tests/native/leaks.c) knows the library's blocks by who called and sees none of these, so no test of Heap=checked may use them. For the serial collection (<see cref="SerialCollection"/>) alone.
/// </para>
/// </remarks>
internal sealed unsafe class OwnHeap : IDisposable
{
    /// <summary>Whose calls are counted.</summary>
    private static readonly string[] Whose = ["libhttpasm.so", "libSystem.Native.so"];

    /// <summary>The C library's own functions, or those of an allocator that was loaded in front of it (LD_PRELOAD), as everybody else in the process has them.</summary>
    private static readonly delegate* unmanaged<nuint, void*> RealMalloc = (delegate* unmanaged<nuint, void*>)Export("malloc");

    /// <inheritdoc cref="RealMalloc"/>
    private static readonly delegate* unmanaged<nuint, nuint, void*> RealCalloc = (delegate* unmanaged<nuint, nuint, void*>)Export("calloc"), RealAlignedAlloc = (delegate* unmanaged<nuint, nuint, void*>)Export("aligned_alloc");

    /// <inheritdoc cref="RealMalloc"/>
    private static readonly delegate* unmanaged<void*, nuint, void*> RealRealloc = (delegate* unmanaged<void*, nuint, void*>)Export("realloc");

    /// <inheritdoc cref="RealMalloc"/>
    private static readonly delegate* unmanaged<void**, nuint, nuint, int> RealPosixMemalign = (delegate* unmanaged<void**, nuint, nuint, int>)Export("posix_memalign");

    /// <inheritdoc cref="RealMalloc"/>
    private static readonly delegate* unmanaged<byte*, void*> RealStrdup = (delegate* unmanaged<byte*, void*>)Export("strdup");

    /// <inheritdoc cref="RealMalloc"/>
    private static readonly delegate* unmanaged<void*, void> RealFree = (delegate* unmanaged<void*, void>)Export("free");

    /// <summary>malloc_usable_size: the octets a block really has, the same from its making to its end, so that nobody has to remember what was asked for; 0 for null.</summary>
    private static readonly delegate* unmanaged<void*, nuint> UsableSize = (delegate* unmanaged<void*, nuint>)Export("malloc_usable_size");

    /// <summary>The octets taken less those given back, by everybody who is counted, since the process began.</summary>
    private static long inUse;

    /// <summary>1 while one of these lives: there is one table a library, and one count.</summary>
    private static int lives;

    /// <summary>The words that lead here, each with what it held.</summary>
    private readonly List<(nint Word, nint Was)> led = [];

    /// <summary>Begins to count.</summary>
    /// <exception cref="InvalidOperationException">Another one lives; or a library is not loaded, or does not call malloc and free through its table, and nothing would be counted.</exception>
    public OwnHeap()
    {
        if (Interlocked.Exchange(ref lives, 1) != 0)
        {
            throw new InvalidOperationException("the heap is counted already");
        }

        try
        {
            var counters = new Dictionary<string, nint>
            {
                ["malloc"] = (nint)(delegate* unmanaged<nuint, void*>)&Malloc,
                ["calloc"] = (nint)(delegate* unmanaged<nuint, nuint, void*>)&Calloc,
                ["realloc"] = (nint)(delegate* unmanaged<void*, nuint, void*>)&Realloc,
                ["aligned_alloc"] = (nint)(delegate* unmanaged<nuint, nuint, void*>)&AlignedAlloc,
                ["posix_memalign"] = (nint)(delegate* unmanaged<void**, nuint, nuint, int>)&PosixMemalign,
                ["strdup"] = (nint)(delegate* unmanaged<byte*, void*>)&Strdup,
                ["free"] = (nint)(delegate* unmanaged<void*, void>)&Free,
            };
            CallEach(counters);
            _ = NativeLibrary.Load("httpasm", typeof(Native).Assembly, null);       // (a test that begins with this has called nothing of the library's yet)
            foreach (string whose in Whose)
            {
                Lead(whose, counters);
            }
        }
        catch
        {
            Dispose();
            throw;
        }
    }

    /// <summary>The octets that the counted ones hold of the heap: what they took less what they gave back, each block with the room it really has. Footgun: only the difference between two readings says something (what was there before this began is not in it).</summary>
    public long InUse => Volatile.Read(ref inUse);

    /// <summary>Leads every call back to where it went before. A call that is on its way through here ends as it should.</summary>
    public void Dispose()
    {
        foreach ((nint word, nint was) in led)
        {
            Volatile.Write(ref *(nint*)word, was);
        }

        led.Clear();
        Volatile.Write(ref lives, 0);
    }

    /// <summary>What the process calls by a name.</summary>
    /// <param name="name">The function.</param>
    /// <returns>Its address.</returns>
    /// <exception cref="EntryPointNotFoundException">Nothing that is loaded has it.</exception>
    private static nint Export(string name) => NativeLibrary.GetExport(NativeLibrary.GetMainProgramHandle(), name);

    /// <summary>Calls each counter once. .NET compiles a method at its first call and looks up what it calls, and may ask for memory meanwhile: through the very words that are about to lead here.</summary>
    /// <param name="counters">The counters by the functions' names.</param>
    private static void CallEach(Dictionary<string, nint> counters)
    {
        var free = (delegate* unmanaged<void*, void>)counters["free"];
        void* block = ((delegate* unmanaged<nuint, void*>)counters["malloc"])(16);
        free(((delegate* unmanaged<void*, nuint, void*>)counters["realloc"])(block, 64));
        free(((delegate* unmanaged<nuint, nuint, void*>)counters["calloc"])(2, 16));
        free(((delegate* unmanaged<nuint, nuint, void*>)counters["aligned_alloc"])(64, 64));
        _ = ((delegate* unmanaged<void**, nuint, nuint, int>)counters["posix_memalign"])(&block, 64, 64);
        free(block);
        fixed (byte* text = "text\0"u8)
        {
            free(((delegate* unmanaged<byte*, void*>)counters["strdup"])(text));
        }
    }

    /// <summary>Leads a library's words for the functions to their counters.</summary>
    /// <param name="whose">The library's file name.</param>
    /// <param name="counters">The counters by the functions' names.</param>
    /// <exception cref="InvalidOperationException">The library is not loaded, or has no words for malloc and free: the count would stand still and prove nothing.</exception>
    private void Lead(string whose, Dictionary<string, nint> counters)
    {
        var found = new HashSet<string>();
        LinkMap* map;
        var dlinfo = (delegate* unmanaged<nint, int, void*, int>)Export("dlinfo");
        Assert.Equal(0, dlinfo(NativeLibrary.GetMainProgramHandle(), 2, &map));             // (RTLD_DI_LINKMAP: the program's own entry, the first in the loader's list)
        for (; map != null; map = map->Next)
        {
            if (Path.GetFileName(Marshal.PtrToStringUTF8((nint)map->Name)) != whose)
            {
                continue;
            }

            // (the calls' words, DT_JMPREL, and those of functions whose address is taken, DT_RELA)
            nint names = 0, symbols = 0, calls = 0, callOctets = 0, others = 0, otherOctets = 0;
            for (ElfDynamic* entry = map->Dynamic; entry->Tag != 0; entry++)
            {
                switch (entry->Tag)
                {
                    case 2: callOctets = entry->Value; break;
                    case 5: names = entry->Value; break;
                    case 6: symbols = entry->Value; break;
                    case 7: others = entry->Value; break;
                    case 8: otherOctets = entry->Value; break;
                    case 23: calls = entry->Value; break;
                    default: break;
                }
            }

            foreach ((nint table, nint octets) in new[] { (calls, callOctets), (others, otherOctets) })
            {
                for (ElfRelocation* each = (ElfRelocation*)table; (nint)each < table + octets; each++)
                {
                    if ((uint)each->Info is not (6 or 7))                                   // (R_X86_64_GLOB_DAT, R_X86_64_JUMP_SLOT)
                    {
                        continue;
                    }

                    string name = Marshal.PtrToStringUTF8(names + (nint)((ElfSymbol*)symbols)[each->Info >> 32].Name)!;
                    if (counters.TryGetValue(name, out nint counter))
                    {
                        nint word = map->Load + each->Offset;
                        // (The loader made the table read-only once it had filled it. Its page stays writable from here on, for what else lies there may be meant to be.)
                        Assert.Equal(0, Native.Mprotect(word & ~(nint)(GuardedBuffer.PageSize - 1), GuardedBuffer.PageSize, Native.ProtReadWrite));
                        led.Add((word, *(nint*)word));
                        Volatile.Write(ref *(nint*)word, counter);
                        found.Add(name);
                    }
                }
            }
        }

        if (!found.IsSupersetOf(["malloc", "free"]))
        {
            throw new InvalidOperationException($"{whose} has no words of its own for malloc and free, only [{string.Join(", ", found)}]: nothing would be counted");
        }
    }

    /// <summary>Counts a block that was given out.</summary>
    /// <param name="block">It, or null.</param>
    /// <returns>The same.</returns>
    private static void* Taken(void* block)
    {
        Interlocked.Add(ref inUse, (long)UsableSize(block));
        return block;
    }

    /// <summary>malloc, counted.</summary>
    /// <param name="octets">How many.</param>
    /// <returns>The block, or null.</returns>
    [UnmanagedCallersOnly]
    private static void* Malloc(nuint octets) => Taken(RealMalloc(octets));

    /// <summary>calloc, counted.</summary>
    /// <param name="count">How many elements.</param>
    /// <param name="octets">Of how many octets each.</param>
    /// <returns>The block, all zeros, or null.</returns>
    [UnmanagedCallersOnly]
    private static void* Calloc(nuint count, nuint octets) => Taken(RealCalloc(count, octets));

    /// <summary>aligned_alloc, counted.</summary>
    /// <param name="alignment">Its alignment.</param>
    /// <param name="octets">How many.</param>
    /// <returns>The block, or null.</returns>
    [UnmanagedCallersOnly]
    private static void* AlignedAlloc(nuint alignment, nuint octets) => Taken(RealAlignedAlloc(alignment, octets));

    /// <summary>strdup, counted: a copy that whoever asked for it frees.</summary>
    /// <param name="text">The text.</param>
    /// <returns>Its copy, or null.</returns>
    [UnmanagedCallersOnly]
    private static void* Strdup(byte* text) => Taken(RealStrdup(text));

    /// <summary>posix_memalign, counted.</summary>
    /// <param name="block">Receives the block; left alone when there is none.</param>
    /// <param name="alignment">Its alignment.</param>
    /// <param name="octets">How many.</param>
    /// <returns>0, or the error itself.</returns>
    [UnmanagedCallersOnly]
    private static int PosixMemalign(void** block, nuint alignment, nuint octets)
    {
        int error = RealPosixMemalign(block, alignment, octets);
        if (error == 0)
        {
            Taken(*block);
        }

        return error;
    }

    /// <summary>realloc, counted.</summary>
    /// <param name="block">The block, or null.</param>
    /// <param name="octets">How many it is to have.</param>
    /// <returns>Where it is now; null where there was no memory, and the old one stays as it was, or where none was asked for, and the old one is gone.</returns>
    [UnmanagedCallersOnly]
    private static void* Realloc(void* block, nuint octets)
    {
        long had = (long)UsableSize(block);                       // (asked before: the block may not be there any more behind the call)
        void* now = RealRealloc(block, octets);
        if (now != null || octets == 0)
        {
            Interlocked.Add(ref inUse, (long)UsableSize(now) - had);
        }

        return now;
    }

    /// <summary>free, counted. It leaves errno as it was, as the C library's does since glibc 2.33: a caller may read it only then.</summary>
    /// <param name="block">The block, or null.</param>
    [UnmanagedCallersOnly]
    private static void Free(void* block)
    {
        int error = Marshal.GetLastSystemError();
        Interlocked.Add(ref inUse, -(long)UsableSize(block));
        RealFree(block);
        Marshal.SetLastSystemError(error);
    }

    /// <summary>struct link_map (link.h): one loaded object in the loader's list.</summary>
    [StructLayout(LayoutKind.Sequential)]
    private struct LinkMap
    {
        /// <summary>l_addr: what its file's addresses are moved by.</summary>
        public nint Load;

        /// <summary>l_name: its path; empty for the program itself.</summary>
        public byte* Name;

        /// <summary>l_ld: its dynamic section, the addresses in it moved already.</summary>
        public ElfDynamic* Dynamic;

        /// <summary>l_next: the object loaded behind it.</summary>
        public LinkMap* Next;
    }

    /// <summary>Elf64_Dyn.</summary>
    [StructLayout(LayoutKind.Sequential)]
    private struct ElfDynamic
    {
        /// <summary>d_tag: 2 DT_PLTRELSZ, 5 DT_STRTAB, 6 DT_SYMTAB, 7 DT_RELA, 8 DT_RELASZ, 23 DT_JMPREL; 0 ends the section.</summary>
        public long Tag;

        /// <summary>d_un: an address or a size.</summary>
        public nint Value;
    }

    /// <summary>Elf64_Rela: one word that the loader fills.</summary>
    [StructLayout(LayoutKind.Sequential)]
    private struct ElfRelocation
    {
        /// <summary>r_offset: where the word is.</summary>
        public nint Offset;

        /// <summary>r_info: the symbol's number above, the kind below.</summary>
        public ulong Info;

        /// <summary>r_addend.</summary>
        public long Addend;
    }

    /// <summary>Elf64_Sym.</summary>
    [StructLayout(LayoutKind.Sequential)]
    private struct ElfSymbol
    {
        /// <summary>st_name: where its name begins among the names.</summary>
        public uint Name;

        /// <summary>st_info, st_other and st_shndx.</summary>
        public uint Kind;

        /// <summary>st_value.</summary>
        public nint Value;

        /// <summary>st_size.</summary>
        public nuint Size;
    }
}
