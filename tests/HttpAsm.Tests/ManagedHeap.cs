using System.Buffers;
using System.Collections;
using System.Reflection;
using System.Runtime.CompilerServices;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) What .NET's heap holds after a collection, less the arrays that its shared pools keep for whoever asks next (<see cref="ArrayPool{T}.Shared"/>): what <see cref="OwnHeap"/> is for the C library's memory, for a test that judges what its work leaves behind.
/// </summary>
/// <remarks>
/// <para>
/// A pool keeps an array of each size for each thread that gave one back, and a process of the suite may have a hundred threads. So on a busy machine the rounds of a test add one of 8,192 or 32,768 octets after another, for as long as they last. Over TLS that came to 54 octets a connection in the middle one of 38 rounds of 150, and without
/// the pools' arrays to 20 at the most, where a leak of 97 showed as 94 and more either way (54 cases and 14, on GitHub's runners beside three busy loops, 2026-12-27).
/// </para>
/// <para>
/// Footguns. An array that somebody has rented is not in a pool, and counts. And the whole process is read: for the serial collection (<see cref="SerialCollection"/>) alone.
/// </para>
/// </remarks>
internal static class ManagedHeap
{
    /// <summary>Collects all that can go, and reads.</summary>
    /// <returns>The octets.</returns>
    /// <exception cref="MissingFieldException">The pools of this .NET are built otherwise: the reading would be of the whole heap, and say nothing about it.</exception>
    public static long InUse() => GC.GetTotalMemory(forceFullCollection: true) - Kept<byte>() - Kept<char>();

    /// <summary>What a shared pool keeps: a few arrays of each size for each processor, and one of each size for each thread.</summary>
    /// <typeparam name="T">Its arrays' elements.</typeparam>
    /// <returns>The octets.</returns>
    /// <exception cref="MissingFieldException">The pool is built otherwise.</exception>
    private static long Kept<T>()
    {
        long octets = 0;
        foreach (object? size in (Array)Field(ArrayPool<T>.Shared, "_buckets")!)
        {
            foreach (object processor in size is null ? Array.Empty<object>() : (Array)Field(size, "_partitions")!)
            {
                foreach (object? array in (Array)Field(processor, "_arrays")!)
                {
                    octets += Octets(array);
                }
            }
        }

        foreach (object thread in (IEnumerable)Field(ArrayPool<T>.Shared, "_allTlsBuckets")!)
        {
            foreach (object size in (Array)thread.GetType().GetProperty("Key")!.GetValue(thread)!)
            {
                octets += Octets(Field(size, "Array"));
            }
        }

        return octets;

        // (an array: its object's header and method table, its length, and its elements, to the next multiple of eight)
        static long Octets(object? array) => array is T[] kept ? (24 + ((long)kept.Length * Unsafe.SizeOf<T>()) + 7) & ~7L : 0;
    }

    /// <summary>What a field of .NET's own holds.</summary>
    /// <param name="of">Whose.</param>
    /// <param name="name">Its name.</param>
    /// <returns>The value.</returns>
    /// <exception cref="MissingFieldException">There is no such field.</exception>
    private static object? Field(object of, string name)
    {
        FieldInfo field = of.GetType().GetField(name, BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic) ?? throw new MissingFieldException(of.GetType().FullName, name);
        return field.GetValue(of);
    }
}
