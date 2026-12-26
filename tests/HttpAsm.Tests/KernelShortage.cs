using System.Runtime.ExceptionServices;
using System.Runtime.InteropServices;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) A kernel that has no socket for some threads: socket() fails for them with the errno a test names, by a seccomp filter, and every other system call runs as ever. What a process at its limit of open files hears, without
/// taking the files from the tests beside, or from .NET, which ends the process where it gets no descriptor.
/// </summary>
/// <remarks>Such a filter is for good, and a thread that is made under it has it too. So make nothing but the engine there, or what makes one: its workers have no socket as long as they run.</remarks>
internal static unsafe class KernelShortage
{
    /// <summary>socket's number on x86-64.</summary>
    private const uint SysSocket = 41;

    /// <summary>Makes something on a thread of its own that gets no socket, and lets that thread end. The threads created there get none either.</summary>
    /// <typeparam name="T">What is made.</typeparam>
    /// <param name="error">What socket() fails with, an errno below 0.</param>
    /// <param name="make">Makes it.</param>
    /// <returns>What it made.</returns>
    /// <exception cref="InvalidOperationException">The kernel refused the filter.</exception>
    /// <remarks>What <paramref name="make"/> throws comes out as it was thrown.</remarks>
    public static T Under<T>(int error, Func<T> make)
    {
        T made = default!;
        ExceptionDispatchInfo? failure = null;
        var thread = new Thread(() =>
        {
            try
            {
                Install(error);
                made = make();
            }
            catch (Exception e)
            {
                failure = ExceptionDispatchInfo.Capture(e);
            }
        });
        thread.Start();
        thread.Join();
        failure?.Throw();
        return made;
    }

    /// <summary>Puts the calling thread under the filter.</summary>
    /// <param name="error">The errno, below 0.</param>
    /// <exception cref="InvalidOperationException">The kernel refused it.</exception>
    private static void Install(int error)
    {
        // struct seccomp_data: the number at 0, the architecture at 4. A mismatch jumps to the last line.
        ReadOnlySpan<ulong> program =
        [
            KernelRoundTrip.Load(4), KernelRoundTrip.UnlessEqual(0xC000003E, 3),        // AUDIT_ARCH_X86_64
            KernelRoundTrip.Load(0), KernelRoundTrip.UnlessEqual(SysSocket, 1),
            KernelRoundTrip.Return(0x00050000 | (uint)-error),                          // SECCOMP_RET_ERRNO, and which
            KernelRoundTrip.Return(0x7FFF0000),                                         // SECCOMP_RET_ALLOW
        ];
        fixed (ulong* filter = program)
        {
            var whole = new KernelRoundTrip.Program { Length = (ushort)program.Length, Filter = filter };
            if (KernelRoundTrip.Prctl(38, 1, 0, 0, 0) != 0)                             // PR_SET_NO_NEW_PRIVS, which a filter without privileges needs
            {
                throw new InvalidOperationException($"PR_SET_NO_NEW_PRIVS: errno {Marshal.GetLastPInvokeError()}");
            }

            if (KernelRoundTrip.Seccomp(317, 1, 0, &whole) != 0)                        // SECCOMP_SET_MODE_FILTER, for this thread alone
            {
                throw new InvalidOperationException($"seccomp: errno {Marshal.GetLastPInvokeError()}");
            }
        }
    }
}
