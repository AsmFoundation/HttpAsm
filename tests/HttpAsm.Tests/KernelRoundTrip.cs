using System.Runtime.ExceptionServices;
using System.Runtime.InteropServices;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C4h) A kernel that takes the server of a TCP connection for as far away as a test says. What a thread under <see cref="Run"/> makes - a client
/// engine and its workers - asks getsockopt for TCP_INFO through a seccomp filter, and this class answers in the kernel's place (SECCOMP_RET_USER_NOTIF,
/// Linux 5.0). Every other system call of theirs runs as if there were no filter. Loopback shows only a near server, and a test may not make the
/// machine's paths slow.
/// </summary>
/// <remarks>
/// The smoothed round trip it tells is always a far server's (<see cref="SmoothedUs"/>), as the kernel's own is of a server next door whose answers take some
/// milliseconds: it holds its acknowledgments back for them. A client that went by that one would take every server for far.
/// <para>
/// Dispose it after the engine: a thread left under the filter then gets ENOSYS for TCP_INFO. A thread that such a thread creates is under the filter too, for good:
/// make nothing but the engine in <see cref="Run"/>.
/// </para>
/// </remarks>
internal sealed unsafe partial class KernelRoundTrip : IDisposable
{
    /// <summary>The smoothed round trip told (tcpi_rtt), in microseconds: Linux's delayed acknowledgment.</summary>
    private const uint SmoothedUs = 40_000;

    /// <summary>getsockopt's number on x86-64.</summary>
    private const uint SysGetsockopt = 55;

    /// <summary>What is told: the least round trip in microseconds, or -errno for a refusal.</summary>
    private readonly int least;

    /// <summary>The filter's listener is there (or will not be): the answering thread may look at it.</summary>
    private readonly ManualResetEventSlim installed = new();

    /// <summary>The answering thread, or null before <see cref="Run"/>.</summary>
    private Thread? answering;

    /// <summary>The filter's listener (its owner this instance), or -1.</summary>
    private int listener = -1;

    /// <summary>The answering thread's order to end.</summary>
    private volatile bool over;

    /// <summary>How many times TCP_INFO was asked for.</summary>
    private int asked;

    /// <summary>Says how far servers are from here on, for what <see cref="Run"/> makes.</summary>
    /// <param name="least">The path's least round trip in microseconds (tcpi_min_rtt), or -errno: the kernel refuses to say.</param>
    public KernelRoundTrip(int least) => this.least = least;

    /// <summary>How many times TCP_INFO was asked for so far.</summary>
    public int Asked => Volatile.Read(ref asked);

    /// <summary>Makes something on a thread of its own under the filter, and lets that thread end. The threads it creates there inherit the filter.</summary>
    /// <typeparam name="T">What is made.</typeparam>
    /// <param name="make">Makes it.</param>
    /// <returns>What it made.</returns>
    /// <exception cref="InvalidOperationException">It ran already (one filter an instance), or the kernel refused the filter.</exception>
    /// <remarks>What <paramref name="make"/> throws comes out as it was thrown.</remarks>
    public T Run<T>(Func<T> make)
    {
        if (answering is not null)
        {
            throw new InvalidOperationException("KernelRoundTrip.Run runs once");
        }

        // Created here, outside the filter, before it is there: its own system calls must not wait for itself.
        answering = new Thread(Answer) { IsBackground = true, Name = "a kernel's round trip" };
        answering.Start();
        T made = default!;
        ExceptionDispatchInfo? failure = null;
        var thread = new Thread(() =>
        {
            try
            {
                try
                {
                    Install();
                }
                finally
                {
                    installed.Set();
                }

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

    /// <summary>Puts the calling thread under the filter: getsockopt(_, IPPROTO_TCP, TCP_INFO, ...) goes to the listener, all else is allowed.</summary>
    /// <exception cref="InvalidOperationException">The kernel refused it.</exception>
    private void Install()
    {
        // struct seccomp_data: the number at 0, the architecture at 4, the arguments from 16 on, 8 octets each. A mismatch jumps to the last line.
        ReadOnlySpan<ulong> program =
        [
            Load(4), UnlessEqual(0xC000003E, 7),                    // AUDIT_ARCH_X86_64
            Load(0), UnlessEqual(SysGetsockopt, 5),
            Load(16 + 8), UnlessEqual(6, 3),                        // IPPROTO_TCP
            Load(16 + 16), UnlessEqual(11, 1),                      // TCP_INFO
            Return(0x7FC00000),                                     // SECCOMP_RET_USER_NOTIF
            Return(0x7FFF0000),                                     // SECCOMP_RET_ALLOW
        ];
        fixed (ulong* filter = program)
        {
            var whole = new Program { Length = (ushort)program.Length, Filter = filter };
            if (Prctl(38, 1, 0, 0, 0) != 0)                         // PR_SET_NO_NEW_PRIVS, which a filter without privileges needs
            {
                throw new InvalidOperationException($"PR_SET_NO_NEW_PRIVS: errno {Marshal.GetLastPInvokeError()}");
            }

            long fd = Seccomp(317, 1, 8, &whole);                   // SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_NEW_LISTENER
            if (fd < 0)
            {
                throw new InvalidOperationException($"seccomp: errno {Marshal.GetLastPInvokeError()}");
            }

            listener = (int)fd;
        }
    }

    /// <summary>A filter's instruction (<see cref="KernelShortage"/>'s too): the accumulator from struct seccomp_data (BPF_LD | BPF_W | BPF_ABS).</summary>
    /// <param name="at">The four octets' place in it.</param>
    /// <returns>The instruction.</returns>
    internal static ulong Load(uint at) => 0x20 | ((ulong)at << 32);

    /// <summary>A filter's instruction: go on where the accumulator is a value, else skip some (BPF_JMP | BPF_JEQ | BPF_K).</summary>
    /// <param name="value">The value.</param>
    /// <param name="skip">How many of the next instructions are passed over.</param>
    /// <returns>The instruction.</returns>
    internal static ulong UnlessEqual(uint value, byte skip) => 0x15 | ((ulong)skip << 24) | ((ulong)value << 32);

    /// <summary>A filter's last instruction on a path: what becomes of the call (BPF_RET | BPF_K).</summary>
    /// <param name="action">SECCOMP_RET_*, with its data in the lower half.</param>
    /// <returns>The instruction.</returns>
    internal static ulong Return(uint action) => 0x06 | ((ulong)action << 32);

    /// <summary>The answering thread: every question that comes, until <see cref="Dispose"/> or the last thread of the filter ended.</summary>
    private void Answer()
    {
        installed.Wait();
        if (listener < 0)
        {
            return;
        }

        while (!over)
        {
            // A look every 50 ms at whether it is over: a receive, once begun, comes back only with a question.
            var look = new PollRecord { Descriptor = listener, Events = 1 };
            if (Poll(&look, 1, 50) != 1)
            {
                continue;
            }

            if ((look.Returned & 1) == 0)
            {
                return;                                             // POLLHUP: no thread of the filter is left
            }

            Question question = default;                            // (the kernel fills only a zeroed one)
            if (Ioctl(listener, 0xC0502100, &question) != 0)        // SECCOMP_IOCTL_NOTIF_RECV
            {
                continue;                                           // its thread was interrupted meanwhile, and asks again
            }

            var reply = new Reply { Id = question.Id };
            if (least < 0)
            {
                reply.Error = least;
            }
            else
            {
                // The one who asks waits inside its call, so its memory stands still: as much of struct tcp_info as it has room for, two fields said.
                byte* info = (byte*)question.Value;
                int length = *(int*)question.Length;
                new Span<byte>(info, length).Clear();
                if (length >= 72)
                {
                    *(uint*)(info + 68) = SmoothedUs;
                }

                if (length >= 152)
                {
                    *(uint*)(info + 148) = (uint)least;
                }
            }

            Interlocked.Increment(ref asked);
            _ = Ioctl(listener, 0xC0182101, &reply);                // SECCOMP_IOCTL_NOTIF_SEND (ENOENT: interrupted, as above)
        }
    }

    /// <summary>Ends the answers. What still runs under the filter gets ENOSYS for TCP_INFO.</summary>
    public void Dispose()
    {
        over = true;
        installed.Set();
        answering?.Join();
        if (listener >= 0)
        {
            _ = Native.Close(listener);
            listener = -1;
        }

        installed.Dispose();
    }

    /// <summary>struct sock_fprog: a classic BPF program, struct sock_filter as one number an instruction.</summary>
    internal struct Program
    {
        /// <summary>Its instructions.</summary>
        public ushort Length;

        /// <summary>The first.</summary>
        public ulong* Filter;
    }

    /// <summary>struct pollfd.</summary>
    private struct PollRecord
    {
        /// <summary>The descriptor.</summary>
        public int Descriptor;

        /// <summary>What is waited for (POLLIN 1).</summary>
        public short Events;

        /// <summary>What there is.</summary>
        public short Returned;
    }

    /// <summary>struct seccomp_notif (80 octets): a system call that waits for its answer, here getsockopt's.</summary>
    private struct Question
    {
        /// <summary>Its number, for the answer.</summary>
        public ulong Id;

        /// <summary>The thread, and flags (0).</summary>
        public ulong Thread;

        /// <summary>The system call's number and architecture, then the instruction behind it.</summary>
        public ulong Call, Instruction;

        /// <summary>Its first three arguments: the socket, the level, the option.</summary>
        public ulong Socket, Level, Option;

        /// <summary>The fourth: where the value goes.</summary>
        public ulong Value;

        /// <summary>The fifth: where its length is.</summary>
        public ulong Length;

        /// <summary>The sixth: none.</summary>
        public ulong Unused;
    }

    /// <summary>struct seccomp_notif_resp (24 octets).</summary>
    private struct Reply
    {
        /// <summary>The question's number.</summary>
        public ulong Id;

        /// <summary>What the system call returns.</summary>
        public long Returned;

        /// <summary>-errno, or 0.</summary>
        public int Error;

        /// <summary>0: the call itself does not run.</summary>
        public uint Flags;
    }

    /// <summary>int prctl(int option, ...).</summary>
    /// <param name="option">PR_SET_NO_NEW_PRIVS (38).</param>
    /// <param name="value">1.</param>
    /// <param name="third">0.</param>
    /// <param name="fourth">0.</param>
    /// <param name="fifth">0.</param>
    /// <returns>0, or -1 with errno set.</returns>
    [LibraryImport("libc.so.6", EntryPoint = "prctl", SetLastError = true)]
    internal static partial int Prctl(int option, nuint value, nuint third, nuint fourth, nuint fifth);

    /// <summary>long syscall(long number, ...), called with seccomp's three arguments (see <see cref="Native.SyscallIoUringSetup"/> on its variadic form).</summary>
    /// <param name="number">SYS_seccomp (317).</param>
    /// <param name="operation">SECCOMP_SET_MODE_FILTER (1).</param>
    /// <param name="flags">SECCOMP_FILTER_FLAG_NEW_LISTENER (8), or 0.</param>
    /// <param name="program">The filter.</param>
    /// <returns>The listener's descriptor, or 0 without one; -1 with errno set.</returns>
    [LibraryImport("libc.so.6", EntryPoint = "syscall", SetLastError = true)]
    internal static partial long Seccomp(long number, long operation, long flags, Program* program);

    /// <summary>int poll(struct pollfd *fds, nfds_t nfds, int timeout).</summary>
    /// <param name="records">The descriptors.</param>
    /// <param name="count">How many.</param>
    /// <param name="milliseconds">The longest wait.</param>
    /// <returns>How many have something, 0 at the wait's end, or -1 with errno set.</returns>
    [LibraryImport("libc.so.6", EntryPoint = "poll", SetLastError = true)]
    private static partial int Poll(PollRecord* records, nuint count, int milliseconds);

    /// <summary>int ioctl(int fd, unsigned long request, ...).</summary>
    /// <param name="descriptor">The listener.</param>
    /// <param name="request">SECCOMP_IOCTL_NOTIF_RECV or _SEND.</param>
    /// <param name="record">A <see cref="Question"/> to fill, or the <see cref="Reply"/>.</param>
    /// <returns>0, or -1 with errno set.</returns>
    [LibraryImport("libc.so.6", EntryPoint = "ioctl", SetLastError = true)]
    private static partial int Ioctl(int descriptor, nuint request, void* record);
}
