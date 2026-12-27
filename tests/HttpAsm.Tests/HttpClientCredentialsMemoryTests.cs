using System.Buffers.Text;
using System.Globalization;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Runtime;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using HttpAsm.Net.Http.Stages;
using Microsoft.Win32.SafeHandles;
using Session = HttpAsm.Net.Http.Stages.DigestSession;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) What the handler's credentials leave behind in the process: no memory, however many sessions and conversations there were; and nothing of a password, wherever the garbage collector moved things meanwhile.
/// In the serial collection, for both measures are the whole process's.
/// </summary>
/// <remarks>The program's own <see cref="NetworkCredential"/> has the password as a string for as long as the program likes, in UTF-16, and is not what is looked for: every form that the handler makes of it is.</remarks>
[Collection(nameof(SerialCollection))]
public sealed class HttpClientCredentialsMemoryTests
{
    /// <summary>The cancellation of the test itself.</summary>
    private static CancellationToken Ends => TestContext.Current.CancellationToken;

    /// <summary>
    /// The forms in which a password could lie around once the handler had it, and the search for them through all the memory that the process can write. The forms are made in one block of native memory and never leave it, so that
    /// the search does not find itself; that block it passes over.
    /// </summary>
    /// <remarks>
    /// Whoever looks for sixteen octets has them in a register, and .NET's garbage collector stops a thread by a signal, at which the kernel writes every register on that thread's stack: the search found there what it had left itself, the two
    /// forms that fill a register exactly, in 21 of 348 runs on CI's machines (2026-12-27; all twenty that were looked at lay on the stack of the thread that searched). So a form is not held as it is once it is made: the forms are kept as their complement, and what is
    /// read is searched as its own. This object's block is not looked at, for its complement is the forms.
    /// </remarks>
    internal sealed unsafe class Forms : IDisposable
    {
        /// <summary>The octets read at a time, and the room for the forms before them.</summary>
        private const int Piece = 1 << 20, Room = 16384;

        /// <summary>The block: the forms' complements, then that of what is read.</summary>
        private readonly byte* block = (byte*)NativeMemory.AllocZeroed(Room + Piece);

        /// <summary>What the kernel tells of some pages at a time: one array for all searches, for one that made garbage by the megabyte would call the garbage collector whose work it looks at.</summary>
        private readonly ulong[] entries = new ulong[8192];

        /// <summary>Each form's name, and where it lies in the block.</summary>
        private readonly List<(string Name, int At, int Length)> all = [];

        /// <summary>What is looked for of a form: its last half, and 16 octets at least. Whoever freed the memory it lies in, or came back to the stack's part, wrote over its beginning, malloc over the first 16 or 32 octets of a chunk: for the whole form nobody would find
        /// anything there, though all but a few characters of the password are.</summary>
        /// <param name="length">The form's octets.</param>
        /// <returns>How many of its last octets.</returns>
        private static int Part(int length) => Math.Max(Math.Min(length, 16), length / 2);

        /// <summary>Octets of the forms' room in use.</summary>
        private int used;

        /// <summary>What a program has as its password where the server gets it in Unicode's form C: an "e" and an accent after each digit, which are one character then. So no string of the program's has the characters that are looked for.</summary>
        /// <param name="digits">The digits.</param>
        /// <returns>The password.</returns>
        public static string Typed(string digits) => string.Concat(digits.Select(digit => $"{digit}e\u0301"));

        /// <summary>The forms of a user's password.</summary>
        /// <param name="user">The user name, US-ASCII.</param>
        /// <param name="digits">The password, US-ASCII; or its digits.</param>
        /// <param name="realm">Digest's realm: its first hash is a form then, as good as the password at that server.</param>
        /// <param name="composed">The password is <see cref="Typed"/>'s, and what is looked for its form C.</param>
        public Forms(string user, string digits, string realm, bool composed = false)
        {
            Span<byte> password = Add("the password", digits.Length * (composed ? 3 : 1));
            for (int i = 0; i < digits.Length; i++)
            {
                if (composed)
                {
                    (password[3 * i], password[(3 * i) + 1], password[(3 * i) + 2]) = ((byte)digits[i], 0xC3, 0xA9);
                }
                else
                {
                    password[i] = (byte)digits[i];
                }
            }

            if (composed)
            {
                Span<byte> characters = Add("the password's characters", digits.Length * 4);
                for (int i = 0; i < digits.Length; i++)
                {
                    (characters[4 * i], characters[(4 * i) + 2]) = ((byte)digits[i], 0xE9);
                }
            }

            Span<byte> basic = Add("name and password as Basic has them", user.Length + 1 + password.Length);
            Encoding.ASCII.GetBytes(user, basic);
            basic[user.Length] = (byte)':';
            password.CopyTo(basic[(user.Length + 1)..]);
            // (a value has "Basic " in front: whatever stands there, these octets are the same)
            Span<byte> encoded = Add("Basic's value", Base64.GetMaxEncodedToUtf8Length(basic.Length));
            Base64.EncodeToUtf8(basic, encoded, out _, out _);
            Span<byte> wide = Add("Basic's value as a string", encoded.Length * 2);
            for (int i = 0; i < encoded.Length; i++)
            {
                wide[2 * i] = encoded[i];
            }

            Span<byte> first = Add("what Digest hashes first", user.Length + realm.Length + password.Length + 2);
            Encoding.ASCII.GetBytes(user, first);
            first[user.Length] = first[user.Length + 1 + realm.Length] = (byte)':';
            Encoding.ASCII.GetBytes(realm, first[(user.Length + 1)..]);
            password.CopyTo(first[(user.Length + realm.Length + 2)..]);
            Span<byte> hash = Add("its hash", 16);
            fixed (byte* text = first)
            fixed (byte* digest = hash)
            {
                // (the library's, which leaves nothing on the stack)
                Native.Md5(text, (nuint)first.Length, digest);
            }

            Span<byte> hex = Add("its hash in hexadecimal", 32);
            for (int i = 0; i < 16; i++)
            {
                hex[2 * i] = "0123456789abcdef"u8[hash[i] >> 4];
                hex[(2 * i) + 1] = "0123456789abcdef"u8[hash[i] & 15];
            }

            Complement(new Span<byte>(block, used));
        }

        /// <summary>Turns every bit of some memory over.</summary>
        /// <param name="octets">The memory, from a boundary of eight octets on.</param>
        private static void Complement(Span<byte> octets)
        {
            Span<ulong> words = MemoryMarshal.Cast<byte, ulong>(octets);
            for (int i = 0; i < words.Length; i++)
            {
                words[i] = ~words[i];
            }

            for (int i = words.Length * sizeof(ulong); i < octets.Length; i++)
            {
                octets[i] = (byte)~octets[i];
            }
        }

        /// <summary>Room for one more form.</summary>
        /// <param name="name">What the failure calls it.</param>
        /// <param name="length">Its octets.</param>
        /// <returns>The room.</returns>
        private Span<byte> Add(string name, int length)
        {
            all.Add((name, used, length));
            var room = new Span<byte>(block + used, length);
            used += length;
            Assert.True(used <= Room, "more forms than there is room for");
            return room;
        }

        /// <summary>One of the forms, as it is kept: each octet's complement. Good for its length, and for a look at how two of them end.</summary>
        /// <param name="index">Which.</param>
        /// <returns>The complements, in the block.</returns>
        public ReadOnlySpan<byte> this[int index] => new(block + all[index].At, all[index].Length);

        /// <summary>Writes one of the forms itself, an octet at a time.</summary>
        /// <param name="index">Which.</param>
        /// <param name="there">Where to: at least as long as it is.</param>
        public void Plant(int index, Span<byte> there)
        {
            ReadOnlySpan<byte> kept = this[index];
            for (int i = 0; i < kept.Length; i++)
            {
                there[i] = (byte)~kept[i];
            }
        }

        /// <summary>The forms' names, in their order.</summary>
        public IEnumerable<string> Names => all.Select(form => form.Name);

        /// <summary>
        /// The parts of a mapping that hold something. A page that was never written, or was given back, is neither in memory nor swapped out: it reads as zeros, or as its file. Most of a large process' memory is such pages, the stacks of
        /// its threads above all, and in the whole suite's process reading them made one search last for seconds.
        /// </summary>
        /// <param name="pages">/proc/self/pagemap: eight octets for each page, whose two highest bits say whether it is swapped out and whether it is in memory.</param>
        /// <param name="from">The mapping's first address.</param>
        /// <param name="to">Its end.</param>
        /// <returns>The parts, in their order; all of it where the kernel tells nothing of its pages.</returns>
        private List<(long From, long To)> Written(SafeFileHandle pages, long from, long to)
        {
            var parts = new List<(long From, long To)>();
            long begin = -1;
            for (long at = from; at < to; at += entries.Length * (long)Environment.SystemPageSize)
            {
                int count = (int)Math.Min(entries.Length, (to - at) / Environment.SystemPageSize);
                int told = RandomAccess.Read(pages, MemoryMarshal.AsBytes(entries.AsSpan(0, count)), at / Environment.SystemPageSize * sizeof(ulong)) / sizeof(ulong);
                for (int i = 0; i < count; i++)
                {
                    bool written = i >= told || (entries[i] >> 62) != 0;
                    if (written == (begin >= 0))
                    {
                        continue;
                    }

                    long page = at + (i * (long)Environment.SystemPageSize);
                    if (!written)
                    {
                        parts.Add((begin, page));
                    }

                    begin = written ? page : -1;
                }
            }

            if (begin >= 0)
            {
                parts.Add((begin, to));
            }

            return parts;
        }

        /// <summary>Parts of the memory without this object's own block.</summary>
        /// <param name="parts">The parts.</param>
        /// <returns>They, in their order; the one that the block lies in, cut in two.</returns>
        private List<(long From, long To)> Others(List<(long From, long To)> parts)
        {
            long own = (long)block, behind = own + Room + Piece;
            var others = new List<(long From, long To)>(parts.Count + 1);
            foreach ((long from, long to) in parts)
            {
                if (from < Math.Min(to, own))
                {
                    others.Add((from, Math.Min(to, own)));
                }

                if (Math.Max(from, behind) < to)
                {
                    others.Add((Math.Max(from, behind), to));
                }
            }

            return others;
        }

        /// <summary>Looks for every form (<see cref="Find"/>).</summary>
        /// <returns>What was found: the form's name, and the kind of memory with the place in it.</returns>
        public string[] Search() => [.. Find().Values.Select(one => one.Text)];

        /// <summary>Fails where any form lies anywhere, and tells of each whose memory it is in (an assertion about the list would cut that off).</summary>
        /// <exception cref="Xunit.Sdk.XunitException">One does.</exception>
        public void AssertNone()
        {
            string[] found = Search();
            Assert.True(found.Length == 0, $"{found.Length} found:\n{string.Join("\n", found)}");
        }

        /// <summary>Whose stack a part of the memory is. A name tells more than an address does: a copy on a stack is somebody's register, written out where that thread was interrupted or called something.</summary>
        /// <param name="from">The mapping's first address.</param>
        /// <param name="to">Its end.</param>
        /// <returns>", on the stack of NAME, which is at ADDRESS", for as many threads as have theirs there; "": no waiting thread's.</returns>
        private static string Owner(long from, long to)
        {
            var owners = new StringBuilder();
            foreach (string task in Directory.EnumerateDirectories("/proc/self/task"))
            {
                try
                {
                    // "202 0x7f0a12345678 0x80 ... 0x7ffd12345678 0x7f0a12345679": the call it waits in, the stack's pointer and the next instruction; "running" where it runs
                    string[] call = File.ReadAllText($"{task}/syscall").Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
                    if (call.Length > 2 && long.TryParse(call[^2].AsSpan(2), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out long at) && at >= from && at < to)
                    {
                        owners.Append(CultureInfo.InvariantCulture, $", on the stack of {File.ReadAllText($"{task}/comm").Trim()}, which is at {at:x}");
                    }
                }
                catch (IOException)
                {
                    // it ended meanwhile
                }
            }

            return owners.ToString();
        }

        /// <summary>Looks for every form, by its last half (<see cref="Part"/>).</summary>
        /// <returns>
        /// What was found, by the address behind its last octet: how long the form is, and its name with the kind of memory and the place in it. What Basic encodes and what Digest hashes first both end with the password, and by its last half nobody can tell which of the three
        /// lies there: of forms that end at one place the shortest is named, whose octets are there whichever it is.
        /// </returns>
        public Dictionary<long, (int Length, string Text)> Find()
        {
            var found = new Dictionary<long, (int Length, string Text)>();
            int longest = all.Max(form => Part(form.Length));
            using SafeFileHandle memory = File.OpenHandle("/proc/self/mem", FileMode.Open, FileAccess.Read, FileShare.ReadWrite),
                pages = File.OpenHandle("/proc/self/pagemap", FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            foreach (string line in File.ReadAllLines("/proc/self/maps"))
            {
                // "7f0a12000000-7f0a12021000 rw-p 00000000 00:00 0   [heap]"
                string[] parts = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
                if (!parts[1].StartsWith("rw", StringComparison.Ordinal))
                {
                    continue;
                }

                long[] ends = [.. parts[0].Split('-').Select(a => long.Parse(a, NumberStyles.HexNumber, CultureInfo.InvariantCulture))];
                foreach ((long first, long end) in Others(Written(pages, ends[0], ends[1])))
                {
                    for (long at = first; at < end; at += Piece - longest)
                    {
                        int read;
                        try
                        {
                            read = RandomAccess.Read(memory, new Span<byte>(block + Room, (int)Math.Min(Piece, end - at)), at);
                        }
                        catch (IOException)
                        {
                            break;                                          // (a region that went meanwhile)
                        }

                        Complement(new Span<byte>(block + Room, read));
                        foreach ((string name, int start, int length) in all)
                        {
                            var form = new ReadOnlySpan<byte>(block + start + length - Part(length), Part(length));
                            for (int from = 0, next; (next = new ReadOnlySpan<byte>(block + Room + from, read - from).IndexOf(form)) >= 0; from += next + 1)
                            {
                                long place = at + from + next, behind = place + form.Length;
                                if (!found.TryGetValue(behind, out (int Length, string Text) other) || other.Length > length)
                                {
                                    found[behind] = (length, $"{name} at {place:x} in {(parts.Length > 5 ? parts[5] : "memory without a name")} ({parts[0]}){(parts.Length > 5 ? "" : Owner(ends[0], ends[1]))}");
                                }
                            }
                        }

                        if (read < Piece)
                        {
                            break;
                        }
                    }
                }
            }

            return found;
        }

        /// <summary>Wipes the forms and gives the block back.</summary>
        public void Dispose()
        {
            new Span<byte>(block, Room + Piece).Clear();
            NativeMemory.Free(block);
        }
    }

    /// <summary>
    /// A server that keeps nothing of what it reads: a request's head comes into native memory, is looked at for an Authorization field and wiped, no part of it ever a string or an array. Whoever has credentials is let in after a while,
    /// for they are the test's to wait for, not the server's to judge; whoever has none is refused.
    /// </summary>
    private sealed unsafe class QuietServer : IDisposable
    {
        /// <summary>The most octets of a head.</summary>
        private const int Room = 16384;

        /// <summary>The listener.</summary>
        private readonly Socket listener = new(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);

        /// <summary>The refusal, and the one of credentials whose nonce is <see cref="Old"/>.</summary>
        private readonly byte[] refusal, stale;

        /// <summary>The nonce that grows old: once it was good for <see cref="Uses"/> requests, every other with it is refused, with another nonce and the word that the password was not the matter (stale).</summary>
        public const string Old = "old";

        /// <summary>For how many requests <see cref="Old"/> is good.</summary>
        private const int Uses = 40;

        /// <summary>The requests that came with it.</summary>
        private int uses;

        /// <summary>How long an answer waits.</summary>
        private readonly int delay;

        /// <summary>Listens on a port of 127.0.0.1.</summary>
        /// <param name="challenge">The WWW-Authenticate value.</param>
        /// <param name="delay">How long whoever has credentials waits for the answer, in milliseconds.</param>
        public QuietServer(string challenge, int delay)
        {
            refusal = Encoding.ASCII.GetBytes($"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: {challenge}\r\nContent-Length: 0\r\n\r\n");
            stale = Encoding.ASCII.GetBytes($"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: {challenge.Replace($"\"{Old}\"", "\"n\"", StringComparison.Ordinal)}, stale=true\r\nContent-Length: 0\r\n\r\n");
            this.delay = delay;
            listener.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            listener.Listen(64);
            Start(Accept);
        }

        /// <summary>Its address.</summary>
        public Uri Address => new($"http://127.0.0.1:{((IPEndPoint)listener.LocalEndPoint!).Port}/");

        /// <summary>A thread of its own for some work.</summary>
        /// <param name="work">The work.</param>
        private static void Start(ThreadStart work) => new Thread(work) { IsBackground = true }.Start();

        /// <summary>Takes connections until <see cref="Dispose"/>.</summary>
        private void Accept()
        {
            try
            {
                while (true)
                {
                    Socket socket = listener.Accept();
                    socket.NoDelay = true;
                    Start(() => Serve(socket));
                }
            }
            catch (Exception e) when (e is SocketException or ObjectDisposedException)
            {
                // the end
            }
        }

        /// <summary>One connection, request after request; none has content.</summary>
        /// <param name="socket">It.</param>
        private void Serve(Socket socket)
        {
            byte* room = (byte*)NativeMemory.AllocZeroed(Room);
            int used = 0;
            try
            {
                using (socket)
                {
                    for (int read; (read = socket.Receive(new Span<byte>(room + used, Room - used))) > 0;)
                    {
                        used += read;
                        var head = new Span<byte>(room, used);
                        if (head.IndexOf("\r\n\r\n"u8) < 0)
                        {
                            continue;
                        }

                        bool knows = head.IndexOf("\r\nAuthorization: "u8) >= 0, isOld = head.IndexOf("nonce=\"old\""u8) >= 0 && Interlocked.Increment(ref uses) > Uses;
                        CryptographicOperations.ZeroMemory(head);
                        used = 0;
                        if (knows)
                        {
                            Thread.Sleep(delay);
                        }

                        socket.Send(isOld ? stale : knows ? "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nin"u8 : refusal);
                    }
                }
            }
            catch (Exception e) when (e is SocketException or ObjectDisposedException)
            {
                // the client went
            }
            finally
            {
                CryptographicOperations.ZeroMemory(new Span<byte>(room, Room));
                NativeMemory.Free(room);
            }
        }

        /// <summary>Takes no more connections.</summary>
        public void Dispose() => listener.Dispose();
    }

    /// <summary>
    /// The search that the next test believes: it finds each form in an array of .NET's, a form whose beginning was written over too, and none where there is none, before and after. Each is asked for by its place, and named as itself; the two that end with the password, as
    /// the password.
    /// </summary>
    [Fact]
    public void FindsEachFormWhereItLies()
    {
        Platform.RequireLinuxX64();
        using var forms = new Forms($"user{Random.Shared.Next()}", Convert.ToHexString(RandomNumberGenerator.GetBytes(20)), "r");
        forms.AssertNone();
        string[] names = [.. forms.Names];
        byte[] planted = GC.AllocateUninitializedArray<byte>(256 * names.Length, pinned: true);
        for (int form = 0; form < names.Length; form++)
        {
            forms.Plant(form, planted.AsSpan((256 * form) + 64));
        }

        void Finds(IEnumerable<int> which)
        {
            Dictionary<long, (int Length, string Text)> found = forms.Find();
            foreach (int form in which)
            {
                ReadOnlySpan<byte> octets = forms[form];
                Assert.True(found.TryGetValue(Marshal.UnsafeAddrOfPinnedArrayElement(planted, (256 * form) + 64 + octets.Length), out (int Length, string Text) one), names[form]);
                Assert.StartsWith((octets.EndsWith(forms[0]) ? names[0] : names[form]) + " at ", one.Text, StringComparison.Ordinal);
            }
        }

        Finds(Enumerable.Range(0, names.Length));
        // as malloc leaves a chunk that somebody freed (all but the hash, whose 16 octets are all there is of it)
        for (int form = 0; form < names.Length; form++)
        {
            planted.AsSpan((256 * form) + 64, 16).Fill(0xA5);
        }

        Finds(Enumerable.Range(0, names.Length).Where(form => names[form] != "its hash"));
        CryptographicOperations.ZeroMemory(planted);
        forms.AssertNone();
    }

    /// <summary>
    /// While requests wait for their answers the garbage collector moves everything it can, and leaves what it moved behind where it lay. Once they are answered, nothing that was made of the password is anywhere: not where it was written, not
    /// where it was moved from. A Digest session that is kept for later requests goes with its handler, and one that another takes the place of, its nonce being old, with that.
    /// </summary>
    /// <param name="which">Whose handler.</param>
    /// <param name="scheme">What the server asks for; "Digest, old": with a nonce that grows old, in the middle of the second round.</param>
    /// <param name="kept">With PreAuthenticate: what the server took goes with every request after it.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(SideBySideHandler.Workers, "Basic", false)]
    [InlineData(SideBySideHandler.Workers, "Basic", true)]
    [InlineData(SideBySideHandler.Workers, "Digest", false)]
    [InlineData(SideBySideHandler.Workers, "Digest", true)]
    [InlineData(SideBySideHandler.Workers, "Digest, old", false)]
    [InlineData(SideBySideHandler.Workers, "Digest, old", true)]
    [InlineData(SideBySideHandler.Blocking, "Basic", false)]
    [InlineData(SideBySideHandler.Blocking, "Basic", true)]
    [InlineData(SideBySideHandler.Blocking, "Digest", false)]
    [InlineData(SideBySideHandler.Blocking, "Digest", true)]
    public async Task LeavesNoPasswordBehind(SideBySideHandler which, string scheme, bool kept)
    {
        Platform.RequireLinuxX64();
        string user = $"user{Random.Shared.Next()}", password = Convert.ToHexString(RandomNumberGenerator.GetBytes(20));
        using var forms = new Forms(user, password, "r");
        using var server = new QuietServer(scheme == "Basic" ? "Basic realm=\"r\"" : $"Digest realm=\"r\", nonce=\"{(scheme == "Digest" ? "n" : QuietServer.Old)}\", qop=\"auth\"", delay: 15);
        Uri address = server.Address;
        using (HttpClient client = SideBySide.Client(which, h => (h.Credentials, h.PreAuthenticate, h.MaxConnectionsPerServer) = (new NetworkCredential(user, password), kept, 16)))
        {
            for (int round = 0; round < 6; round++)
            {
                Task<string[]> all = Task.WhenAll(Enumerable.Range(0, 32).Select(_ => client.GetStringAsync(address, Ends)));
                while (!all.IsCompleted)
                {
                    // (holes between what lives, so that moving it is worth the collector's while)
                    for (int i = 0; i < 2_000; i++)
                    {
                        _ = new byte[100];
                    }

                    GC.Collect(2, GCCollectionMode.Forced, blocking: true, compacting: true);
                    await Task.Delay(1, Ends);
                }

                Assert.All(await all, text => Assert.Equal("in", text));
            }

            if (scheme == "Basic" || !kept)
            {
                forms.AssertNone();
                return;
            }

            // (the session is there, as good as the password, for as long as it is kept)
            Assert.NotEmpty(forms.Search());
        }

        forms.AssertNone();
    }

    /// <summary>What the engine does for one CONNECT whose proxy asks who is there: two questions, the answer to the second taken over and wiped, and the dial's end, no tunnel having come of it.</summary>
    /// <param name="authentication">What answers.</param>
    /// <param name="challenge">The proxy's challenge.</param>
    /// <returns>The octets of the answer.</returns>
    [MethodImpl(MethodImplOptions.NoInlining)]
    private static int Answer(ProxyAuthentication authentication, byte[] challenge)
    {
        const string Origin = "a.example:443";
        _ = authentication.AnswerTunnelAsync(new TunnelQuestion(Origin, 1, 0, 0, [], false, []), CancellationToken.None).AsTask().Result;
        byte[] value = authentication.AnswerTunnelAsync(new TunnelQuestion(Origin, 2, 1, 407, [challenge], true, []), CancellationToken.None).AsTask().Result!;
        CryptographicOperations.ZeroMemory(value);
        authentication.TunnelOver(new TunnelEnd(2, 0, [], []));
        return value.Length;
    }

    /// <summary>
    /// What a call leaves on its thread's stack, or in an array of its own, may be written over by the next one, or by none for hours: so a thread that has made a CONNECT's credentials stands still and calls nothing while its memory is searched with all the rest. By both
    /// ways that a password goes, the stack for a short one and an array for a long one; and where the proxy asks for Unicode's form C, by way of the characters it is composed of.
    /// </summary>
    /// <param name="scheme">What the proxy asks for.</param>
    /// <param name="length">The password's digits.</param>
    /// <param name="composed">Whether it is typed in another form than the one the proxy asks for.</param>
    [Theory]
    [InlineData("Basic", 40, false)]
    [InlineData("Basic", 400, false)]
    [InlineData("Basic", 40, true)]
    [InlineData("Basic", 400, true)]
    [InlineData("Digest", 40, false)]
    [InlineData("Digest", 400, false)]
    [InlineData("Digest", 40, true)]
    [InlineData("Digest", 400, true)]
    public void LeavesNothingOnItsStack(string scheme, int length, bool composed)
    {
        Platform.RequireLinuxX64();
        string user = $"user{Random.Shared.Next()}", digits = Convert.ToHexString(RandomNumberGenerator.GetBytes(length / 2));
        using var forms = new Forms(user, digits, "r", composed);
        var authentication = new ProxyAuthentication(new Uri("http://proxy.example:3128"), new NetworkCredential(user, composed ? Forms.Typed(digits) : digits));
        byte[] challenge = Encoding.ASCII.GetBytes($"{scheme} realm=\"r\"{(scheme == "Digest" ? ", nonce=\"n\", qop=\"auth\"" : "")}{(composed ? ", charset=\"UTF-8\"" : "")}");
        int answered = 0;
        bool searched = false;
        var thread = new Thread(() =>
        {
            Volatile.Write(ref answered, Answer(authentication, challenge));
            while (!Volatile.Read(ref searched))
            {
                // (no call: it would write over what this is about)
            }
        }) { IsBackground = true };
        thread.Start();
        try
        {
            Assert.True(SpinWait.SpinUntil(() => Volatile.Read(ref answered) != 0, 20_000));
            forms.AssertNone();
        }
        finally
        {
            Volatile.Write(ref searched, true);
        }

        thread.Join();
    }

    /// <summary>A program's credentials that take their time.</summary>
    /// <param name="given">What they are.</param>
    private sealed class Slow(NetworkCredential given) : ICredentials
    {
        /// <summary>Set once they were asked for.</summary>
        public ManualResetEventSlim Asked { get; } = new();

        /// <summary>They answer once it is set.</summary>
        public ManualResetEventSlim Answers { get; } = new();

        /// <inheritdoc/>
        public NetworkCredential? GetCredential(Uri uri, string authType)
        {
            Asked.Set();
            Assert.True(Answers.Wait(TimeSpan.FromSeconds(30)));
            return given;
        }
    }

    /// <summary>A dial that ends while its answer is being worked out: the answer finds nobody, and the session that was made for it is wiped there and then, not when the garbage collector comes by, which is kept away meanwhile.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task LeavesNoSessionOfADialThatIsOver()
    {
        Platform.RequireLinuxX64();
        string user = $"user{Random.Shared.Next()}", password = Convert.ToHexString(RandomNumberGenerator.GetBytes(20));
        using var forms = new Forms(user, password, "r");
        var slow = new Slow(new NetworkCredential(user, password));
        var authentication = new ProxyAuthentication(new Uri("http://proxy.example:3128"), slow);
        _ = await authentication.AnswerTunnelAsync(new TunnelQuestion("a.example:443", 1, 0, 0, [], false, []), Ends);
        Task<byte[]?> late = Task.Run(() => authentication.AnswerTunnelAsync(new TunnelQuestion("a.example:443", 2, 1, 407, ["Digest realm=\"r\", nonce=\"n\", qop=\"auth\""u8.ToArray()], true, []), Ends).AsTask(), Ends);
        Assert.True(slow.Asked.Wait(TimeSpan.FromSeconds(30), Ends));
        Assert.True(authentication.TunnelOver(new TunnelEnd(2, 0, [], [])));
        bool alone = GC.TryStartNoGCRegion(100_000_000);
        try
        {
            slow.Answers.Set();
            CryptographicOperations.ZeroMemory(await late);
            forms.AssertNone();
        }
        finally
        {
            if (alone && GCSettings.LatencyMode == GCLatencyMode.NoGCRegion)
            {
                GC.EndNoGCRegion();
            }
        }
    }

    /// <summary>Makes a session, sees that it is there, and forgets it: in a method of its own, whose frame is gone when it is looked for again.</summary>
    /// <param name="user">The user.</param>
    /// <param name="password">The password.</param>
    /// <param name="forms">The search.</param>
    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void Forget(string user, string password, Forms forms)
    {
        Session? session = Session.Create(new AuthenticationHelper.AuthenticationChallenge(AuthenticationHelper.AuthenticationType.Digest, new NetworkCredential(user, password), "realm=\"r\", nonce=\"n\""u8.ToArray(), 0), composed: false);
        Assert.NotEmpty(forms.Search());
        GC.KeepAlive(session);
    }

    /// <summary>A Digest session that nobody let go, of a handler that nobody disposed, is wiped when the garbage collector finds it.</summary>
    [Fact]
    public void WipesASessionThatNobodyLetGo()
    {
        Platform.RequireLinuxX64();
        string user = $"user{Random.Shared.Next()}", password = Convert.ToHexString(RandomNumberGenerator.GetBytes(20));
        using var forms = new Forms(user, password, "r");
        Forget(user, password, forms);
        GC.Collect();
        GC.WaitForPendingFinalizers();
        forms.AssertNone();
    }

    /// <summary>Sessions and conversations by the hundred leave no native memory behind: Digest's, one for each request without PreAuthenticate, those that a next nonce replaced, and NTLM's with its connection; and no connection either.</summary>
    /// <param name="which">Whose handler.</param>
    /// <param name="scheme">What the server asks for.</param>
    /// <param name="kept">With PreAuthenticate.</param>
    /// <returns>The test.</returns>
    /// <remarks>
    /// <para>
    /// The median of fifteen rounds is the handler's. The rest is .NET's runtime, whose compiler takes the heap by the megabyte in the first rounds and gives it back as it likes, whichever handler runs. (Until 2026-12-25 the smallest of five rounds
    /// was judged, after two: on CI the compiler was at work in all five; and one large gift back would have hidden any leak.)
    /// </para>
    /// <para>
    /// The heap is read once a round, at its end, and what a round added is the difference to the last one's end. Read before a round and again after it, it had grown by 23,000 octets each time on a busy machine, and by 100,000 under a tool that slows
    /// malloc down, though after 4,500 conversations it stood where it had begun: the server here has a thread for each connection, and what the runtime keeps of a hundred that have ended it frees a moment after the round. The reading behind the round came before that
    /// moment, the next one's first behind it.
    /// </para>
    /// </remarks>
    [Theory]
    [InlineData(SideBySideHandler.Workers, "Digest", false)]
    [InlineData(SideBySideHandler.Workers, "Digest", true)]
    [InlineData(SideBySideHandler.Workers, "NTLM", false)]
    [InlineData(SideBySideHandler.Blocking, "Digest", false)]
    [InlineData(SideBySideHandler.Blocking, "Digest", true)]
    [InlineData(SideBySideHandler.Blocking, "NTLM", false)]
    public async Task KeepsNothingOfItsSessionsAndConversations(SideBySideHandler which, string scheme, bool kept)
    {
        Platform.RequireLinuxX64();
        HttpClientNegotiateTests.UseManagedNtlm();
        // (NTLM's connection closes behind its last message, the third on it, so that each request has a conversation of its own; and each of Digest's answers names the next nonce, so that a kept session is another one after each request)
        var guard = new NtlmGuard("NTLM") { ClosesWith = 3 };
        int nonces = 0;
        UpstreamReply Converse(UpstreamRequest r)
        {
            (string text, bool close) = guard.Text(r.Connection, r.Index, r.Header("Authorization"), r.Target);
            return UpstreamReply.Raw(close ? text.Replace("\r\nContent-Length", "\r\nConnection: close\r\nContent-Length", StringComparison.Ordinal) : text, close);
        }

        UpstreamReply Answer(UpstreamRequest r) => scheme == "NTLM"
            ? Converse(r)
            : r.Header("Authorization") is null
                ? UpstreamReply.Raw($"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Digest realm=\"r\", nonce=\"n{Interlocked.Increment(ref nonces)}\", qop=\"auth\"\r\nContent-Length: 0\r\n\r\n")
                : UpstreamReply.Raw($"HTTP/1.1 200 OK\r\nAuthentication-Info: nextnonce=\"n{Interlocked.Increment(ref nonces)}\"\r\nContent-Length: 2\r\n\r\nin");
        using var server = new ScriptedUpstream(Answer);
        using HttpClient client = SideBySide.Client(which, h => (h.Credentials, h.PreAuthenticate, h.MaxConnectionsPerServer) = (new NetworkCredential("rightusername", "rightpassword", "rightdomain"), kept, 4));
        var address = new Uri($"http://127.0.0.1:{server.Port}/");
        async Task Round()
        {
            for (int i = 0; i < 25; i++)
            {
                foreach (string text in await Task.WhenAll(Enumerable.Range(0, 4).Select(_ => client.GetStringAsync(address, Ends))))
                {
                    Assert.Equal("in", text);
                }
            }

            server.Requests.Clear();
            GC.Collect();
            GC.WaitForPendingFinalizers();
        }

        for (int i = 0; i < 8; i++)
        {
            await Round();
        }

        // (a session is some 700 octets: one left behind by each request would be 70,000 a round)
        const int Most = 20_000;
        long usual = long.MaxValue;
        // (up to three times, for a slow machine may be compiling still; what leaks does so each time)
        for (int times = 0; times < 3 && usual >= Most; times++)
        {
            long[] grown = new long[15];
            await Round();
            long last = (long)Native.HeapInUse();
            for (int i = 0; i < grown.Length; i++)
            {
                await Round();
                long now = (long)Native.HeapInUse();
                (grown[i], last) = (now - last, now);
            }

            Array.Sort(grown);
            usual = grown[grown.Length / 2];
        }

        Assert.True(usual < Most, $"the heap grows by {usual} octets in a round of 100 requests, as the median of fifteen has it");
    }
}
