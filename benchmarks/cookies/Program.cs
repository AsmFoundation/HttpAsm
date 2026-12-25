// cookies-bench - what a client pays for cookies and redirects: libhttpasm.so's store and rules against .NET's CookieContainer and Uri.
//
// Usage: cookies-bench [--library LABEL=PATH]... [--rounds N] [--ms N] [--threads N,N] [--only TEXT] [--markdown FILE]
//   --library   a libhttpasm.so, named in the report; several run in the same rounds, so that a rival build is a rival contender. Default: httpasm, the one beside the program
//   --rounds    how many times each contender runs, each round in a new order (21)
//   --ms        how long one run takes, about (40)
//   --threads   the thread counts (1,4)
//   --only      the scenarios whose name holds this text
//   --markdown  writes the report there too
//
// Each scenario checks first that every contender gives the same answer. A thread stays on a CPU of its own, of those the process may use.
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Runtime.InteropServices;
using System.Text;

namespace HttpAsm.Benchmarks.Cookies;

/// <summary>httpasm_cookie_request (httpasm.h).</summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct CookieRequest
{
    /// <summary>The URI's host.</summary>
    public byte* Host;

    /// <summary>Its path and query.</summary>
    public byte* Target;

    /// <summary>The host's octets.</summary>
    public uint HostLength;

    /// <summary>The target's.</summary>
    public uint TargetLength;

    /// <summary>ms since 1970.</summary>
    public long Now;

    /// <summary>2: over https.</summary>
    public uint Flags;

    /// <summary>Zero.</summary>
    public uint Reserved;
}

/// <summary>httpasm_redirect (httpasm.h).</summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct Redirect
{
    /// <summary>In: the request's URI.</summary>
    public byte* Uri;

    /// <summary>In: the Location.</summary>
    public byte* Location;

    /// <summary>In: the room for the next URI.</summary>
    public byte* Next;

    /// <summary>In: the URI's octets, the Location's, the room's, and the content's flags.</summary>
    public uint UriLength, LocationLength, NextCapacity, Flags;

    /// <summary>In: the answer's status, the request's method.</summary>
    public ushort Status, Method;

    /// <summary>In: the redirects before, and at most.</summary>
    public uint Followed, Most;

    /// <summary>Out: the next URI's octets, and what it is.</summary>
    public uint NextLength, NextFlags;

    /// <summary>Out: the next method and port.</summary>
    public ushort NextMethod, NextPort;

    /// <summary>Out: where its parts lie.</summary>
    public uint Authority, AuthorityLength, HostLength, Target, TargetLength, Reserved;
}

/// <summary>One libhttpasm.so and its functions, called as a P/Invoke of blittable arguments is: with the runtime's transition round each call.</summary>
/// <param name="label">Its name in the report.</param>
/// <param name="path">The file.</param>
internal sealed unsafe class Library(string label, string path)
{
    /// <summary>The loaded library.</summary>
    private readonly nint handle = NativeLibrary.Load(Path.GetFullPath(path));

    /// <summary>Its name in the report.</summary>
    public string Label => label;

    /// <summary>One of its functions.</summary>
    /// <param name="name">The export.</param>
    /// <returns>Its address.</returns>
    private nint Export(string name) => NativeLibrary.GetExport(handle, name);

    /// <summary>httpasm_cookies_create.</summary>
    public delegate* unmanaged<void*, int*, nint> Create => (delegate* unmanaged<void*, int*, nint>)Export("httpasm_cookies_create");

    /// <summary>httpasm_cookies_count: two loads and a return, so without the runtime's transition, whose cost would be most of it.</summary>
    public delegate* unmanaged[SuppressGCTransition]<nint, uint> Count => (delegate* unmanaged[SuppressGCTransition]<nint, uint>)Export("httpasm_cookies_count");

    /// <summary>httpasm_cookies_receive.</summary>
    public delegate* unmanaged<nint, CookieRequest*, byte*, nuint, int> Receive => (delegate* unmanaged<nint, CookieRequest*, byte*, nuint, int>)Export("httpasm_cookies_receive");

    /// <summary>httpasm_cookies_write.</summary>
    public delegate* unmanaged<nint, CookieRequest*, byte*, nuint, long> Write => (delegate* unmanaged<nint, CookieRequest*, byte*, nuint, long>)Export("httpasm_cookies_write");

    /// <summary>httpasm_redirect_next.</summary>
    public delegate* unmanaged<Redirect*, int> Next => (delegate* unmanaged<Redirect*, int>)Export("httpasm_redirect_next");
}

/// <summary>What runs in a scenario: one implementation, ready.</summary>
/// <param name="Label">Its name.</param>
/// <param name="Run">So many operations on the calling thread; returns something that depends on every one.</param>
/// <param name="Answer">What one operation answers, for the contenders to be compared.</param>
internal sealed record Contender(string Label, Func<int, long> Run, Func<string> Answer);

/// <summary>One thing that is measured.</summary>
/// <param name="Name">Its name.</param>
/// <param name="What">What one operation is.</param>
/// <param name="Contenders">Who does it; the first is the baseline of the ratios.</param>
/// <param name="Beside">What another thread does all the while, when there are several; null: nothing.</param>
internal sealed record Scenario(string Name, string What, List<Contender> Contenders, Func<string, Func<int, long>>? Beside = null);

/// <summary>The threads of a run, each on a CPU of its own, started together.</summary>
internal sealed class Crew : IDisposable
{
    /// <summary>Where a run begins and ends: the threads and who asked for it.</summary>
    private readonly Barrier barrier;

    /// <summary>The threads.</summary>
    private readonly Thread[] threads;

    /// <summary>What they do in this run; null: they end.</summary>
    private Func<int, long>? work;

    /// <summary>What the last one does instead, until the others are done.</summary>
    private Func<int, long>? beside;

    /// <summary>How many operations each does.</summary>
    private int count;

    /// <summary>How many of them still work.</summary>
    private int busy;

    /// <summary>Set for as long as some work.</summary>
    private volatile bool running;

    /// <summary>What their operations came to: kept, so that none is left out.</summary>
    private long sum;

    /// <summary>When the last of them was done.</summary>
    private long end;

    /// <summary>Starts them.</summary>
    /// <param name="size">How many.</param>
    /// <param name="cpus">The CPUs, one each.</param>
    public Crew(int size, int[] cpus)
    {
        barrier = new Barrier(size + 1);
        threads = [.. Enumerable.Range(0, size).Select(i => new Thread(() => Work(i, cpus[i % cpus.Length])) { IsBackground = true })];
        foreach (Thread thread in threads)
        {
            thread.Start();
        }
    }

    /// <summary>The threads' number.</summary>
    public int Size => threads.Length;

    /// <summary>sched_setaffinity(2) for the calling thread.</summary>
    /// <param name="thread">0: the caller.</param>
    /// <param name="size">The mask's octets.</param>
    /// <param name="mask">The mask.</param>
    /// <returns>0, or -1.</returns>
    [DllImport("libc", SetLastError = true)]
    private static extern unsafe int sched_setaffinity(int thread, nint size, ulong* mask);

    /// <summary>sched_getaffinity(2): the CPUs the process may use.</summary>
    /// <param name="thread">0: the caller.</param>
    /// <param name="size">The mask's octets.</param>
    /// <param name="mask">Receives the mask.</param>
    /// <returns>0, or -1.</returns>
    [DllImport("libc", SetLastError = true)]
    private static extern unsafe int sched_getaffinity(int thread, nint size, ulong* mask);

    /// <summary>The CPUs the calling thread may use.</summary>
    /// <returns>Their numbers.</returns>
    public static unsafe int[] Cpus()
    {
        ulong* mask = stackalloc ulong[16];
        new Span<ulong>(mask, 16).Clear();
        _ = sched_getaffinity(0, 128, mask);
        var cpus = new List<int>();
        for (int cpu = 0; cpu < 1024; cpu++)
        {
            if ((mask[cpu / 64] >> (cpu % 64) & 1) != 0)
            {
                cpus.Add(cpu);
            }
        }

        return [.. cpus];
    }

    /// <summary>Holds the calling thread on one CPU.</summary>
    /// <param name="cpu">The CPU.</param>
    public static unsafe void Pin(int cpu)
    {
        ulong* mask = stackalloc ulong[16];
        new Span<ulong>(mask, 16).Clear();
        mask[cpu / 64] = 1UL << (cpu % 64);
        _ = sched_setaffinity(0, 128, mask);
    }

    /// <summary>One thread's life: a run after each start, until there is nothing to run.</summary>
    /// <param name="index">Its number.</param>
    /// <param name="cpu">Its CPU.</param>
    private void Work(int index, int cpu)
    {
        Pin(cpu);
        while (true)
        {
            barrier.SignalAndWait();
            if (work is null)
            {
                return;
            }

            long done = 0;
            if (beside is not null && index == Size - 1)
            {
                while (running)
                {
                    done += beside(16);
                }
            }
            else
            {
                done = work(count);
                if (Interlocked.Decrement(ref busy) == 0)
                {
                    end = Stopwatch.GetTimestamp();
                    running = false;
                }
            }

            Interlocked.Add(ref sum, done);
            barrier.SignalAndWait();
        }
    }

    /// <summary>One run.</summary>
    /// <param name="what">What each thread does.</param>
    /// <param name="also">What the last one does instead, all the while; null: the same.</param>
    /// <param name="operations">How many each does.</param>
    /// <returns>The ns an operation took a thread: from the start to the last one's end, over the operations of one.</returns>
    public double Run(Func<int, long> what, Func<int, long>? also, int operations)
    {
        (work, beside, count, busy, running) = (what, also, operations, also is null ? Size : Size - 1, true);
        long start = Stopwatch.GetTimestamp();
        barrier.SignalAndWait();
        barrier.SignalAndWait();
        return Stopwatch.GetElapsedTime(start, end).TotalNanoseconds / operations;
    }

    /// <summary>Ends the threads.</summary>
    public void Dispose()
    {
        work = null;
        barrier.SignalAndWait();
        foreach (Thread thread in threads)
        {
            thread.Join();
        }

        barrier.Dispose();
    }
}

/// <summary>The program.</summary>
internal static unsafe class Program
{
    /// <summary>The host of the requests.</summary>
    private const string Host = "www.example.com";

    /// <summary>Their target.</summary>
    private const string Target = "/shop/items/4711?color=teal";

    /// <summary>Where a site sends whoever has to sign in: OpenID Connect's parameters, a state and a nonce as frameworks make them.</summary>
    private static readonly string SignIn = "https://login.example.com/common/oauth2/v2.0/authorize?client_id=6731de76-14a6-49ae-97bc-6eba6914391e"
        + "&redirect_uri=https%3A%2F%2Fwww.example.com%2Fsignin-oidc&response_type=code&scope=openid%20profile%20offline_access&response_mode=form_post"
        + $"&code_challenge={Random64(43, 1)}&code_challenge_method=S256&nonce=638{Random64(96, 2)}&state=CfDJ8{Random64(320, 3)}";

    /// <summary>Octets of a text that looks random, the same in every run: base64url's alphabet.</summary>
    /// <param name="length">How many.</param>
    /// <param name="seed">Which text.</param>
    /// <returns>The text.</returns>
    private static string Random64(int length, int seed)
    {
        var random = new Random(seed);
        return string.Concat(Enumerable.Range(0, length).Select(_ => "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"[random.Next(64)]));
    }

    /// <summary>Memory that stays where it is, for as long as the process.</summary>
    /// <param name="text">What it holds, Latin-1.</param>
    /// <param name="room">More octets behind that.</param>
    /// <returns>Its first octet.</returns>
    private static byte* Keep(string text, int room = 0)
    {
        byte* at = (byte*)NativeMemory.AllocZeroed((nuint)(text.Length + room + 1));
        Encoding.Latin1.GetBytes(text, new Span<byte>(at, text.Length));
        return at;
    }

    /// <summary>The caller's clock, ms since 1970, which httpasm_cookies_write is given and the container asks itself: part of what is measured.</summary>
    private static long Now => DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();

    /// <summary>The cookies a store holds in a scenario: names and values of the sizes sites use.</summary>
    /// <param name="mine">How many are for the request.</param>
    /// <param name="others">How many are other hosts'.</param>
    /// <returns>Each with the URI it comes from.</returns>
    private static IEnumerable<(string Uri, string Value)> Jar(int mine, int others)
    {
        for (int i = 0; i < mine; i++)
        {
            string value = Convert.ToHexString(BitConverter.GetBytes(0x9E3779B97F4A7C15 * (ulong)(i + 1)));
            yield return ($"https://{Host}/", $"cookie{i}={value}{value}; Path=/; Secure{(i % 2 == 0 ? "; Domain=example.com" : "")}; Max-Age=86400");
        }

        for (int i = 0; i < others; i++)
        {
            yield return ($"https://host{i}.example.org/", $"other{i}=0123456789abcdef; Path=/");
        }
    }

    /// <summary>The set-cookie value that comes again and again: a session's, a new value each time.</summary>
    /// <param name="i">Its number.</param>
    /// <returns>The value.</returns>
    private static string Session(int i) => $"cookie0={i:x8}{~i:x8}{i:x8}{~i:x8}; Path=/; Secure; Domain=example.com; Max-Age=86400";

    /// <summary>The value that takes it back, as when somebody signs out.</summary>
    private const string Gone = "cookie0=; Path=/; Secure; Domain=example.com; Max-Age=0";

    /// <summary>A container with a scenario's cookies, its limits no lower than the store's.</summary>
    /// <param name="mine">The request's.</param>
    /// <param name="others">Other hosts'.</param>
    /// <returns>The container.</returns>
    private static CookieContainer Container(int mine, int others)
    {
        var container = new CookieContainer(3000, 180, 4096);
        foreach ((string uri, string value) in Jar(mine, others))
        {
            container.SetCookies(new Uri(uri), value);
        }

        return container;
    }

    /// <summary>A store of a library's with a scenario's cookies.</summary>
    /// <param name="library">The library.</param>
    /// <param name="mine">The request's.</param>
    /// <param name="others">Other hosts'.</param>
    /// <returns>The store; it lives as long as the process.</returns>
    /// <exception cref="InvalidOperationException">There is no store, or it refused a cookie.</exception>
    private static nint Store(Library library, int mine, int others)
    {
        int error = 0;
        nint store = library.Create(null, &error);
        foreach ((string uri, string value) in Jar(mine, others))
        {
            string host = new Uri(uri).Host;
            var from = new CookieRequest { Host = Keep(host), HostLength = (uint)host.Length, Target = Keep("/"), TargetLength = 1, Now = Now, Flags = 2 };
            if (store == 0 || library.Receive(store, &from, Keep(value), (nuint)value.Length) != 0)
            {
                throw new InvalidOperationException($"{library.Label}: {error}, {value}");
            }
        }

        return store;
    }

    /// <summary>The Cookie value of a request.</summary>
    /// <param name="libraries">The libraries.</param>
    /// <param name="name">The scenario's name.</param>
    /// <param name="what">What it is.</param>
    /// <param name="mine">How many cookies the request has.</param>
    /// <param name="others">How many others there are.</param>
    /// <param name="writes">Whether another thread receives a cookie all the while.</param>
    /// <returns>The scenario.</returns>
    private static Scenario Write(List<Library> libraries, string name, string what, int mine, int others, bool writes = false)
    {
        var uri = new Uri($"https://{Host}{Target}");
        CookieContainer container = Container(mine, others);
        var stores = new Dictionary<string, nint>();
        List<Contender> contenders = [new(".NET", n =>
        {
            long sum = 0;
            for (int i = 0; i < n; i++)
            {
                sum += container.GetCookieHeader(uri).Length;
            }

            return sum;
        }, () => container.GetCookieHeader(uri))];
        byte* host = Keep(Host), target = Keep(Target);
        foreach (Library library in libraries)
        {
            nint store = Store(library, mine, others);
            stores[library.Label] = store;
            contenders.Add(new(library.Label, n =>
            {
                byte* room = stackalloc byte[8192];
                var write = library.Write;
                var count = library.Count;
                long sum = 0;
                for (int i = 0; i < n; i++)
                {
                    // (a store without a cookie needs no clock: as a handler asks)
                    if (count(store) == 0)
                    {
                        sum++;
                        continue;
                    }

                    var to = new CookieRequest { Host = host, HostLength = (uint)Host.Length, Target = target, TargetLength = (uint)Target.Length, Now = Now, Flags = 2 };
                    sum += write(store, &to, room, 8192);
                }

                return sum;
            }, () =>
            {
                byte* room = stackalloc byte[8192];
                var to = new CookieRequest { Host = host, HostLength = (uint)Host.Length, Target = target, TargetLength = (uint)Target.Length, Now = Now, Flags = 2 };
                return Encoding.Latin1.GetString(room, (int)library.Write(store, &to, room, 8192));
            }));
        }

        return new Scenario(name, what, contenders, !writes ? null : label => label == ".NET" ? Receiving(container) : Receiving(libraries.Single(l => l.Label == label), stores[label]));
    }

    /// <summary>One Set-Cookie value after another into a container, as .NET's handler gives them.</summary>
    /// <param name="container">The container.</param>
    /// <param name="back">Whether each is taken back at once, by a value of its own that belongs to the operation.</param>
    /// <returns>The work.</returns>
    private static Func<int, long> Receiving(CookieContainer container, bool back = false)
    {
        var from = new Uri($"https://{Host}{Target}");
        string[] values = [.. Enumerable.Range(0, 64).Select(Session)];
        return n =>
        {
            for (int i = 0; i < n; i++)
            {
                container.SetCookies(from, values[i % 64]);
                if (back)
                {
                    container.SetCookies(from, Gone);
                }
            }

            return n;
        };
    }

    /// <summary>The same into a library's store.</summary>
    /// <param name="library">The library.</param>
    /// <param name="store">The store.</param>
    /// <param name="back">Whether each is taken back at once.</param>
    /// <returns>The work.</returns>
    private static Func<int, long> Receiving(Library library, nint store, bool back = false)
    {
        byte* host = Keep(Host), target = Keep(Target), gone = Keep(Gone);
        nint[] values = [.. Enumerable.Range(0, 64).Select(i => (nint)Keep(Session(i)))];
        int length = Session(0).Length;
        return n =>
        {
            var receive = library.Receive;
            long sum = 0;
            for (int i = 0; i < n; i++)
            {
                var from = new CookieRequest { Host = host, HostLength = (uint)Host.Length, Target = target, TargetLength = (uint)Target.Length, Now = Now, Flags = 2 };
                sum += receive(store, &from, (byte*)values[i % 64], (nuint)length);
                if (back)
                {
                    from.Now = Now;         // (an answer of its own, whose caller asks the clock again)
                    sum += receive(store, &from, gone, (nuint)Gone.Length);
                }
            }

            return sum;
        };
    }

    /// <summary>One Set-Cookie value of an answer, which takes the place of the cookie it set before; or, where the host has none, one that sets it and one that takes it back.</summary>
    /// <param name="libraries">The libraries.</param>
    /// <param name="name">The scenario's name.</param>
    /// <param name="what">What it is.</param>
    /// <param name="mine">How many cookies the host has.</param>
    /// <returns>The scenario.</returns>
    private static Scenario Receive(List<Library> libraries, string name, string what, int mine)
    {
        CookieContainer container = Container(mine, 0);
        Uri from = new($"https://{Host}/");
        List<Contender> contenders = [new(".NET", Receiving(container, mine == 0), () =>
            {
                container.SetCookies(from, Session(0));
                string there = container.GetCookieHeader(from);
                if (mine > 0)
                {
                    return there;
                }

                container.SetCookies(from, Gone);
                return $"{there}, then \"{container.GetCookieHeader(from)}\" of {container.Count}";
            })];
        byte* host = Keep(Host), target = Keep("/"), session = Keep(Session(0)), gone = Keep(Gone);
        foreach (Library library in libraries)
        {
            nint store = Store(library, mine, 0);
            contenders.Add(new(library.Label, Receiving(library, store, mine == 0), () =>
            {
                byte* room = stackalloc byte[8192];
                var at = new CookieRequest { Host = host, HostLength = (uint)Host.Length, Target = target, TargetLength = 1, Now = Now, Flags = 2 };
                _ = library.Receive(store, &at, session, (nuint)Session(0).Length);
                string there = Encoding.Latin1.GetString(room, (int)library.Write(store, &at, room, 8192));
                if (mine > 0)
                {
                    return there;
                }

                _ = library.Receive(store, &at, gone, (nuint)Gone.Length);
                return $"{there}, then \"{Encoding.Latin1.GetString(room, (int)library.Write(store, &at, room, 8192))}\" of {library.Count(store)}";
            }));
        }

        return new Scenario(name, what, contenders);
    }

    /// <summary>What follows a 302: .NET's Uri as its RedirectHandler uses it, and the parts the next request is written from, against httpasm_redirect_next.</summary>
    /// <param name="libraries">The libraries.</param>
    /// <param name="name">The scenario's name.</param>
    /// <param name="location">The Location.</param>
    /// <param name="fragment">The request's own fragment, with its "#", which a Location without one takes along; "" as most requests: .NET then parses a URI once instead of twice.</param>
    /// <returns>The scenario.</returns>
    private static Scenario Follow(List<Library> libraries, string name, string location, string fragment = "")
    {
        string asked = $"https://{Host}{Target}{fragment}";
        var uri = new Uri(asked);
        List<Contender> contenders = [new(".NET", n =>
        {
            long sum = 0;
            for (int i = 0; i < n; i++)
            {
                Uri next = Resolve(uri, location)!;
                sum += next.IdnHost.Length + next.Port + next.PathAndQuery.Length;
            }

            return sum;
        }, () => Resolve(uri, location)!.AbsoluteUri)];
        byte* from = Keep(asked), to = Keep(location);
        foreach (Library library in libraries)
        {
            contenders.Add(new(library.Label, n =>
            {
                byte* room = stackalloc byte[4096];
                var next = library.Next;
                long sum = 0;
                for (int i = 0; i < n; i++)
                {
                    var redirect = new Redirect { Uri = from, UriLength = (uint)asked.Length, Location = to, LocationLength = (uint)location.Length, Next = room, NextCapacity = 4096, Status = 302, Method = 1 };
                    sum += next(&redirect) + redirect.TargetLength;
                }

                return sum;
            }, () =>
            {
                byte* room = stackalloc byte[4096];
                var redirect = new Redirect { Uri = from, UriLength = (uint)asked.Length, Location = to, LocationLength = (uint)location.Length, Next = room, NextCapacity = 4096, Status = 302, Method = 1 };
                return library.Next(&redirect) != 1 ? "not followed" : Encoding.Latin1.GetString(room, (int)redirect.NextLength);
            }));
        }

        return new Scenario(name, $"a 302 from {asked} to {(location.Length < 100 ? location : $"{location[..60]}..., {location.Length} octets")}", contenders);
    }

    /// <summary>What dotnet/runtime's RedirectHandler.GetUriForRedirect does with a Location, by the public API it uses (release/10.0).</summary>
    /// <param name="asked">The request's URI.</param>
    /// <param name="text">The Location.</param>
    /// <returns>The next URI, or null.</returns>
    private static Uri? Resolve(Uri asked, string text)
    {
        if (!Uri.TryCreate(text, UriKind.RelativeOrAbsolute, out Uri? location))
        {
            return null;
        }

        if (!location.IsAbsoluteUri)
        {
            location = new Uri(asked, location);
        }

        string fragment = asked.Fragment;
        if (!string.IsNullOrEmpty(fragment) && string.IsNullOrEmpty(location.Fragment))
        {
            location = new UriBuilder(location) { Fragment = fragment }.Uri;
        }

        return location.Scheme is "http" or "https" && !(asked.Scheme == "https" && location.Scheme == "http") ? location : null;
    }

    /// <summary>A sorted list's middle.</summary>
    /// <param name="values">The values, sorted.</param>
    /// <returns>The median.</returns>
    private static double Median(IReadOnlyList<double> values) => values.Count % 2 == 1 ? values[values.Count / 2] : (values[(values.Count / 2) - 1] + values[values.Count / 2]) / 2;

    /// <summary>Runs what the arguments ask for (the file's head).</summary>
    /// <param name="args">The arguments.</param>
    /// <returns>0; 1: contenders that answer differently; 2: wrong arguments.</returns>
    public static int Main(string[] args)
    {
        List<Library> libraries = [];
        int rounds = 21, ms = 40;
        int[] sizes = [1, 4];
        string only = "";
        string? markdown = null;
        for (int i = 0; i + 1 < args.Length; i += 2)
        {
            switch (args[i])
            {
                case "--library":
                    string[] sides = args[i + 1].Split('=', 2);
                    libraries.Add(new Library(sides[0], sides[1]));
                    break;
                case "--rounds":
                    rounds = int.Parse(args[i + 1], CultureInfo.InvariantCulture);
                    break;
                case "--ms":
                    ms = int.Parse(args[i + 1], CultureInfo.InvariantCulture);
                    break;
                case "--threads":
                    sizes = [.. args[i + 1].Split(',').Select(s => int.Parse(s, CultureInfo.InvariantCulture))];
                    break;
                case "--only":
                    only = args[i + 1];
                    break;
                case "--markdown":
                    markdown = args[i + 1];
                    break;
                default:
                    Console.Error.WriteLine($"cookies-bench: {args[i]}?");
                    return 2;
            }
        }

        if (libraries.Count == 0)
        {
            libraries.Add(new Library("httpasm", Path.Combine(AppContext.BaseDirectory, "libhttpasm.so")));
        }

        int[] cpus = Crew.Cpus();
        List<Func<Scenario>> all =
        [
            () => Write(libraries, "write, empty", "a request's Cookie value from a store without a cookie", 0, 0),
            () => Write(libraries, "write, none of 100", "... from one with 100 cookies of other hosts", 0, 100),
            () => Write(libraries, "write, 1", "... with 1 cookie for the request", 1, 0),
            () => Write(libraries, "write, 10", "... with 10", 10, 0),
            () => Write(libraries, "write, 100", "... with 100", 100, 0),
            () => Write(libraries, "write, 10, received", "... with 10, while the last thread receives new values of one of them without a pause", 10, 0, true),
            () => Receive(libraries, "receive, 0", "two Set-Cookie values: one sets the host's first cookie, one takes it back", 0),
            () => Receive(libraries, "receive, 1", "a Set-Cookie value that takes the place of the host's 1 cookie", 1),
            () => Receive(libraries, "receive, 10", "... of one of 10", 10),
            () => Receive(libraries, "receive, 100", "... of one of 100", 100),
            () => Follow(libraries, "redirect, path", "/login?next=%2Fshop"),
            () => Follow(libraries, "redirect, relative", "../4712/reviews"),
            () => Follow(libraries, "redirect, absolute", "https://accounts.example.com/sign-in?from=www&state=0123456789abcdef"),
            () => Follow(libraries, "redirect, fragment", "/login?next=%2Fshop", "#reviews"),
            () => Follow(libraries, "redirect, long", SignIn),
        ];
        var report = new StringBuilder();
        report.AppendLine(CultureInfo.InvariantCulture, $".NET {Environment.Version}, {rounds} rounds of about {ms} ms a contender, each round in a new order; a thread on each of CPU {string.Join(", ", cpus)}; {Processor()}.");
        report.AppendLine();
        report.AppendLine("| scenario | threads | contender | ns an operation (median, least to most) | × faster than .NET (median, least to most) | octets allocated |");
        report.AppendLine("|---|---|---|---|---|---|");
        var random = new Random(1);
        foreach (Func<Scenario> make in all)
        {
            Scenario scenario = make();
            if (!scenario.Name.Contains(only, StringComparison.Ordinal))
            {
                continue;
            }

            // the same answers, or nothing is measured (.NET's order is the store's in these: one domain level first, then the other, so sorted)
            string[] answers = [.. scenario.Contenders.Select(c => string.Join("; ", c.Answer().Split("; ").Order(StringComparer.Ordinal)))];
            if (answers.Any(a => a != answers[0]))
            {
                Console.Error.WriteLine($"{scenario.Name}: the answers differ:\n  {string.Join("\n  ", answers)}");
                return 1;
            }

            foreach (int size in sizes)
            {
                if (scenario.Beside is not null && size < 2)
                {
                    continue;
                }

                using var crew = new Crew(size, cpus);
                var counts = new Dictionary<string, int>();
                var times = scenario.Contenders.ToDictionary(c => c.Label, _ => new List<double>());
                var allocated = new Dictionary<string, double>();
                foreach (Contender contender in scenario.Contenders)
                {
                    // warm: long enough for .NET's optimized code; then as many operations as fill a run
                    double ns = 0;
                    for (int n = 1000, spent = 0; spent < 1500; n = Math.Min(n * 2, 1 << 22))
                    {
                        long start = Stopwatch.GetTimestamp();
                        ns = crew.Run(contender.Run, scenario.Beside?.Invoke(contender.Label), n);
                        spent += (int)Stopwatch.GetElapsedTime(start).TotalMilliseconds + 1;
                    }

                    counts[contender.Label] = Math.Max(1, (int)(ms * 1e6 / ns));
                    long before = GC.GetAllocatedBytesForCurrentThread();
                    contender.Run(1000);
                    allocated[contender.Label] = (GC.GetAllocatedBytesForCurrentThread() - before) / 1000.0;
                }

                for (int round = 0; round < rounds; round++)
                {
                    foreach (Contender contender in scenario.Contenders.OrderBy(_ => random.Next()).ToList())
                    {
                        times[contender.Label].Add(crew.Run(contender.Run, scenario.Beside?.Invoke(contender.Label), counts[contender.Label]));
                    }
                }

                foreach (Contender contender in scenario.Contenders)
                {
                    List<double> own = times[contender.Label], first = times[scenario.Contenders[0].Label], sorted = [.. own.Order()];
                    List<double> ratios = [.. own.Zip(first, (o, f) => f / o).Order()];
                    report.AppendLine(CultureInfo.InvariantCulture, $"| {scenario.Name} | {size} | {contender.Label} | {Median(sorted):F1} ({sorted[0]:F1} to {sorted[^1]:F1}) | "
                        + $"{(contender == scenario.Contenders[0] ? "1" : $"{Median(ratios):F2} ({ratios[0]:F2} to {ratios[^1]:F2})")} | {allocated[contender.Label]:F0} |");
                }

                Console.Error.WriteLine($"{scenario.Name}, {size}: done");
            }
        }

        report.AppendLine();
        foreach (Scenario scenario in all.Select(m => m()).Where(s => s.Name.Contains(only, StringComparison.Ordinal)))
        {
            report.AppendLine(CultureInfo.InvariantCulture, $"- **{scenario.Name}:** {scenario.What}.");
        }

        Console.Write(report);
        if (markdown is not null)
        {
            File.WriteAllText(markdown, report.ToString());
        }

        return 0;
    }

    /// <summary>The CPU's name, as the kernel tells it.</summary>
    /// <returns>The name.</returns>
    private static string Processor() =>
        File.ReadLines("/proc/cpuinfo").FirstOrDefault(l => l.StartsWith("model name", StringComparison.Ordinal))?.Split(':', 2)[1].Trim() ?? "an unknown CPU";
}
