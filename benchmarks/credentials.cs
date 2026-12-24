// =============================================================================
// credentials.cs - what HTTP authentication costs a client (M5's client, C5): libhttpasm.so's functions against the code of
// .NET's own handler for the same work, on one core, in paired rounds.
//
// Each case is one piece of work both do, called from C# as a handler calls it; its two sides are first held to each other's
// result, then timed in turns: a sample of ours, one of .NET's, the order changed from round to round. What a case reports is each side's median and range, the
// median and range of the rounds' ratios, and the octets that one call allocates on .NET's heap.
//
//   md5          httpasm_md5 against MD5.HashData, for messages of 16 octets to 16 KiB
//   basic        a user name and a password (strings, as NetworkCredential has them) to the field's value: ours the whole value's octets, .NET's
//                the Base64 string of AuthenticationHelper.SetBasicAuthToken, which its connection has yet to write
//   digest       one request's credentials within an authentication session: httpasm_digest_write against
//                AuthenticationHelper.GetDigestTokenForCredential, which computes everything anew for each request
//   challenge    from the text of a challenge to the first request's credentials: a session made, and one written, against the
//                DigestResponse that .NET parses and the same method. Both draw a cnonce.
//   read         from an answer's WWW-Authenticate values to the challenge to answer: httpasm_auth_choose against HttpResponseHeaders'
//                parsing and a search by scheme, as AuthenticationHelper goes about it
//
// AuthenticationHelper is internal: UnsafeAccessor calls it as it is, without reflection's cost.
//
// Usage (Linux x64, from the repository root, after dotnet build src/HttpAsm/HttpAsm.asmproj -c Release):
//   dotnet build benchmarks/credentials.cs -c Release -o DIR
//   DOTNET_TC_CallCountingDelayMs=0 taskset -c CPU DIR/credentials [--library PATH] [--rounds N] [--sample-us N] [--filter TEXT]
//   (one CPU for the whole process: .NET's own threads share it, as they do in a client on one core)
// Prints a Markdown table. Exit status: 0; 1 when a case's two sides differ; 2 on wrong usage.
// =============================================================================
#:property AllowUnsafeBlocks=true
#:property InvariantGlobalization=true
#:property ServerGarbageCollector=false
#:property ConcurrentGarbageCollection=false

using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

string library = Path.Combine("src", "HttpAsm", "bin", "Release", "libc", "linux-x64", "libhttpasm.so"), filter = "";
int rounds = 41, sample = 4000;
for (int i = 0; i < args.Length; i += 2)
{
    if (i + 1 == args.Length)
    {
        Console.Error.WriteLine("credentials: an option without its value: " + args[i]);
        return 2;
    }

    switch (args[i])
    {
        case "--library": library = args[i + 1]; break;
        case "--rounds": rounds = int.Parse(args[i + 1], CultureInfo.InvariantCulture); break;
        case "--sample-us": sample = int.Parse(args[i + 1], CultureInfo.InvariantCulture); break;
        case "--filter": filter = args[i + 1]; break;
        default: Console.Error.WriteLine("credentials: no option " + args[i]); return 2;
    }
}

Ours.Load(Path.GetFullPath(library));
Console.WriteLine($"{rounds} paired rounds of {sample / 1000.0:0.#} ms a side; .NET {Environment.Version}, tier v{Ours.Tier()}, {Ours.Processor()}");
Console.WriteLine();
Console.WriteLine("| Case | HttpAsm, ns | .NET, ns | .NET's over HttpAsm's | HttpAsm allocates | .NET allocates |");
Console.WriteLine("|---|---:|---:|---:|---:|---:|");
bool same = true;
foreach (Case one in Case.All())
{
    if (!one.Name.Contains(filter, StringComparison.Ordinal))
    {
        continue;
    }

    if (one.Differs() is { } difference)
    {
        Console.Error.WriteLine($"credentials: {one.Name}: the two sides differ: {difference}");
        same = false;
        continue;
    }

    Console.WriteLine(one.Measure(rounds, sample));
}

return same ? 0 : 1;

/// <summary>One piece of work that both sides do, and how it is measured.</summary>
/// <param name="Name">Its name in the table.</param>
/// <param name="HttpAsm">Does it a number of times with the library.</param>
/// <param name="DotNet">Does it a number of times with .NET's code; null where .NET has none.</param>
/// <param name="Differs">Compares the results of one call of each: null when they are the same, else what differs.</param>
internal sealed record Case(string Name, Action<int> HttpAsm, Action<int>? DotNet, Func<string?> Differs)
{
    /// <summary>Times both sides in turns.</summary>
    /// <param name="rounds">The rounds, each a sample of each side.</param>
    /// <param name="sample">A sample's microseconds.</param>
    /// <returns>The table's row.</returns>
    public string Measure(int rounds, int sample)
    {
        int ours = Calibrate(HttpAsm, sample), theirs = DotNet is null ? 0 : Calibrate(DotNet, sample);
        var a = new double[rounds];
        var b = new double[rounds];
        var ratio = new double[rounds];
        for (int i = 0; i < rounds; i++)
        {
            // The order turns with each round: whatever drifts within one falls on both alike.
            if ((i & 1) == 0)
            {
                a[i] = Time(HttpAsm, ours);
            }

            if (DotNet is not null)
            {
                b[i] = Time(DotNet, theirs);
            }

            if ((i & 1) != 0)
            {
                a[i] = Time(HttpAsm, ours);
            }

            ratio[i] = b[i] / a[i];
        }

        return string.Create(CultureInfo.InvariantCulture, $"| {Name} | {Range(a, "0.0")} | {(DotNet is null ? "-" : Range(b, "0.0"))} | {(DotNet is null ? "-" : Range(ratio, "0.00"))} | {Allocated(HttpAsm)} | {(DotNet is null ? "-" : Allocated(DotNet))} |");
    }

    /// <summary>How many calls make a sample: run until the method is compiled for good, and its time is known.</summary>
    /// <param name="work">The side.</param>
    /// <param name="sample">The sample's microseconds.</param>
    /// <returns>The calls.</returns>
    private static int Calibrate(Action<int> work, int sample)
    {
        var warm = Stopwatch.StartNew();
        while (warm.ElapsedMilliseconds < 1200)
        {
            work(200);
        }

        return Math.Max(1, (int)(sample * 1000.0 / Time(work, 2000)));
    }

    /// <summary>One sample.</summary>
    /// <param name="work">The side.</param>
    /// <param name="calls">Its calls.</param>
    /// <returns>A call's nanoseconds.</returns>
    private static double Time(Action<int> work, int calls)
    {
        long start = Stopwatch.GetTimestamp();
        work(calls);
        return Stopwatch.GetElapsedTime(start).TotalNanoseconds / calls;
    }

    /// <summary>The octets a call allocates.</summary>
    /// <param name="work">The side.</param>
    /// <returns>Their count.</returns>
    private static long Allocated(Action<int> work)
    {
        long before = GC.GetAllocatedBytesForCurrentThread();
        work(1000);
        return (GC.GetAllocatedBytesForCurrentThread() - before) / 1000;
    }

    /// <summary>A side's figures as the table has them.</summary>
    /// <param name="values">The rounds'.</param>
    /// <param name="format">A number's format.</param>
    /// <returns>The median, and in brackets the least and the most.</returns>
    private static string Range(double[] values, string format)
    {
        double[] sorted = [.. values.Order()];
        return string.Create(CultureInfo.InvariantCulture, $"{sorted[sorted.Length / 2].ToString(format, CultureInfo.InvariantCulture)} ({sorted[0].ToString(format, CultureInfo.InvariantCulture)} to {sorted[^1].ToString(format, CultureInfo.InvariantCulture)})");
    }

    /// <summary>The user and the password of every case, and the request.</summary>
    private static readonly NetworkCredential Credential = new("Mufasa", "Circle of Life");

    /// <summary>The request-target of every case: RFC 7616's example, with a query.</summary>
    private const string Target = "/dir/index.html?page=2";

    /// <summary>Every case.</summary>
    /// <returns>The cases, in the table's order.</returns>
    public static IEnumerable<Case> All()
    {
        foreach (int length in (int[])[16, 64, 256, 1024, 16384])
        {
            byte[] message = RandomNumberGenerator.GetBytes(length), one = new byte[16], other = new byte[16];
            yield return new Case($"md5, {length} octets", n => Ours.Md5(message, one, n), n =>
            {
                for (int i = 0; i < n; i++)
                {
                    MD5.HashData(message, other);
                }
            }, () =>
            {
                Ours.Md5(message, one, 1);
                return one.AsSpan().SequenceEqual(MD5.HashData(message)) ? null : "the digests";
            });
        }

        yield return new Case("basic", n => Ours.Basic(Credential, n), n =>
        {
            for (int i = 0; i < n; i++)
            {
                Theirs.Basic(Credential);
            }
        }, () => Ours.Basic(Credential, 1) is var ours && ours == "Basic " + Theirs.Basic(Credential) ? null : ours);

        foreach (string algorithm in (string[])["MD5", "SHA-256", "SHA-256-sess", "SHA-512-256"])
        {
            string challenge = $"Digest realm=\"http-auth@example.org\", qop=\"auth, auth-int\", algorithm={algorithm}, nonce=\"7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v\", opaque=\"FQhe/qaU925kfnzjCev0ciny7QMkPqMAFRtzCUYo5tdS\"";
            string parameters = challenge["Digest ".Length..];
            var request = new HttpRequestMessage(HttpMethod.Get, "http://www.example.org" + Target);
            bool known = algorithm != "SHA-512-256";                                    // (.NET answers no such challenge)
            object? parsed = known ? Theirs.Parse(parameters) : null;
            var session = new Ours.Session(challenge, Credential, "AAAAAAAAAAAAAAAA");
            string? Compare()
            {
                if (!known)
                {
                    return null;
                }

                string theirs = Theirs.Digest(null, Credential, request, parsed!).Result!;
                var same = new Ours.Session(challenge, Credential, Regex.Match(theirs, "cnonce=\"([^\"]*)\"").Groups[1].Value);
                string ours = same.Write("GET"u8, Target);
                return Parameters(ours).SequenceEqual(Parameters(theirs)) ? null : ours + "\n" + theirs;
            }

            yield return new Case($"digest, {algorithm}", n => session.Write(Target, n), !known ? null : n =>
            {
                for (int i = 0; i < n; i++)
                {
                    _ = Theirs.Digest(null, Credential, request, parsed!).Result;
                }
            }, Compare);
            yield return new Case($"challenge, {algorithm}", n => Ours.Session.Answer(challenge, Credential, Target, n), !known ? null : n =>
            {
                for (int i = 0; i < n; i++)
                {
                    _ = Theirs.Digest(null, Credential, request, Theirs.Parse(parameters)).Result;
                }
            }, Compare);
        }

        string[] three = ["Negotiate", "NTLM", "Digest realm=\"http-auth@example.org\", qop=\"auth, auth-int\", algorithm=MD5, nonce=\"7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v\", opaque=\"FQhe/qaU925kfnzjCev0ciny7QMkPqMAFRtzCUYo5tdS\", Basic realm=\"http-auth@example.org\""];
        foreach ((string name, string[] values, uint schemes, string scheme) in ((string, string[], uint, string)[])
            [("read, one Basic challenge", ["Basic realm=\"example\""], 1, "Basic"), ("read, Digest among four challenges in three fields", three, 3, "Digest")])
        {
            using var chooser = new Ours.Chooser(values);
            using var answer = new HttpResponseMessage(HttpStatusCode.Unauthorized);
            yield return new Case(name, n => chooser.Choose(schemes, n), n =>
            {
                for (int i = 0; i < n; i++)
                {
                    Theirs.Choose(answer, values, scheme);
                }
            }, () =>
            {
                string ours = chooser.Choose(schemes, 1), theirs = Theirs.Choose(answer, values, scheme)!;
                return ours == theirs ? null : ours + "\n" + theirs;
            });
        }
    }

    /// <summary>A Digest field's parameters, sorted: the two sides write them in different orders.</summary>
    /// <param name="credentials">The value.</param>
    /// <returns>The parameters.</returns>
    private static string[] Parameters(string credentials) => [.. credentials.Replace("Digest ", "", StringComparison.Ordinal).Split(", ").Order(StringComparer.Ordinal)];
}

/// <summary>The code of .NET's handler: AuthenticationHelper's own methods where they compute, its lines where they only pass strings on.</summary>
internal static class Theirs
{
    /// <summary>AuthenticationHelper.GetDigestTokenForCredential: a request's credentials, without the scheme's name.</summary>
    /// <param name="helper">Names the class; null.</param>
    /// <param name="credential">The credential.</param>
    /// <param name="request">The request.</param>
    /// <param name="challenge">The DigestResponse that <see cref="Parse"/> made.</param>
    /// <returns>A task that is done: only the digest of a content would be waited for.</returns>
    [UnsafeAccessor(UnsafeAccessorKind.StaticMethod, Name = "GetDigestTokenForCredential")]
    public static extern Task<string?> Digest([UnsafeAccessorType("System.Net.Http.AuthenticationHelper, System.Net.Http")] object? helper, NetworkCredential credential, HttpRequestMessage request,
        [UnsafeAccessorType("System.Net.Http.AuthenticationHelper+DigestResponse, System.Net.Http")] object challenge);

    /// <summary>new AuthenticationHelper.DigestResponse(challenge): its parameters in a dictionary.</summary>
    /// <param name="challenge">The challenge's parameters.</param>
    /// <returns>The DigestResponse.</returns>
    [UnsafeAccessor(UnsafeAccessorKind.Constructor)]
    [return: UnsafeAccessorType("System.Net.Http.AuthenticationHelper+DigestResponse, System.Net.Http")]
    public static extern object Parse(string challenge);

    /// <summary>What SetBasicAuthToken does before it makes a header of it.</summary>
    /// <param name="credential">The credential, without a domain.</param>
    /// <returns>The Base64 text.</returns>
    public static string Basic(NetworkCredential credential) => Convert.ToBase64String(Encoding.UTF8.GetBytes(credential.UserName + ":" + credential.Password));

    /// <summary>What becomes of an answer's fields until TryGetValidAuthenticationChallengeForScheme has the scheme's challenge.</summary>
    /// <param name="answer">The answer: its fields are set anew.</param>
    /// <param name="values">The WWW-Authenticate values.</param>
    /// <param name="scheme">The scheme.</param>
    /// <returns>The challenge's parameters.</returns>
    public static string? Choose(HttpResponseMessage answer, string[] values, string scheme)
    {
        answer.Headers.Clear();
        foreach (string value in values)
        {
            answer.Headers.TryAddWithoutValidation("WWW-Authenticate", value);
        }

        foreach (AuthenticationHeaderValue one in answer.Headers.WwwAuthenticate)
        {
            if (string.Equals(one.Scheme, scheme, StringComparison.OrdinalIgnoreCase))
            {
                return one.Parameter;
            }
        }

        return null;
    }
}

/// <summary>The library, by function pointers from a path of the caller's: no package between the measurement and the build it is of.</summary>
internal static unsafe class Ours
{
    /// <summary>void httpasm_md5(data, n, digest).</summary>
    private static delegate* unmanaged<byte*, nuint, byte*, void> md5;

    /// <summary>int64_t httpasm_basic_write(out, capacity, user, user_length, password, password_length).</summary>
    private static delegate* unmanaged<byte*, nuint, byte*, nuint, byte*, nuint, long> basicWrite;

    /// <summary>uint32_t httpasm_auth_choose(fields, count, field, schemes, challenge).</summary>
    private static delegate* unmanaged<Field*, uint, uint, uint, Challenge*, uint> authChoose;

    /// <summary>int httpasm_challenge_next(value, length, offset, challenge).</summary>
    private static delegate* unmanaged<byte*, nuint, nuint*, Challenge*, int> challengeNext;

    /// <summary>size_t httpasm_digest_size(challenge, user_length).</summary>
    private static delegate* unmanaged<Challenge*, nuint, nuint> digestSize;

    /// <summary>int httpasm_digest_init(digest, size, challenge, user, user_length, password, password_length, random, random_length).</summary>
    private static delegate* unmanaged<byte*, nuint, Challenge*, byte*, nuint, byte*, nuint, byte*, nuint, int> digestInit;

    /// <summary>int64_t httpasm_digest_write(digest, request, out, capacity).</summary>
    private static delegate* unmanaged<byte*, Request*, byte*, nuint, long> digestWrite;

    /// <summary>void httpasm_digest_wipe(digest).</summary>
    private static delegate* unmanaged<byte*, void> digestWipe;

    /// <summary>int httpasm_random(out, n).</summary>
    private static delegate* unmanaged<byte*, nuint, int> random;

    /// <summary>uint64_t httpasm_cpu_features().</summary>
    private static delegate* unmanaged<ulong> features;

    /// <summary>httpasm_field (32 octets).</summary>
    private struct Field
    {
        /// <summary>The name's octets: not looked at, the id says it.</summary>
        public byte* Name;

        /// <summary>The value's octets.</summary>
        public byte* Value;

        /// <summary>The name's length.</summary>
        public uint NameLength;

        /// <summary>The value's length.</summary>
        public uint ValueLength;

        /// <summary>The field's id.</summary>
        public ushort Id;

        /// <summary>Its flags.</summary>
        public ushort Flags;

        /// <summary>The structure's last octets.</summary>
        public uint Reserved;
    }

    /// <summary>httpasm_challenge (32 octets).</summary>
    private struct Challenge
    {
        /// <summary>The scheme's name.</summary>
        public byte* Scheme;

        /// <summary>Its parameters or token68.</summary>
        public byte* Text;

        /// <summary>The name's length.</summary>
        public uint SchemeLength;

        /// <summary>The text's length.</summary>
        public uint TextLength;

        /// <summary>HTTPASM_AUTH_*.</summary>
        public uint Id;

        /// <summary>HTTPASM_CHALLENGE_*.</summary>
        public uint Flags;
    }

    /// <summary>httpasm_digest_request (40 octets).</summary>
    private struct Request
    {
        /// <summary>The method.</summary>
        public byte* Method;

        /// <summary>The request-target.</summary>
        public byte* Target;

        /// <summary>The content's digest, or null.</summary>
        public byte* Content;

        /// <summary>The method's length.</summary>
        public uint MethodLength;

        /// <summary>The target's length.</summary>
        public uint TargetLength;

        /// <summary>The nonce count given.</summary>
        public uint Count;

        /// <summary>The qop used.</summary>
        public uint Qop;
    }

    /// <summary>Loads the library and finds its functions.</summary>
    /// <param name="path">Its path.</param>
    /// <exception cref="DllNotFoundException">There is no library there.</exception>
    /// <exception cref="EntryPointNotFoundException">It lacks one of the functions.</exception>
    public static void Load(string path)
    {
        nint l = NativeLibrary.Load(path);
        md5 = (delegate* unmanaged<byte*, nuint, byte*, void>)NativeLibrary.GetExport(l, "httpasm_md5");
        basicWrite = (delegate* unmanaged<byte*, nuint, byte*, nuint, byte*, nuint, long>)NativeLibrary.GetExport(l, "httpasm_basic_write");
        authChoose = (delegate* unmanaged<Field*, uint, uint, uint, Challenge*, uint>)NativeLibrary.GetExport(l, "httpasm_auth_choose");
        challengeNext = (delegate* unmanaged<byte*, nuint, nuint*, Challenge*, int>)NativeLibrary.GetExport(l, "httpasm_challenge_next");
        digestSize = (delegate* unmanaged<Challenge*, nuint, nuint>)NativeLibrary.GetExport(l, "httpasm_digest_size");
        digestInit = (delegate* unmanaged<byte*, nuint, Challenge*, byte*, nuint, byte*, nuint, byte*, nuint, int>)NativeLibrary.GetExport(l, "httpasm_digest_init");
        digestWrite = (delegate* unmanaged<byte*, Request*, byte*, nuint, long>)NativeLibrary.GetExport(l, "httpasm_digest_write");
        digestWipe = (delegate* unmanaged<byte*, void>)NativeLibrary.GetExport(l, "httpasm_digest_wipe");
        random = (delegate* unmanaged<byte*, nuint, int>)NativeLibrary.GetExport(l, "httpasm_random");
        features = (delegate* unmanaged<ulong>)NativeLibrary.GetExport(l, "httpasm_cpu_features");
    }

    /// <summary>The CPU tier the library runs at.</summary>
    /// <returns>1 to 4.</returns>
    public static int Tier() => features() is var f && (f & 4) != 0 ? 4 : (f & 2) != 0 ? 3 : (f & 1) != 0 ? 2 : 1;

    /// <summary>The CPU's name.</summary>
    /// <returns>/proc/cpuinfo's.</returns>
    public static string Processor() => File.ReadLines("/proc/cpuinfo").First(line => line.StartsWith("model name", StringComparison.Ordinal)).Split(':')[1].Trim();

    /// <summary>MD5 of a message, again and again.</summary>
    /// <param name="message">The message.</param>
    /// <param name="digest">Receives 16 octets.</param>
    /// <param name="calls">How often.</param>
    public static void Md5(byte[] message, byte[] digest, int calls)
    {
        fixed (byte* m = message, d = digest)
        {
            for (int i = 0; i < calls; i++)
            {
                md5(m, (nuint)message.Length, d);
            }
        }
    }

    /// <summary>Basic's field value from a credential's strings, their octets wiped after each.</summary>
    /// <param name="credential">The credential.</param>
    /// <param name="calls">How often.</param>
    /// <returns>The last value.</returns>
    public static string Basic(NetworkCredential credential, int calls)
    {
        byte* user = stackalloc byte[256], password = stackalloc byte[256], text = stackalloc byte[1024];
        long length = 0;
        for (int i = 0; i < calls; i++)
        {
            int u = Encoding.UTF8.GetBytes(credential.UserName, new Span<byte>(user, 256)), p = Encoding.UTF8.GetBytes(credential.Password, new Span<byte>(password, 256));
            length = basicWrite(text, 1024, user, (nuint)u, password, (nuint)p);
            CryptographicOperations.ZeroMemory(new Span<byte>(password, p));
        }

        return calls == 1 ? Encoding.ASCII.GetString(text, (int)length) : "";
    }

    /// <summary>An authentication session in a block of its own.</summary>
    internal sealed class Session
    {
        /// <summary>Its memory, pinned.</summary>
        private readonly byte[] memory = GC.AllocateArray<byte>(4096, pinned: true);

        /// <summary>Makes one.</summary>
        /// <param name="challenge">The WWW-Authenticate value.</param>
        /// <param name="credential">The credential.</param>
        /// <param name="cnonce">The cnonce wanted, the Base64 of twelve octets.</param>
        /// <exception cref="InvalidOperationException">The challenge is refused.</exception>
        public Session(string challenge, NetworkCredential credential, string cnonce)
        {
            fixed (byte* m = memory, r = Convert.FromBase64String(cnonce), v = Encoding.ASCII.GetBytes(challenge))
            {
                Make(m, v, challenge.Length, credential, r);
            }
        }

        /// <summary>A session made of a challenge's octets and a credential's strings.</summary>
        /// <param name="into">4,096 octets.</param>
        /// <param name="value">The value's octets.</param>
        /// <param name="length">Their count.</param>
        /// <param name="credential">The credential.</param>
        /// <param name="draw">Twelve random octets.</param>
        /// <exception cref="InvalidOperationException">The challenge is refused.</exception>
        private static void Make(byte* into, byte* value, int length, NetworkCredential credential, byte* draw)
        {
            byte* user = stackalloc byte[256], password = stackalloc byte[256];
            int u = Encoding.UTF8.GetBytes(credential.UserName, new Span<byte>(user, 256)), p = Encoding.UTF8.GetBytes(credential.Password, new Span<byte>(password, 256));
            nuint offset = 0;
            Challenge c;
            if (challengeNext(value, (nuint)length, &offset, &c) != 1 || digestSize(&c, (nuint)u) > 4096 || digestInit(into, 4096, &c, user, (nuint)u, password, (nuint)p, draw, 12) != 0)
            {
                throw new InvalidOperationException("the challenge is refused");
            }

            CryptographicOperations.ZeroMemory(new Span<byte>(password, p));
        }

        /// <summary>One request's credentials.</summary>
        /// <param name="method">The method.</param>
        /// <param name="target">The request-target.</param>
        /// <returns>The value.</returns>
        public string Write(ReadOnlySpan<byte> method, string target)
        {
            byte* text = stackalloc byte[1024];
            fixed (byte* m = memory, g = method, t = Encoding.ASCII.GetBytes(target))
            {
                Request request = new() { Method = g, MethodLength = (uint)method.Length, Target = t, TargetLength = (uint)target.Length };
                return Encoding.ASCII.GetString(text, (int)digestWrite(m, &request, text, 1024));
            }
        }

        /// <summary>One request after another.</summary>
        /// <param name="target">Their target.</param>
        /// <param name="calls">How many.</param>
        /// <exception cref="InvalidOperationException">One was refused.</exception>
        public void Write(string target, int calls)
        {
            byte* text = stackalloc byte[1024], t = stackalloc byte[256];
            int length = Encoding.ASCII.GetBytes(target, new Span<byte>(t, 256));
            fixed (byte* m = memory, g = "GET"u8)
            {
                for (int i = 0; i < calls; i++)
                {
                    Request request = new() { Method = g, MethodLength = 3, Target = t, TargetLength = (uint)length };
                    if (digestWrite(m, &request, text, 1024) <= 0)
                    {
                        throw new InvalidOperationException("no credentials");
                    }
                }
            }
        }

        /// <summary>From the challenge's text to the first request's credentials, again and again, each session wiped.</summary>
        /// <param name="challenge">The WWW-Authenticate value.</param>
        /// <param name="credential">The credential.</param>
        /// <param name="target">The request-target.</param>
        /// <param name="calls">How often.</param>
        /// <exception cref="InvalidOperationException">It was refused.</exception>
        public static void Answer(string challenge, NetworkCredential credential, string target, int calls)
        {
            byte* into = stackalloc byte[4096 + 16], text = stackalloc byte[1024], t = stackalloc byte[256], value = stackalloc byte[1024], draw = stackalloc byte[12];
            into = (byte*)(((nint)into + 15) & ~15);
            int length = Encoding.ASCII.GetBytes(target, new Span<byte>(t, 256)), v = Encoding.ASCII.GetBytes(challenge, new Span<byte>(value, 1024));
            fixed (byte* g = "GET"u8)
            {
                for (int i = 0; i < calls; i++)
                {
                    _ = random(draw, 12);
                    Make(into, value, v, credential, draw);
                    Request request = new() { Method = g, MethodLength = 3, Target = t, TargetLength = (uint)length };
                    if (digestWrite(into, &request, text, 1024) <= 0)
                    {
                        throw new InvalidOperationException("no credentials");
                    }

                    digestWipe(into);
                }
            }
        }
    }

    /// <summary>An answer's WWW-Authenticate fields as the engine hands them over.</summary>
    internal sealed class Chooser : IDisposable
    {
        /// <summary>The fields, then their values' octets.</summary>
        private readonly Field* fields;

        /// <summary>Their number.</summary>
        private readonly uint count;

        /// <summary>Puts them together.</summary>
        /// <param name="values">The values.</param>
        public Chooser(string[] values)
        {
            count = (uint)values.Length;
            fields = (Field*)NativeMemory.AllocZeroed((nuint)((sizeof(Field) * values.Length) + values.Sum(v => v.Length)));
            byte* at = (byte*)(fields + values.Length);
            for (int i = 0; i < values.Length; i++)
            {
                int length = Encoding.ASCII.GetBytes(values[i], new Span<byte>(at, values[i].Length));
                fields[i] = new Field { Name = null, Value = at, NameLength = 0, ValueLength = (uint)length, Id = 52, Flags = 0, Reserved = 0 };      // 52: WWW-Authenticate
                at += length;
            }
        }

        /// <summary>Chooses, again and again.</summary>
        /// <param name="schemes">The schemes there are credentials for.</param>
        /// <param name="calls">How often.</param>
        /// <returns>The chosen challenge's text, of a single call.</returns>
        public string Choose(uint schemes, int calls)
        {
            Challenge c = default;
            for (int i = 0; i < calls; i++)
            {
                authChoose(fields, count, 52, schemes, &c);
            }

            return calls == 1 ? Encoding.ASCII.GetString(c.Text, (int)c.TextLength) : "";
        }

        /// <summary>Frees them.</summary>
        public void Dispose() => NativeMemory.Free(fields);
    }
}
