// =============================================================================
// codings.cs - what undoing a content coding costs a client (M5's client, C5): libhttpasm.so's decoder against what .NET's own
// handler puts around a body - GZipStream, BrotliStream, zlib-ng and Google's Brotli beneath them -, and, for zstd, of which
// .NET 10 has no stream, against the system's libzstd, called as directly as ours is; on one core, in paired rounds.
//
// Each case is one content in one coding, read into a room of one size again and again: from the body's octets, which lie in
// memory as a connection's reader has them, to the last octet of the content. Both sides' contents are first held to what was
// compressed, then the sides are timed in turns: a sample of ours, one of the rival's, the order changed from round to round.
// What a side does for each body is what a handler does for each answer:
//
//   HttpAsm   httpasm_decoder_init in a block of memory that is kept from body to body, then httpasm_decoder_decode, which reads
//             the body where it lies;
//   .NET      a new GZipStream (or BrotliStream) over the body, read to its end, and disposed: it has no way to be used again;
//   libzstd   its context kept, begun anew, then ZSTD_decompressStream from the body where it lies.
//
// The bodies are made as servers make them: gzip by the system's zlib at 6 and 9, br by .NET's encoder (Google's) at 5 and 11 with
// a window of 4 MiB, zstd by the system's libzstd at 3 and 19. Besides each file whole, --pieces cuts 64 pieces of so
// many octets out of all of them, and one call then decodes 64 different bodies: a single small one, again and
// again, is learnt by heart by the processor's branch predictor, and measures that.
//
// Usage (Linux x64, from the repository root, after dotnet build src/HttpAsm/HttpAsm.asmproj -c Release):
//   dotnet build benchmarks/codings.cs -c Release -o DIR
//   DOTNET_TC_CallCountingDelayMs=0 taskset -c CPU DIR/codings [options] FILE...
//     --library PATH    another libhttpasm.so             --pieces N,N   cut files into small bodies of N octets too
//     --rounds N        paired rounds (21)                --rooms N,N    the rooms; 0: the whole content (16384,65536,0)
//     --sample-us N     a sample's length (2000)          --filter TEXT  only the cases whose name holds it
//     --tiers N,N       HttpAsm at each of these CPU tiers, all in the same rounds (the one the library chose)
//   (one CPU for the whole process: .NET's own threads share it, as they do in a client on one core. The rivals choose their code by the
//   CPU alone, so a tier below the CPU's is measured against rivals that are not held back.)
// What is timed is the process's own CPU time, .NET's threads included: on a machine of its own the same as the clock's, and where others
// have a share of the CPU not the time that they took. What they do to the caches it does not leave out.
// Prints a Markdown table, and for each coding the geometric mean of its cases. Exit status: 0; 1 when a case's two sides differ; 2 on wrong usage.
// =============================================================================
#:property AllowUnsafeBlocks=true
#:property InvariantGlobalization=true
#:property ServerGarbageCollector=false
#:property ConcurrentGarbageCollection=false

using System.Diagnostics;
using System.Globalization;
using System.IO.Compression;
using System.Runtime.InteropServices;

string library = Path.Combine("src", "HttpAsm", "bin", "Release", "libc", "linux-x64", "libhttpasm.so"), filter = "";
int rounds = 21, sample = 2000;
int[] pieces = [], rooms = [16384, 65536, 0], tiers = [];
List<string> files = [];
for (int i = 0; i < args.Length; i++)
{
    if (!args[i].StartsWith("--", StringComparison.Ordinal))
    {
        files.Add(args[i]);
        continue;
    }

    if (i + 1 == args.Length)
    {
        Console.Error.WriteLine("codings: an option without its value: " + args[i]);
        return 2;
    }

    string value = args[++i];
    switch (args[i - 1])
    {
        case "--library": library = value; break;
        case "--rounds": rounds = int.Parse(value, CultureInfo.InvariantCulture); break;
        case "--sample-us": sample = int.Parse(value, CultureInfo.InvariantCulture); break;
        case "--pieces": pieces = [.. value.Split(',').Select(n => int.Parse(n, CultureInfo.InvariantCulture))]; break;
        case "--rooms": rooms = [.. value.Split(',').Select(n => int.Parse(n, CultureInfo.InvariantCulture))]; break;
        case "--tiers": tiers = [.. value.Split(',').Select(n => int.Parse(n, CultureInfo.InvariantCulture))]; break;
        case "--filter": filter = value; break;
        default: Console.Error.WriteLine("codings: no option " + args[i - 1]); return 2;
    }
}

if (files.Count == 0)
{
    Console.Error.WriteLine("codings: which files?");
    return 2;
}

Ours.Load(Path.GetFullPath(library));
Zstd.Load();
Console.WriteLine($"{rounds} paired rounds of {sample / 1000.0:0.#} ms a side or one call; .NET {Environment.Version}, zlib {Zlib.Version()} and libzstd {Zstd.Version()} made the bodies; {Ours.Processor()}");
if (tiers.Length == 0)
{
    tiers = [Ours.Tier()];
}

Console.WriteLine();
Console.WriteLine("| Case | Octets, coded | Room | The rival, MB/s | " + string.Join(" | ", tiers.Select(tier => $"HttpAsm at v{tier}, MB/s | The rival's time over HttpAsm's")) + " |");
Console.WriteLine("|---|---:|---:|---:|" + string.Concat(tiers.Select(_ => "---:|---:|")));
bool same = true;
var ratios = new Dictionary<string, List<double>>();
foreach (Content content in Content.All(files, pieces))
{
    foreach (Coding coding in Coding.All)
    {
        string name = content.Name + ", " + coding.Name;
        if (!name.Contains(filter, StringComparison.Ordinal))
        {
            continue;
        }

        byte[][] bodies = [.. content.Parts.Select(coding.Compress)];
        foreach (int room in rooms)
        {
            var one = new Case(content, coding, bodies, room == 0 ? content.Parts.Max(part => part.Length) : room);
            if (one.Differs() is { } difference)
            {
                Console.Error.WriteLine($"codings: {name}: {difference}");
                same = false;
                continue;
            }

            (string row, double[] medians) = one.Measure(rounds, sample, tiers);
            Console.WriteLine($"| {name} | {content.Length:N0}, {bodies.Sum(body => body.Length):N0} | {(room == 0 ? "whole" : (room >> 10) + " KiB")} | {row} |");
            for (int t = 0; t < tiers.Length; t++)
            {
                string key = $"{coding.Name} at v{tiers[t]}";
                (ratios.TryGetValue(key, out List<double>? all) ? all : ratios[key] = []).Add(medians[t]);
            }
        }
    }
}

Console.WriteLine();
foreach ((string coding, List<double> all) in ratios)
{
    Console.WriteLine(string.Create(CultureInfo.InvariantCulture, $"- {coding}: {all.Count} cases, the ratios' geometric mean {Math.Exp(all.Average(Math.Log)):0.00}, the least {all.Min():0.00}, the most {all.Max():0.00}"));
}

return same ? 0 : 1;

/// <summary>What is compressed: a file, or many small pieces of several, which count as one content.</summary>
/// <param name="Name">Its name in the table.</param>
/// <param name="Parts">Its octets: each part becomes a body of its own.</param>
internal sealed record Content(string Name, byte[][] Parts)
{
    /// <summary>The octets of all parts together: what a round's time is divided by.</summary>
    public long Length => Parts.Sum(part => (long)part.Length);

    /// <summary>Every content: the files, then for each size 64 pieces, drawn evenly from all of them.</summary>
    /// <param name="files">The files' paths.</param>
    /// <param name="pieces">The pieces' sizes.</param>
    /// <returns>The contents, in the table's order.</returns>
    /// <exception cref="IOException">A file cannot be read.</exception>
    public static IEnumerable<Content> All(List<string> files, int[] pieces)
    {
        byte[][] whole = [.. files.Select(File.ReadAllBytes)];
        foreach (int size in pieces)
        {
            byte[][] large = [.. whole.Where(file => file.Length >= 4 * size)];
            yield return new Content($"64 pieces of {(size % 1024 == 0 ? size / 1024 + " KiB" : size + " octets")}", [.. Enumerable.Range(0, 64).Select(i =>
            {
                byte[] file = large[i % large.Length];                      // (each file gives pieces from evenly spread places)
                long step = (file.Length - size) / (64 / large.Length + 1);
                return file.AsSpan((int)(step * (i / large.Length)), size).ToArray();
            })]);
        }

        for (int i = 0; i < whole.Length; i++)
        {
            yield return new Content(Path.GetFileName(files[i]), [whole[i]]);
        }
    }
}

/// <summary>A content coding at one of its levels: how a body of it is made, and who undoes it beside HttpAsm.</summary>
/// <param name="Name">Its name in the table.</param>
/// <param name="Id">HTTPASM_CODING_*.</param>
/// <param name="Compress">Makes a body.</param>
/// <param name="Rival">Reads a body whole into the room, again from its start whenever that is full, and says how many octets came; each piece goes to the last argument where there is one.</param>
internal sealed record Coding(string Name, uint Id, Func<byte[], byte[]> Compress, Func<byte[], byte[], Action<ArraySegment<byte>>?, long> Rival)
{
    /// <summary>The codings at the levels servers use, lowest first.</summary>
    public static readonly Coding[] All =
    [
        new("gzip 6", 1, part => Zlib.Gzip(part, 6), Gunzip),
        new("gzip 9", 1, part => Zlib.Gzip(part, 9), Gunzip),
        new("br 5", 3, part => Brotli(part, 5), Unbrotli),
        new("br 11", 3, part => Brotli(part, 11), Unbrotli),
        new("zstd 3", 4, part => Zstd.Compress(part, 3), Zstd.Decompress),
        new("zstd 19", 4, part => Zstd.Compress(part, 19), Zstd.Decompress),
    ];

    /// <summary>A body as .NET's handler reads it: through a GZipStream.</summary>
    /// <param name="body">The body.</param>
    /// <param name="room">Where the content goes, piece after piece.</param>
    /// <param name="piece">Is given each piece; null: nobody.</param>
    /// <returns>The content's length.</returns>
    private static long Gunzip(byte[] body, byte[] room, Action<ArraySegment<byte>>? piece)
    {
        using var stream = new GZipStream(new MemoryStream(body), CompressionMode.Decompress);
        return Drain(stream, room, piece);
    }

    /// <summary>The same through a BrotliStream.</summary>
    /// <param name="body">The body.</param>
    /// <param name="room">Where the content goes, piece after piece.</param>
    /// <param name="piece">Is given each piece; null: nobody.</param>
    /// <returns>The content's length.</returns>
    private static long Unbrotli(byte[] body, byte[] room, Action<ArraySegment<byte>>? piece)
    {
        using var stream = new BrotliStream(new MemoryStream(body), CompressionMode.Decompress);
        return Drain(stream, room, piece);
    }

    /// <summary>Reads a stream to its end, each read as large as the room.</summary>
    /// <param name="stream">The stream.</param>
    /// <param name="room">The room, written over by each read.</param>
    /// <param name="piece">Is given each piece; null: nobody.</param>
    /// <returns>The octets read.</returns>
    private static long Drain(Stream stream, byte[] room, Action<ArraySegment<byte>>? piece)
    {
        long length = 0;
        for (int read; (read = stream.Read(room, 0, room.Length)) > 0; length += read)
        {
            piece?.Invoke(new ArraySegment<byte>(room, 0, read));
        }

        return length;
    }

    /// <summary>A br body by Google's encoder, which .NET has beneath its classes.</summary>
    /// <param name="part">The content.</param>
    /// <param name="quality">Its quality.</param>
    /// <returns>The body.</returns>
    /// <exception cref="InvalidOperationException">The encoder's own bound was too small.</exception>
    private static byte[] Brotli(byte[] part, int quality)
    {
        byte[] body = new byte[BrotliEncoder.GetMaxCompressedLength(part.Length)];
        return BrotliEncoder.TryCompress(part, body, out int written, quality, 22) ? body[..written] : throw new InvalidOperationException("no br body");
    }
}

/// <summary>One content in one coding, read into rooms of one size, and how it is measured.</summary>
internal sealed class Case
{
    /// <summary>What was compressed.</summary>
    private readonly Content content;

    /// <summary>The coding.</summary>
    private readonly Coding coding;

    /// <summary>The bodies, one for each part.</summary>
    private readonly byte[][] bodies;

    /// <summary>The room both sides decode into, pinned, so that HttpAsm's side pins nothing in the loop.</summary>
    private readonly byte[] room;

    /// <summary>Makes a case.</summary>
    /// <param name="content">What was compressed.</param>
    /// <param name="coding">The coding.</param>
    /// <param name="bodies">Its bodies, one for each part.</param>
    /// <param name="room">The room's octets.</param>
    public Case(Content content, Coding coding, byte[][] bodies, int room)
    {
        this.content = content;
        this.coding = coding;
        this.bodies = bodies;
        this.room = GC.AllocateArray<byte>(room, pinned: true);
    }

    /// <summary>Decodes every body once on each side and holds what comes to what was compressed: a fast wrong answer is no answer.</summary>
    /// <returns>Null when both sides give the content; else which does not, and where.</returns>
    public string? Differs()
    {
        for (int side = 0; side < 2; side++)
        {
            for (int i = 0; i < bodies.Length; i++)
            {
                int at = 0;
                bool same = true;
                void Piece(ArraySegment<byte> piece)
                {
                    same &= at + piece.Count <= content.Parts[i].Length && content.Parts[i].AsSpan(at, piece.Count).SequenceEqual(piece);
                    at += piece.Count;
                }

                long length = side == 0 ? Ours.Decode(coding.Id, bodies[i], room, Piece) : coding.Rival(bodies[i], room, Piece);
                if (!same || length != content.Parts[i].Length)
                {
                    return $"{(side == 0 ? "HttpAsm" : "the rival")} gives {(same ? "" : "other octets, ")}{length} of {content.Parts[i].Length} octets of part {i}";
                }
            }
        }

        return null;
    }

    /// <summary>Times all sides in turns: the rival, and HttpAsm at each tier.</summary>
    /// <param name="rounds">The rounds, each a sample of each side.</param>
    /// <param name="sample">A sample's microseconds; one that a single call exceeds is that call.</param>
    /// <param name="tiers">HttpAsm's CPU tiers; the best one is set again at the end.</param>
    /// <returns>The last cells of the table's row, and for each tier the median of the rounds' ratios.</returns>
    public (string Row, double[] Medians) Measure(int rounds, int sample, int[] tiers)
    {
        int sides = tiers.Length + 1;
        var calls = new int[sides];
        var times = new double[sides][];
        for (int s = 0; s < sides; s++)
        {
            Ours.Limit(s == 0 ? 4 : tiers[s - 1]);
            calls[s] = Calibrate(s != 0, sample);
            times[s] = new double[rounds];
        }

        for (int i = 0; i < rounds; i++)
        {
            for (int k = 0; k < sides; k++)
            {
                // Every other round goes the other way: whatever drifts within one falls on all alike.
                int s = (i & 1) == 0 ? k : sides - 1 - k;
                Ours.Limit(s == 0 ? 4 : tiers[s - 1]);
                times[s][i] = Time(s != 0, calls[s]);
            }
        }

        Ours.Limit(4);
        double Speed(double nanoseconds) => content.Length * 1000.0 / nanoseconds;
        var row = new List<string> { Range([.. times[0].Select(Speed)], "0") };
        var medians = new double[tiers.Length];
        for (int t = 0; t < tiers.Length; t++)
        {
            double[] ratio = [.. times[0].Zip(times[t + 1], (theirs, ours) => theirs / ours)];
            row.Add(Range([.. times[t + 1].Select(Speed)], "0"));
            row.Add(Range(ratio, "0.00"));
            medians[t] = ratio.Order().ElementAt(rounds / 2);
        }

        return (string.Join(" | ", row), medians);
    }

    /// <summary>How many calls make a sample. It runs the side first for so long that its managed part is compiled for good.</summary>
    /// <param name="httpAsm">Which side.</param>
    /// <param name="sample">The sample's microseconds.</param>
    /// <returns>The calls, 1 at the least.</returns>
    private int Calibrate(bool httpAsm, int sample)
    {
        var warm = Stopwatch.StartNew();
        double fastest = double.MaxValue;
        int calls = 0;
        do
        {
            fastest = Math.Min(fastest, Time(httpAsm, 1));
            calls++;
        }
        while (warm.ElapsedMilliseconds < 60 || (calls < 40 && warm.ElapsedMilliseconds < 200));

        return Math.Max(1, (int)(sample * 1000.0 / fastest));
    }

    /// <summary>One sample: every body, so many times over, in the process's own CPU time.</summary>
    /// <param name="httpAsm">Which side.</param>
    /// <param name="calls">How many times.</param>
    /// <returns>One time's nanoseconds.</returns>
    /// <exception cref="InvalidOperationException">Another count of octets came than when the sides were compared.</exception>
    private double Time(bool httpAsm, int calls)
    {
        long length = 0, start = Cpu.Nanoseconds();
        for (int i = 0; i < calls; i++)
        {
            foreach (byte[] body in bodies)
            {
                length += httpAsm ? Ours.Decode(coding.Id, body, room, null) : coding.Rival(body, room, null);
            }
        }

        double nanoseconds = (Cpu.Nanoseconds() - start) / (double)calls;
        return length == calls * content.Length ? nanoseconds : throw new InvalidOperationException("another count of octets");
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
}

/// <summary>The library, by function pointers from a path of the caller's: no package between the measurement and the build it is of.</summary>
internal static unsafe class Ours
{
    /// <summary>size_t httpasm_decoder_room(coding).</summary>
    private static delegate* unmanaged<uint, nuint> decoderRoom;

    /// <summary>int httpasm_decoder_init(d, room, coding).</summary>
    private static delegate* unmanaged<byte*, nuint, uint, int> decoderInit;

    /// <summary>int httpasm_decoder_decode(d, io).</summary>
    private static delegate* unmanaged<byte*, Io*, int> decoderDecode;

    /// <summary>size_t httpasm_decoder_wanted(d).</summary>
    private static delegate* unmanaged<byte*, nuint> decoderWanted;

    /// <summary>int httpasm_decoder_move(to, room, from).</summary>
    private static delegate* unmanaged<byte*, nuint, byte*, int> decoderMove;

    /// <summary>uint64_t httpasm_cpu_features().</summary>
    private static delegate* unmanaged<ulong> features;

    /// <summary>uint64_t httpasm_cpu_limit(cap).</summary>
    private static delegate* unmanaged<ulong, ulong> limit;

    /// <summary>The decoder's block for each coding, kept from body to body as a handler's pool keeps it.</summary>
    private static readonly byte*[] blocks = new byte*[5];

    /// <summary>The octets of each.</summary>
    private static readonly nuint[] sizes = new nuint[5];

    /// <summary>httpasm_decoder_io (32 octets).</summary>
    private struct Io
    {
        /// <summary>The next octet of the body.</summary>
        public byte* In;

        /// <summary>How many are left.</summary>
        public nuint InLeft;

        /// <summary>Where the next octet of the content goes.</summary>
        public byte* Out;

        /// <summary>How many fit.</summary>
        public nuint OutLeft;
    }

    /// <summary>Loads the library and finds its functions.</summary>
    /// <param name="path">Its path.</param>
    /// <exception cref="DllNotFoundException">There is no library there.</exception>
    /// <exception cref="EntryPointNotFoundException">It lacks one of the functions.</exception>
    public static void Load(string path)
    {
        nint l = NativeLibrary.Load(path);
        decoderRoom = (delegate* unmanaged<uint, nuint>)NativeLibrary.GetExport(l, "httpasm_decoder_room");
        decoderInit = (delegate* unmanaged<byte*, nuint, uint, int>)NativeLibrary.GetExport(l, "httpasm_decoder_init");
        decoderDecode = (delegate* unmanaged<byte*, Io*, int>)NativeLibrary.GetExport(l, "httpasm_decoder_decode");
        decoderWanted = (delegate* unmanaged<byte*, nuint>)NativeLibrary.GetExport(l, "httpasm_decoder_wanted");
        decoderMove = (delegate* unmanaged<byte*, nuint, byte*, int>)NativeLibrary.GetExport(l, "httpasm_decoder_move");
        features = (delegate* unmanaged<ulong>)NativeLibrary.GetExport(l, "httpasm_cpu_features");
        limit = (delegate* unmanaged<ulong, ulong>)NativeLibrary.GetExport(l, "httpasm_cpu_limit");
    }

    /// <summary>Caps the library's CPU tier from now on, whatever HTTPASM_CPU said.</summary>
    /// <param name="tier">1 to 4 (HTTPASM_CPU_CAP_V1 to _ALL); one that the CPU does not have is the best it has.</param>
    public static void Limit(int tier) => limit(tier switch { 1 => 0, 2 => 0xF01, 3 => 0x1FF03, _ => ulong.MaxValue });

    /// <summary>The CPU tier the library runs at.</summary>
    /// <returns>1 to 4.</returns>
    public static int Tier() => features() is var f && (f & 4) != 0 ? 4 : (f & 2) != 0 ? 3 : (f & 1) != 0 ? 2 : 1;

    /// <summary>The CPU's name.</summary>
    /// <returns>/proc/cpuinfo's.</returns>
    public static string Processor() => File.ReadLines("/proc/cpuinfo").First(line => line.StartsWith("model name", StringComparison.Ordinal)).Split(':')[1].Trim();

    /// <summary>One body through the decoder, in the block kept for its coding.</summary>
    /// <param name="coding">HTTPASM_CODING_*.</param>
    /// <param name="body">The body.</param>
    /// <param name="room">Where the content goes, piece after piece; pinned.</param>
    /// <param name="piece">Is given each piece; null: nobody.</param>
    /// <returns>The content's length.</returns>
    /// <exception cref="InvalidOperationException">The body is broken or cut short, or the decoder cannot be begun.</exception>
    public static long Decode(uint coding, byte[] body, byte[] room, Action<ArraySegment<byte>>? piece)
    {
        if (blocks[coding] == null)
        {
            blocks[coding] = (byte*)NativeMemory.AlignedAlloc(sizes[coding] = decoderRoom(coding), 64);
        }

        byte* d = blocks[coding];
        if (decoderInit(d, sizes[coding], coding) != 0)
        {
            throw new InvalidOperationException("no decoder");
        }

        long length = 0;
        byte* o = (byte*)Marshal.UnsafeAddrOfPinnedArrayElement(room, 0);
        fixed (byte* b = body)
        {
            Io io = new() { In = b, InLeft = (nuint)body.Length };
            while (true)
            {
                io.Out = o;
                io.OutLeft = (nuint)room.Length;
                int answer = decoderDecode(d, &io), got = room.Length - (int)io.OutLeft;
                length += got;
                piece?.Invoke(new ArraySegment<byte>(room, 0, got));
                switch (answer)
                {
                    case 1:                                                 // HTTPASM_DECODER_OUTPUT: the room is full
                        break;
                    case 2 when io.InLeft == 0:                             // HTTPASM_DECODER_DONE
                        return length;
                    case 3:                                                 // HTTPASM_DECODER_ROOM: a larger window, kept from now on
                        nuint wanted = decoderWanted(d);
                        byte* larger = (byte*)NativeMemory.AlignedAlloc(wanted, 64);
                        if (decoderMove(larger, wanted, d) != 0)
                        {
                            throw new InvalidOperationException("no larger block");
                        }

                        NativeMemory.AlignedFree(d);
                        d = blocks[coding] = larger;
                        sizes[coding] = wanted;
                        break;
                    default:
                        throw new InvalidOperationException($"the decoder answers {answer} with {io.InLeft} octets left");
                }
            }
        }
    }
}

/// <summary>The system's zlib (libz.so.1), which makes the gzip bodies: what most servers on the web compress with, or a kin of it.</summary>
internal static unsafe class Zlib
{
    /// <summary>zlib's z_stream (112 octets), as far as it is used.</summary>
    [StructLayout(LayoutKind.Explicit, Size = 112)]
    private struct Stream
    {
        /// <summary>The next octet of input.</summary>
        [FieldOffset(0)] public byte* NextIn;

        /// <summary>How many there are.</summary>
        [FieldOffset(8)] public uint AvailableIn;

        /// <summary>Where the next octet of output goes.</summary>
        [FieldOffset(24)] public byte* NextOut;

        /// <summary>How many fit.</summary>
        [FieldOffset(32)] public uint AvailableOut;

        /// <summary>The octets of output so far.</summary>
        [FieldOffset(40)] public ulong TotalOut;
    }

    /// <summary>The library.</summary>
    private static readonly nint Library = NativeLibrary.Load("libz.so.1");

    /// <summary>zlib's version.</summary>
    /// <returns>zlibVersion's text.</returns>
    public static string Version() => Marshal.PtrToStringUTF8(((delegate* unmanaged<nint>)NativeLibrary.GetExport(Library, "zlibVersion"))())!;

    /// <summary>A gzip body, as a server's module makes it: a window of 32 KiB, zlib's own memory level.</summary>
    /// <param name="part">The content.</param>
    /// <param name="level">zlib's level.</param>
    /// <returns>The body.</returns>
    /// <exception cref="InvalidOperationException">zlib refused.</exception>
    public static byte[] Gzip(byte[] part, int level)
    {
        byte[] body = new byte[part.Length + (part.Length >> 3) + 1024];
        Stream s = default;
        fixed (byte* i = part, o = body, version = "1"u8)
        {
            // deflateInit2_(strm, level, Z_DEFLATED, 15 + 16: gzip, memLevel, Z_DEFAULT_STRATEGY, version: its first octet counts, sizeof(z_stream))
            int begun = ((delegate* unmanaged<Stream*, int, int, int, int, int, byte*, int, int>)NativeLibrary.GetExport(Library, "deflateInit2_"))(&s, level, 8, 31, 8, 0, version, sizeof(Stream));
            s.NextIn = i;
            s.AvailableIn = (uint)part.Length;
            s.NextOut = o;
            s.AvailableOut = (uint)body.Length;
            bool whole = begun == 0 && ((delegate* unmanaged<Stream*, int, int>)NativeLibrary.GetExport(Library, "deflate"))(&s, 4) == 1;      // Z_FINISH, Z_STREAM_END
            ulong length = s.TotalOut;
            ((delegate* unmanaged<Stream*, int>)NativeLibrary.GetExport(Library, "deflateEnd"))(&s);
            return whole ? body[..(int)length] : throw new InvalidOperationException("no gzip body");
        }
    }
}

/// <summary>The system's zstd (libzstd.so.1): it makes the zstd bodies, and is the rival that undoes them.</summary>
internal static unsafe class Zstd
{
    /// <summary>ZSTD_decompressStream(context, output, input).</summary>
    private static delegate* unmanaged<nint, Buffer*, Buffer*, nuint> decompressStream;

    /// <summary>ZSTD_DCtx_reset(context, directive).</summary>
    private static delegate* unmanaged<nint, int, nuint> reset;

    /// <summary>The library.</summary>
    private static nint library;

    /// <summary>The context every body is decoded by.</summary>
    private static nint context;

    /// <summary>ZSTD_inBuffer and ZSTD_outBuffer, which are laid out alike.</summary>
    private struct Buffer
    {
        /// <summary>The octets.</summary>
        public byte* Octets;

        /// <summary>How many they are.</summary>
        public nuint Size;

        /// <summary>How many of them are used.</summary>
        public nuint Position;
    }

    /// <summary>Loads the library and makes the context.</summary>
    /// <exception cref="DllNotFoundException">The machine has no libzstd.so.1.</exception>
    public static void Load()
    {
        library = NativeLibrary.Load("libzstd.so.1");
        decompressStream = (delegate* unmanaged<nint, Buffer*, Buffer*, nuint>)NativeLibrary.GetExport(library, "ZSTD_decompressStream");
        reset = (delegate* unmanaged<nint, int, nuint>)NativeLibrary.GetExport(library, "ZSTD_DCtx_reset");
        context = ((delegate* unmanaged<nint>)NativeLibrary.GetExport(library, "ZSTD_createDCtx"))();
    }

    /// <summary>zstd's version.</summary>
    /// <returns>ZSTD_versionString's text.</returns>
    public static string Version() => Marshal.PtrToStringUTF8(((delegate* unmanaged<nint>)NativeLibrary.GetExport(library, "ZSTD_versionString"))())!;

    /// <summary>A zstd body of one frame.</summary>
    /// <param name="part">The content.</param>
    /// <param name="level">zstd's level.</param>
    /// <returns>The body.</returns>
    /// <exception cref="InvalidOperationException">zstd refused.</exception>
    public static byte[] Compress(byte[] part, int level)
    {
        byte[] body = new byte[part.Length + (part.Length >> 7) + 1024];
        fixed (byte* i = part, o = body)
        {
            nuint length = ((delegate* unmanaged<byte*, nuint, byte*, nuint, int, nuint>)NativeLibrary.GetExport(library, "ZSTD_compress"))(o, (nuint)body.Length, i, (nuint)part.Length, level);
            return length <= (nuint)body.Length ? body[..(int)length] : throw new InvalidOperationException("no zstd body");
        }
    }

    /// <summary>One body through ZSTD_decompressStream.</summary>
    /// <param name="body">The body.</param>
    /// <param name="room">Where the content goes, piece after piece; pinned.</param>
    /// <param name="piece">Is given each piece; null: nobody.</param>
    /// <returns>The content's length.</returns>
    /// <exception cref="InvalidOperationException">The body is refused or cut short.</exception>
    public static long Decompress(byte[] body, byte[] room, Action<ArraySegment<byte>>? piece)
    {
        reset(context, 1);                                                  // ZSTD_reset_session_only
        long length = 0;
        fixed (byte* b = body)
        {
            Buffer input = new() { Octets = b, Size = (nuint)body.Length };
            while (true)
            {
                Buffer output = new() { Octets = (byte*)Marshal.UnsafeAddrOfPinnedArrayElement(room, 0), Size = (nuint)room.Length };
                nuint left = decompressStream(context, &output, &input);
                length += (long)output.Position;
                piece?.Invoke(new ArraySegment<byte>(room, 0, (int)output.Position));
                if (left == 0)
                {
                    return length;
                }

                if (left > nuint.MaxValue - 200 || (input.Position == input.Size && output.Position < output.Size))
                {
                    throw new InvalidOperationException("zstd refuses its own body");
                }
            }
        }
    }
}

/// <summary>The CPU time this process has taken (clock_gettime's CLOCK_PROCESS_CPUTIME_ID): all of its threads', the kernel's work for them included.</summary>
internal static partial class Cpu
{
    /// <summary>struct timespec.</summary>
    /// <param name="Seconds">Whole seconds.</param>
    /// <param name="Rest">And nanoseconds.</param>
    private readonly record struct Moment(long Seconds, long Rest);

    /// <summary>The CPU time so far.</summary>
    /// <returns>Nanoseconds.</returns>
    /// <exception cref="InvalidOperationException">The kernel has no such clock.</exception>
    public static long Nanoseconds() =>
        Clock(2, out Moment now) == 0 ? (now.Seconds * 1_000_000_000) + now.Rest : throw new InvalidOperationException("no clock of the process's CPU time");

    /// <summary>int clock_gettime(clockid_t, struct timespec *).</summary>
    /// <param name="clock">The clock: 2, the process's CPU time.</param>
    /// <param name="now">Its time.</param>
    /// <returns>0, or -1.</returns>
    [LibraryImport("libc", EntryPoint = "clock_gettime")]
    private static partial int Clock(int clock, out Moment now);
}
