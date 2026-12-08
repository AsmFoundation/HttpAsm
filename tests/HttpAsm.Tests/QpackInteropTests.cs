using System.Formats.Tar;
using System.IO.Compression;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// QPACK's interop corpus (github.com/qpackers/qifs, pinned by tests/tools.sh at commit da52cd9): six implementations'
/// encoders - f5, ls-qpack, nghttp3, proxygen, qthingey and quinn - each ran the corpus's QIFs (the header lists of
/// Facebook and NetBSD page loads, as HTTP/3 and as hq) through every table capacity (0, 256, 512, 4096) and blocking
/// setting (0 or 100 streams), assuming acknowledgments came at once or not. HttpAsm's decoder (M4 step 7a), given each
/// encoded file as the QPACK Offline Interop format lays it out - the encoder stream as stream 0, each field section on
/// a stream of its own, in the order the encoder wrote them - must give back every header list of the QIF exactly, in
/// order, with nothing left blocked and no octet of the encoder stream left untaken.
/// </summary>
/// <remarks>
/// The files come from QPACK's drafts, before RFC 9204 3.2.2's "The initial capacity of the dynamic table is zero":
/// their encoders started with the table at the decoder's maximum and sent no Set Dynamic Table Capacity, so each file's
/// decoder is given that instruction first (the capacity its name says), as an RFC 9204 encoder would send it. The
/// corpus's own folder of the draft's examples (encoded/qpack-05/examples) is left out: its encoding carries the
/// draft's later examples while its QIF (qifs/draft-examples.qif) still holds the earlier ones (www.ietf.org where the
/// encoding says www.example.com), and RFC 9204's Appendix B itself is replayed by QpackDecoderTests.ReplaysAppendixB.
/// </remarks>
public sealed class QpackInteropTests
{
    /// <summary>The corpus's commit, as tests/tools.sh pins its archive.</summary>
    private const string Commit = "da52cd936b3e34dac7ac12aa8066fc57676af106";

    /// <summary>The archive's files by path (the commit's folder stripped), read once.</summary>
    private static readonly Lazy<Dictionary<string, byte[]>> Files = new(Load);

    /// <summary>The encoders whose files the corpus holds in the current format (encoded/qpack-05).</summary>
    public static TheoryData<string> Encoders => new() { "f5", "ls-qpack", "nghttp3", "proxygen", "qthingey", "quinn" };

    /// <summary>
    /// Every file one encoder wrote, decoded: each header list back exactly, in the QIF's order (the sections' stream IDs
    /// rise with it); a section that blocks waits for the encoder stream and is decoded when its entries come.
    /// </summary>
    /// <param name="encoder">The encoder's folder.</param>
    [Theory]
    [MemberData(nameof(Encoders))]
    public void DecodesEveryEncodersFiles(string encoder)
    {
        Platform.RequireLinuxX64();
        Vectors.Path("qifs-da52cd9.tar.gz");
        string prefix = $"encoded/qpack-05/{encoder}/";
        var files = Files.Value.Keys.Where(k => k.StartsWith(prefix, StringComparison.Ordinal) && !k.EndsWith('/')).Order(StringComparer.Ordinal).ToList();
        Assert.NotEmpty(files);
        int sections = 0;
        foreach (string path in files)
        {
            sections += DecodeFile(path);
        }

        Assert.True(sections > files.Count, $"{encoder}: {sections} sections in {files.Count} files");
    }

    /// <summary>Decodes one encoded file against its QIF and holds every list to it.</summary>
    /// <param name="path">The file's path in the archive: encoded/qpack-05/ENCODER/QIF.out.CAPACITY.BLOCKED.ACK.</param>
    /// <returns>The sections it held.</returns>
    private static int DecodeFile(string path)
    {
        string name = path[(path.LastIndexOf('/') + 1)..];
        string[] parts = name.Split('.');
        Assert.True(parts.Length == 5 && parts[1] == "out", $"{path}: not QIF.out.CAPACITY.BLOCKED.ACK");
        List<List<(string Name, string Value)>> expected = ParseQif(Files.Value[$"qifs/{parts[0]}.qif"]);
        uint capacity = uint.Parse(parts[2], System.Globalization.CultureInfo.InvariantCulture);
        uint blocked = uint.Parse(parts[3], System.Globalization.CultureInfo.InvariantCulture);

        // The drafts' table started at the maximum (this class's remarks): the capacity set first, as RFC 9204 asks.
        using var decoder = new QpackDecoder(capacity, blocked);
        if (capacity > 0)
        {
            byte[] set = QpackWire.SetCapacity(capacity);
            Assert.Equal(set.Length, decoder.Feed(set));
        }

        var encoderStream = new List<byte>();
        var waiting = new List<(ulong Stream, byte[] Section)>();
        var decoded = new SortedDictionary<ulong, List<(string, string)>>();
        byte[] data = Files.Value[path];
        for (int at = 0; at < data.Length;)
        {
            Assert.True(data.Length - at >= 12, $"{path}: a block's header cut at {at}");
            ulong stream = System.Buffers.Binary.BinaryPrimitives.ReadUInt64BigEndian(data.AsSpan(at));
            int length = (int)System.Buffers.Binary.BinaryPrimitives.ReadUInt32BigEndian(data.AsSpan(at + 8));
            byte[] block = data.AsSpan(at + 12, length).ToArray();
            at += 12 + length;
            if (stream == 0)
            {
                // The encoder stream: whatever is not taken (an instruction cut between blocks) waits for the next.
                encoderStream.AddRange(block);
                long taken = decoder.Feed(encoderStream.ToArray());
                Assert.True(taken >= 0, $"{path}: the encoder stream refused ({taken})");
                encoderStream.RemoveRange(0, (int)taken);
                for (int i = 0; i < waiting.Count;)
                {
                    if (Decode(decoder, path, waiting[i].Stream, waiting[i].Section, decoded))
                    {
                        waiting.RemoveAt(i);
                    }
                    else
                    {
                        i++;
                    }
                }
            }
            else if (!Decode(decoder, path, stream, block, decoded))
            {
                waiting.Add((stream, block));
            }

            decoder.Drain();                    // the acknowledgments: no encoder reads them offline
        }

        Assert.Empty(encoderStream);
        Assert.Empty(waiting);
        Assert.Equal(expected.Count, decoded.Count);
        int index = 0;
        foreach (var (stream, fields) in decoded)
        {
            Assert.True(expected[index].SequenceEqual(fields), $"{path}: stream {stream}'s list differs from the QIF's list {index}");
            index++;
        }

        return decoded.Count;
    }

    /// <summary>Decodes one section; records its fields when it decoded.</summary>
    /// <param name="decoder">The decoder.</param>
    /// <param name="path">The file (for messages).</param>
    /// <param name="stream">The section's stream.</param>
    /// <param name="section">The section.</param>
    /// <param name="decoded">The lists decoded so far, by stream.</param>
    /// <returns>Whether it decoded (else it blocked).</returns>
    private static bool Decode(QpackDecoder decoder, string path, ulong stream, byte[] section, SortedDictionary<ulong, List<(string, string)>> decoded)
    {
        HpackDecoded result = decoder.Decode(stream, section, maxFields: 1024, space: 1 << 20);
        if (result.Result == Abi.QpackBlocked)
        {
            return false;
        }

        Assert.True(result.Result == 0, $"{path}: stream {stream}'s section answered {result.Result}");
        decoded.Add(stream, [.. result.Fields.Select(f => (f.Name, f.Value))]);
        return true;
    }

    /// <summary>A QIF's header lists: lines "name TAB value", a list ending at an empty line, '#' lines comments.</summary>
    /// <param name="text">The file's octets.</param>
    /// <returns>The lists, in order.</returns>
    private static List<List<(string Name, string Value)>> ParseQif(byte[] text)
    {
        var lists = new List<List<(string, string)>>();
        var current = new List<(string, string)>();
        foreach (string raw in Encoding.Latin1.GetString(text).Split('\n'))
        {
            string line = raw.TrimEnd('\r');
            if (line.StartsWith('#'))
            {
                continue;
            }

            if (line.Length == 0)
            {
                if (current.Count > 0)
                {
                    lists.Add(current);
                    current = [];
                }

                continue;
            }

            int tab = line.IndexOf('\t', StringComparison.Ordinal);
            current.Add(tab < 0 ? (line, "") : (line[..tab], line[(tab + 1)..]));
        }

        if (current.Count > 0)
        {
            lists.Add(current);
        }

        return lists;
    }

    /// <summary>Reads the pinned archive's files into memory: the QIFs and the current format's encodings.</summary>
    /// <returns>Each file's octets by its path inside the commit's folder.</returns>
    private static Dictionary<string, byte[]> Load()
    {
        var files = new Dictionary<string, byte[]>(StringComparer.Ordinal);
        using FileStream file = File.OpenRead(Vectors.Path("qifs-da52cd9.tar.gz"));
        using var gzip = new GZipStream(file, CompressionMode.Decompress);
        using var tar = new TarReader(gzip);
        string root = $"qifs-{Commit}/";
        for (TarEntry? entry = tar.GetNextEntry(); entry is not null; entry = tar.GetNextEntry())
        {
            if (entry.EntryType is not (TarEntryType.RegularFile or TarEntryType.V7RegularFile) || entry.DataStream is null
                || !entry.Name.StartsWith(root, StringComparison.Ordinal))
            {
                continue;
            }

            string name = entry.Name[root.Length..];
            if (!name.StartsWith("qifs/", StringComparison.Ordinal) && !name.StartsWith("encoded/qpack-05/", StringComparison.Ordinal))
            {
                continue;
            }

            using var memory = new MemoryStream();
            entry.DataStream.CopyTo(memory);
            files[name] = memory.ToArray();
        }

        return files;
    }
}
