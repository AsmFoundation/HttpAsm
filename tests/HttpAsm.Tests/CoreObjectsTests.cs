using System.Buffers.Binary;
using System.Text;
using System.Text.RegularExpressions;

namespace HttpAsm.Tests;

/// <summary>
/// The protocol core calls nobody, neither a function of the C library nor the kernel: read from the objects that the build leaves, and from its sources.
/// </summary>
/// <remarks>
/// The build does not say so. The core is a freestanding project, which can refer to no project or package of the C library's; but libhttpasm.so links that library for its drivers, so a call of one of its functions out of the core finds it there,
/// and -z defs refuses only a name that nobody has (tried on 2026-12-26 with getpid: it built without a word).
/// </remarks>
public sealed partial class CoreObjectsTests
{
    /// <summary>Every name that an object of the core takes from elsewhere is one that another object of the core defines.</summary>
    /// <remarks>Each source has to have its object and each object its source, so that a folder with nothing in it, or with something else, is no pass.</remarks>
    /// <exception cref="Xunit.Sdk.SkipException">These tests run from a copy, with no repository around them (and skipping is allowed).</exception>
    [Fact]
    public void UsesNoNameButItsOwn()
    {
        string core = Core();
        string configuration = Path.GetFileName(Path.GetDirectoryName(AppContext.BaseDirectory.TrimEnd(Path.DirectorySeparatorChar)))!;     // (.../bin/Release/net10.0/)
        string built = Path.Combine(core, "obj", configuration, "freestanding", "linux-x64");
        string[] objects = [.. Directory.GetFiles(built, "*.o", SearchOption.AllDirectories).Order(StringComparer.Ordinal)];
        Assert.Equal(Sources(core).Where(s => s.EndsWith(".asm", StringComparison.Ordinal)).Select(Path.GetFileNameWithoutExtension).Order(StringComparer.Ordinal), objects.Select(Path.GetFileNameWithoutExtension).Order(StringComparer.Ordinal));
        var defined = new HashSet<string>();
        var used = new SortedDictionary<string, string>(StringComparer.Ordinal);        // (each with the first object that uses it)
        foreach (string file in objects)
        {
            foreach ((string name, bool here) in GlobalNames(File.ReadAllBytes(file)))
            {
                _ = here ? defined.Add(name) : used.TryAdd(name, Path.GetFileName(file));
            }
        }

        Assert.NotEmpty(used);                                                          // (they call each other: names were read)
        Assert.Empty(used.Where(u => !defined.Contains(u.Key)).Select(u => $"{u.Key}, used in {u.Value}"));
    }

    /// <summary>No source of the core has an instruction that enters the kernel.</summary>
    /// <exception cref="Xunit.Sdk.SkipException">These tests run from a copy, with no repository around them (and skipping is allowed).</exception>
    [Fact]
    public void MakesNoSystemCall()
    {
        string core = Core();
        string[] sources = Sources(core);
        Assert.NotEmpty(sources);
        Assert.Empty(sources.SelectMany(file => File.ReadLines(file).Select((line, i) => (line, i)).Where(l => SystemCall().IsMatch(l.line)).Select(l => $"{Path.GetFileName(file)}:{l.i + 1}: {l.line.Trim()}")));
    }

    /// <summary>The core's folder in the repository that these tests were built in.</summary>
    /// <returns>Its full path.</returns>
    /// <exception cref="Xunit.Sdk.SkipException">There is none around them: they run from a copy.</exception>
    /// <exception cref="Xunit.Sdk.FailException">There is none, and HTTPASM_REQUIRE_LINUX=1: a run that is to prove something must not pass by skipping.</exception>
    private static string Core()
    {
        for (DirectoryInfo? folder = new(AppContext.BaseDirectory); folder is not null; folder = folder.Parent)
        {
            string core = Path.Combine(folder.FullName, "src", "HttpAsm.Core");
            if (File.Exists(Path.Combine(core, "HttpAsm.Core.asmproj")))
            {
                return core;
            }
        }

        const string Reason = "the core's sources and objects are not around this copy of the tests";
        if (Environment.GetEnvironmentVariable("HTTPASM_REQUIRE_LINUX") == "1")
        {
            Assert.Fail(Reason);
        }

        Assert.Skip(Reason);
        return "";                                                                      // (never: both of them throw)
    }

    /// <summary>The core's sources and include files, what the build made of them left out.</summary>
    /// <param name="core">Its folder.</param>
    /// <returns>Their full paths.</returns>
    private static string[] Sources(string core) =>
        [.. Directory.GetDirectories(core).Where(d => Path.GetFileName(d) is not ("obj" or "bin")).SelectMany(d => Directory.GetFiles(d, "*", SearchOption.AllDirectories)).Where(f => f.EndsWith(".asm", StringComparison.Ordinal) || f.EndsWith(".inc", StringComparison.Ordinal))];

    /// <summary>The global names in an object file's symbol table (ELF64, little-endian: what NASM writes for elf64).</summary>
    /// <param name="file">The file.</param>
    /// <returns>Each name, and whether this object defines it; if not, another one must.</returns>
    private static List<(string Name, bool Here)> GlobalNames(byte[] file)
    {
        const int SectionSize = 64, SymbolSize = 24, SymbolTable = 2;
        Assert.True(file.AsSpan(0, 5).SequenceEqual("\u007fELF\u0002"u8), "no ELF64 object");   // (not \x7f: C# would read the E as a digit of it)
        int sections = (int)Long(file, 0x28);                                           // e_shoff
        int count = Short(file, 0x3c);                                                  // e_shnum
        var names = new List<(string, bool)>();
        for (int i = 0; i < count; i++)
        {
            int section = sections + i * SectionSize;
            if (Int(file, section + 4) != SymbolTable)                                  // sh_type
            {
                continue;
            }

            int table = (int)Long(file, section + 24), size = (int)Long(file, section + 32);
            int strings = (int)Long(file, sections + Int(file, section + 40) * SectionSize + 24);       // (sh_link: the section of its strings)
            for (int symbol = table; symbol < table + size; symbol += SymbolSize)
            {
                int name = strings + Int(file, symbol);
                bool global = file[symbol + 4] >> 4 != 0;                               // st_info's binding: 0 is a local one
                if (global && file[name] != 0)
                {
                    names.Add((Encoding.ASCII.GetString(file, name, Array.IndexOf(file, (byte)0, name) - name), Short(file, symbol + 6) != 0));     // (st_shndx: 0 is nowhere)
                }
            }
        }

        return names;
    }

    /// <summary>Two octets of a file, little-endian.</summary>
    /// <param name="file">The file.</param>
    /// <param name="at">Where they lie.</param>
    /// <returns>The number.</returns>
    private static int Short(byte[] file, int at) => BinaryPrimitives.ReadUInt16LittleEndian(file.AsSpan(at));

    /// <summary>Four octets of a file, little-endian.</summary>
    /// <param name="file">The file.</param>
    /// <param name="at">Where they lie.</param>
    /// <returns>The number.</returns>
    private static int Int(byte[] file, int at) => BinaryPrimitives.ReadInt32LittleEndian(file.AsSpan(at));

    /// <summary>Eight octets of a file, little-endian.</summary>
    /// <param name="file">The file.</param>
    /// <param name="at">Where they lie.</param>
    /// <returns>The number.</returns>
    private static long Long(byte[] file, int at) => BinaryPrimitives.ReadInt64LittleEndian(file.AsSpan(at));

    /// <summary>An instruction that enters the kernel, behind a label or none. (A comment that names one has its semicolon first.)</summary>
    /// <returns>The expression.</returns>
    [GeneratedRegex(@"^\s*([\w.%$@]+:)?\s*(syscall|sysenter|int)\b", RegexOptions.IgnoreCase)]
    private static partial Regex SystemCall();
}
