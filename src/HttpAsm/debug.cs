#:package Iced@1.21.0
#:property PublishAot=false
#:property Nullable=enable
#:property LangVersion=preview
// =============================================================================
// debug.cs - what a debugger and a profiler want to know of libhttpasm.so, and NASM does not write down: read from its machine code and its labels. HttpAsm.asmproj runs it as it builds.
//
// stacks: how to walk the stack out of every instruction. Who stops in a function has to find who called it: where the return address lies, and where the function put the registers that its caller wants back. A C compiler
// writes that down as it makes the code (.eh_frame, the x86-64 ABI's chapter 3.7). Nobody did for our assembly, and by hand nobody would: three hundred thousand instructions, and one wrong line sends every stack astray. So
// until 2027-01-02 a stack that went through the library ended there: gdb's backtrace, perf's call graphs, a crash's report.
//
// But it is all in the code. Every function begins with its return address on top of the stack, and every instruction says what it does to rsp. So this program follows each path through the library and knows at each
// instruction how far behind rsp the caller's frame begins (the CFA), or, where the stack was aligned, which register or which place in memory has that; and where each of the registers is that a caller wants back. Where
// two paths meet they have to agree. What it cannot follow it refuses by name: then the code does something to its stack that no debugger could follow either, or this program has to learn it. It believes two things: that
// what is written through a pointer is none of the places where a register was saved, and that whoever is called through a pointer keeps to the ABI's rules. tests/native/unwind believes neither, and steps through the library.
//
// The result is an object file with .eh_frame alone, for a second link of the same objects. That adds a section and moves no function against another: each entry names its function by its distance from one of them
// (Library.From).
//
// The build id, which goes with it: a debugger that has a library without line numbers looks for another file with the same id, and takes its symbols. A linker makes the id of the whole file, symbols and all, so that a build
// with line numbers never has the id of one without. This one is made of what a process maps, the code and the data: each build of one source has the same, whatever it says about itself beside them.
//
// names: which function is where. NASM leaves every label in a library, and every constant of the include files: half a million names, seven eighths of the file. A package's library keeps the functions' alone, as a C compiler
// would have named them. Nothing else of the file changes, its build id included, so a build of the same source is the symbols of the packed one.
//
// Usage: dotnet run src/HttpAsm/debug.cs -- stacks LIBRARY OBJECT ARGUMENTS
//                                                                      reads a linked library that has its symbols, and writes the object, and a file of arguments for the second link
//        dotnet run src/HttpAsm/debug.cs -- check LIBRARY              reads one that has the table, and holds it against what the code says
//        dotnet run src/HttpAsm/debug.cs -- names LIBRARY              takes out of it every name but the functions'; one that has no other stays as it is
// Exit status: 0; 1 where something cannot be followed, or the check failed (each place is named); 2 for a wrong call.
// =============================================================================
using System.Buffers.Binary;
using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using System.Text;
using Iced.Intel;

if (args is not (["stacks", _, _, _] or ["check" or "names", _]))
{
    Console.Error.WriteLine("usage: dotnet run src/HttpAsm/debug.cs -- stacks LIBRARY OBJECT ARGUMENTS | check LIBRARY | names LIBRARY");
    return 2;
}
byte[] file = File.ReadAllBytes(args[1]);
var library = new Library(file);
if (args[0] == "names")
{
    if (Names.Keep(file, library) is { } kept)
        File.WriteAllBytes(args[1], kept);
    return 0;
}
var walk = new Walk(library);
walk.Follow();
if (walk.Troubles.Count != 0)
{
    foreach (string trouble in walk.Troubles.Take(40))
        Console.Error.WriteLine("stacks: " + trouble);
    Console.Error.WriteLine($"stacks: {walk.Troubles.Count} places in {args[1]} cannot be followed");
    return 1;
}
List<Entry> entries = Table.Of(library, walk);
if (args[0] == "check")
    return Check.Against(library, entries) ? 0 : 1;
byte[] frames = Table.Write(entries, out List<(int At, long Distance)> places);
File.WriteAllBytes(args[2], ElfObject.Write(frames, places));
File.WriteAllText(args[3], $"--eh-frame-hdr --build-id=0x{library.Identity()} \"{args[2]}\"\n");
Console.WriteLine($"stacks: {entries.Count} functions, {walk.Count} instructions followed, {entries.Sum(static e => e.Rows.Count)} rows, {frames.Length} octets; nothing leads to {walk.Left().Count()} labels");
return 0;

/// <summary>A linked library: its code, its labels, and what is where.</summary>
internal sealed class Library
{
    /// <summary>The name of the function that every entry is named by (abi.asm).</summary>
    internal const string From = "httpasm_abi_version";

    /// <summary>The file.</summary>
    private readonly byte[] _file;
    /// <summary>Each section's name, address, offset and size.</summary>
    private readonly List<(string Name, ulong Address, long Offset, long Size)> _sections = [];

    /// <summary>Reads the file's tables.</summary>
    /// <param name="file">The file.</param>
    /// <exception cref="InvalidDataException">It is no library for x86-64, or has no symbols: a Release build's has them, and a package's has none.</exception>
    internal Library(byte[] file)
    {
        _file = file;
        if (file.Length < 64 || BinaryPrimitives.ReadUInt32BigEndian(file) != 0x7F454C46 || file[4] != 2 || BinaryPrimitives.ReadUInt16LittleEndian(file.AsSpan(18)) != 62)
            throw new InvalidDataException("this is no ELF file for x86-64");
        long table = BinaryPrimitives.ReadInt64LittleEndian(file.AsSpan(0x28));
        int count = BinaryPrimitives.ReadUInt16LittleEndian(file.AsSpan(0x3C)), names = BinaryPrimitives.ReadUInt16LittleEndian(file.AsSpan(0x3E));
        ReadOnlySpan<byte> Header(int i) => _file.AsSpan((int)table + i * 64, 64);
        long namesAt = BinaryPrimitives.ReadInt64LittleEndian(Header(names)[24..]);
        for (int i = 0; i < count; i++)
            _sections.Add((Text(namesAt + BinaryPrimitives.ReadUInt32LittleEndian(Header(i))), BinaryPrimitives.ReadUInt64LittleEndian(Header(i)[16..]), BinaryPrimitives.ReadInt64LittleEndian(Header(i)[24..]),
                BinaryPrimitives.ReadInt64LittleEndian(Header(i)[32..])));
        int text = _sections.FindIndex(static s => s.Name == ".text"), symbols = _sections.FindIndex(static s => s.Name == ".symtab");
        if (text < 0 || symbols < 0)
            throw new InvalidDataException("the library has no symbols: it takes a Release build's, as it was linked");
        Begin = _sections[text].Address;
        End = Begin + (ulong)_sections[text].Size;
        long strings = _sections[BinaryPrimitives.ReadInt32LittleEndian(Header(symbols)[40..])].Offset;
        var labels = new SortedDictionary<ulong, SortedSet<string>>();
        var declared = new Dictionary<ulong, ulong>();
        var exported = new HashSet<string>();
        for (long at = _sections[symbols].Offset; at < _sections[symbols].Offset + _sections[symbols].Size; at += 24)
        {
            ReadOnlySpan<byte> symbol = file.AsSpan((int)at, 24);
            if (BinaryPrimitives.ReadUInt16LittleEndian(symbol[6..]) != text || Text(strings + BinaryPrimitives.ReadUInt32LittleEndian(symbol)) is not { Length: > 0 } name)
                continue;
            ulong address = BinaryPrimitives.ReadUInt64LittleEndian(symbol[8..]);
            if (!labels.TryGetValue(address, out SortedSet<string>? here))
                labels.Add(address, here = new SortedSet<string>(StringComparer.Ordinal));
            here.Add(name);
            if ((symbol[4] & 15) == 2)
                declared[address] = BinaryPrimitives.ReadUInt64LittleEndian(symbol[16..]);
            if (symbol[4] >> 4 == 1)
                exported.Add(name);
        }
        Labels = labels;
        Declared = declared;
        Exported = exported;
        CodeSection = text;
        // NASM has a label of a function's own begin with the function's name and a dot, and a macro's with two: what has no dot begins a function.
        Functions = [.. labels.Where(static l => l.Value.Any(static name => !name.Contains('.'))).Select(static l => (l.Key, l.Value.First(static name => !name.Contains('.'))))];
    }

    /// <summary>Where the code begins.</summary>
    internal ulong Begin { get; }
    /// <summary>Behind its last octet.</summary>
    internal ulong End { get; }
    /// <summary>The labels of the code, by their address.</summary>
    internal SortedDictionary<ulong, SortedSet<string>> Labels { get; }
    /// <summary>The labels that the sources declare as functions (global NAME:function), with the size that they give: something of another file calls them.</summary>
    internal Dictionary<ulong, ulong> Declared { get; }
    /// <summary>The names that the library exports.</summary>
    internal HashSet<string> Exported { get; }
    /// <summary>The number of the code's section.</summary>
    internal int CodeSection { get; }
    /// <summary>The functions, in their order. (Some are none: a few lines that several functions end with have a name of their own, and nobody calls them.)</summary>
    internal List<(ulong Address, string Name)> Functions { get; }

    /// <summary>The place that the entries count from.</summary>
    internal ulong Anchor => Functions.Find(static f => f.Name == From) is { Address: > 0 } found ? found.Address : throw new InvalidDataException($"the library has no {From}");

    /// <summary>A section's octets, and where they lie once it is loaded.</summary>
    /// <param name="name">Its name.</param>
    /// <param name="address">Where.</param>
    /// <returns>The octets; empty where there is no such section.</returns>
    internal ReadOnlySpan<byte> Section(string name, out ulong address)
    {
        (_, address, long offset, long size) = _sections.Find(s => s.Name == name);
        return _file.AsSpan((int)offset, (int)size);
    }

    /// <summary>The name of this code and its data: the SHA-1 of each section that a process maps, with where it lies, as a linker would make it of the whole file.</summary>
    /// <returns>It, in hexadecimal digits.</returns>
    /// <remarks>Of a library before its table of the stacks is in it, and before it has any id: neither of them is a part of it.</remarks>
    internal string Identity()
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA1);
        foreach ((string name, ulong address, long offset, long size) in _sections)
        {
            if (address == 0)
                continue;                                                           // (the symbols, and what else no process sees)
            hash.AppendData(Encoding.ASCII.GetBytes($"{name} {address:x} {size:x}\n"));
            if (name is not (".bss" or ".relro_padding"))
                hash.AppendData(_file.AsSpan((int)offset, (int)size));
        }
        return Convert.ToHexStringLower(hash.GetHashAndReset());
    }

    /// <summary>Octets by their address.</summary>
    /// <param name="address">Where.</param>
    /// <param name="most">How many, or fewer at a section's end.</param>
    /// <returns>Them; empty where nothing is.</returns>
    internal ReadOnlySpan<byte> At(ulong address, int most)
    {
        foreach ((_, ulong begin, long offset, long size) in _sections)
            if (begin != 0 && address >= begin && address < begin + (ulong)size)
                return _file.AsSpan((int)(offset + (long)(address - begin)), (int)Math.Min(most, size - (long)(address - begin)));
        return default;
    }

    /// <summary>The instruction at an address.</summary>
    /// <param name="address">Where.</param>
    /// <returns>It; an invalid one where there is none.</returns>
    internal Instruction Instruction(ulong address) =>
        address < Begin || address >= End ? default : Iced.Intel.Decoder.Create(64, new ByteArrayCodeReader(At(address, 15).ToArray()), address).Decode();

    /// <summary>The function that an address is in.</summary>
    /// <param name="address">It.</param>
    /// <returns>Its place in <see cref="Functions"/>.</returns>
    internal int FunctionOf(ulong address)
    {
        int low = 0, high = Functions.Count;
        while (low + 1 < high)
        {
            int middle = (low + high) / 2;
            if (Functions[middle].Address <= address)
                low = middle;
            else
                high = middle;
        }
        return low;
    }

    /// <summary>Behind a function's last octet: where the next one begins.</summary>
    /// <param name="function">Its place in <see cref="Functions"/>.</param>
    /// <returns>The address.</returns>
    internal ulong EndOf(int function) => function + 1 < Functions.Count ? Functions[function + 1].Address : End;

    /// <summary>An address in words.</summary>
    /// <param name="address">It.</param>
    /// <returns>"function+0x1a", and a label's name where there is one.</returns>
    internal string Words(ulong address)
    {
        (ulong begin, string name) = Functions[FunctionOf(address)];
        return $"{name}+0x{address - begin:x}{(Labels.TryGetValue(address, out SortedSet<string>? here) ? $" ({string.Join(", ", here)})" : "")}";
    }

    /// <summary>A name in the file, closed by a zero.</summary>
    /// <param name="at">Where.</param>
    /// <returns>It.</returns>
    private string Text(long at) => Encoding.ASCII.GetString(_file, (int)at, Array.IndexOf(_file, (byte)0, (int)at) - (int)at);
}

/// <summary>What is known of a value.</summary>
internal enum Kind : byte
{
    /// <summary>Nothing.</summary>
    Unknown,
    /// <summary>It is a number.</summary>
    Number,
    /// <summary>It is a place in the stack, so far from the CFA, where the caller's part of it begins.</summary>
    Cfa,
    /// <summary>It is a place in the stack, so far from where rsp stood behind an instruction that aligned it, or took as much as the function had worked out: how far that is from the CFA nobody knows beforehand.</summary>
    Aligned,
    /// <summary>It is what a register held as the function was called, and its caller may want back.</summary>
    Callers,
    /// <summary>It is an entry of a table: how far a place in the code lies behind the table's own beginning, whose address this is.</summary>
    Entry,
    /// <summary>It is the place in the code that such an entry names.</summary>
    Target,
}

/// <summary>A value, as far as it is known.</summary>
/// <param name="Kind">What is known.</param>
/// <param name="Number">The number, or the distance, or the register's number, or the table's address.</param>
/// <param name="At">The address of that instruction (<see cref="Kind.Aligned"/>).</param>
internal readonly record struct Value(Kind Kind, long Number = 0, ulong At = 0)
{
    /// <summary>The value so much further on; of what is not known nothing is known.</summary>
    /// <param name="by">How much.</param>
    /// <returns>It.</returns>
    internal Value Plus(long by) => Kind is Kind.Number or Kind.Cfa or Kind.Aligned ? this with { Number = Number + by } : default;
}

/// <summary>What is known before an instruction runs, on one way to it.</summary>
internal sealed class State
{
    /// <summary>rsp's number among the registers, and rbp's.</summary>
    internal const int Rsp = 4, Rbp = 5;
    /// <summary>The registers that a function gives back as it got them.</summary>
    internal static readonly int[] Kept = [3, 5, 12, 13, 14, 15];
    /// <summary>Those that it may leave with anything in them.</summary>
    internal static readonly int[] Given = [0, 1, 2, 6, 7, 8, 9, 10, 11];

    /// <summary>The sixteen registers, by the processor's numbers (rax, rcx, rdx, rbx, rsp, ...).</summary>
    private readonly Value[] _registers;
    /// <summary>What lies in the stack, as far as it is of any use: registers of the caller's, and places in the stack.</summary>
    private readonly SortedDictionary<(ulong Base, long Offset), Value> _memory;

    /// <summary>A function's beginning: its return address is on top of the stack.</summary>
    internal State()
    {
        _registers = new Value[16];
        _memory = [];
        foreach (int register in Kept)
            _registers[register] = new Value(Kind.Callers, register);
        _registers[Rsp] = new Value(Kind.Cfa, -8);
    }

    /// <summary>A copy.</summary>
    /// <param name="other">Of this.</param>
    [SetsRequiredMembers]
    private State(State other)
    {
        _registers = [.. other._registers];
        _memory = new SortedDictionary<(ulong, long), Value>(other._memory);
        IsZero = other.IsZero;
        Routines = other.Routines;
    }

    /// <summary>Where the routine begins whose return address the CFA lies behind: a function, or one inside a function that this calls. Several, in their order, where these go on in the same lines.</summary>
    internal required ulong[] Routines { get; set; }

    /// <summary>A routine inside a function took its own return address from the stack: it goes on as a part of whoever called it. What is known then is what its caller knew, but for what it changed.</summary>
    /// <param name="caller">What was known at the call.</param>
    /// <returns>What is known now, in the caller's terms.</returns>
    internal State In(State caller)
    {
        State state = caller.Copy();
        state.IsZero = null;
        for (int register = 0; register < 16; register++)
            state[register] = _registers[register] switch
            {
                { Kind: Kind.Cfa } place => caller[Rsp].Plus(place.Number),         // (where its caller's part of the stack began is where its caller's rsp stood)
                { Kind: Kind.Callers } value => caller[(int)value.Number],
                { Kind: Kind.Number } number => number,
                _ => default,
            };
        return state;
    }

    /// <summary>Whether the last result was zero (the flag ZF), where that is known.</summary>
    internal bool? IsZero { get; set; }

    /// <summary>A register's value.</summary>
    /// <param name="register">Its number.</param>
    /// <returns>What is known.</returns>
    internal Value this[int register]
    {
        get => _registers[register];
        set => _registers[register] = value;
    }

    /// <summary>A copy, to go on with.</summary>
    /// <returns>It.</returns>
    internal State Copy() => new(this);

    /// <summary>The value at a place in the stack.</summary>
    /// <param name="place">The place; nothing is known of what is no place.</param>
    /// <returns>What is known.</returns>
    internal Value Read(Value place) => place.Kind is Kind.Cfa or Kind.Aligned && _memory.TryGetValue((place.At, place.Number), out Value value) ? value : default;

    /// <summary>Writes to a place in the stack: what was known of whatever it covers is known no more. What is written elsewhere, or through a pointer that nobody knows, is taken not to be one of the places that anything here relies on: a
    /// function that wrote over them could not return.</summary>
    /// <param name="place">The place.</param>
    /// <param name="value">What is written, as far as it is known.</param>
    /// <param name="size">How many octets.</param>
    internal void Write(Value place, Value value, long size)
    {
        if (place.Kind is not (Kind.Cfa or Kind.Aligned))
            return;
        foreach ((ulong Base, long Offset) covered in _memory.Keys.Where(k => k.Base == place.At && k.Offset > place.Number - 8 && k.Offset - place.Number < size).ToList())
            _memory.Remove(covered);
        if (size == 8 && value.Kind is Kind.Cfa or Kind.Callers)
            _memory[(place.At, place.Number)] = value;
    }

    /// <summary>Forgets what lies below rsp, which is nobody's any more: whatever a function had there a later call writes over.</summary>
    internal void Trim()
    {
        Value top = _registers[Rsp];
        if (top.Kind is not (Kind.Cfa or Kind.Aligned))
            return;
        foreach ((ulong Base, long Offset) place in _memory.Keys.Where(k => k.Base == top.At && k.Offset < top.Number).ToList())
            _memory.Remove(place);
    }

    /// <summary>Two ways come together here: what both know of it stays known.</summary>
    /// <param name="other">The other way's state, with the same rsp.</param>
    /// <returns>Whether less is known than before.</returns>
    internal bool Meet(State other)
    {
        bool less = false;
        for (int i = 0; i < 16; i++)
            if (_registers[i] != other._registers[i] && _registers[i].Kind != Kind.Unknown)
            {
                _registers[i] = default;
                less = true;
            }
        foreach (((ulong, long) place, Value value) in _memory.ToList())
            if (!other._memory.TryGetValue(place, out Value there) || there != value)
            {
                _memory.Remove(place);
                less = true;
            }
        if (IsZero is not null && IsZero != other.IsZero)
        {
            IsZero = null;
            less = true;
        }
        if (Routines != other.Routines && other.Routines.Any(r => Array.BinarySearch(Routines, r) < 0))
        {
            Routines = [.. Routines.Union(other.Routines).Order()];
            less = true;
        }
        return less;
    }

    /// <summary>Which of the registers that a function gives back do not hold what its caller had in them.</summary>
    /// <returns>A bit for each of the sixteen.</returns>
    internal int Changed()
    {
        int changed = 0;
        foreach (int register in Kept)
            if (_registers[register] != new Value(Kind.Callers, register))
                changed |= 1 << register;
        return changed;
    }

    /// <summary>Where the caller's frame begins, as something that a debugger can work out here.</summary>
    /// <param name="rule">It.</param>
    /// <param name="lost">The registers that this may not go by, a bit for each: at a call those that it may leave with anything in them. A debugger that stands in the function called comes back to this rule for the frame above it.</param>
    /// <returns>Whether anything is known of it.</returns>
    internal bool TryFindCfa(out Rule rule, int lost = 0)
    {
        // What a register has it has for certain; a place in memory may have been written over through a pointer, as by a function that wipes its frame before it leaves. Of the registers those that stay across calls come
        // first, so that the rule changes as seldom as it can.
        foreach (int register in (int[])[Rsp, .. Kept, .. Given])
            if (_registers[register].Kind == Kind.Cfa && (lost >> register & 1) == 0)
            {
                rule = new Rule(register, -_registers[register].Number);
                return true;
            }
        foreach (((ulong at, long offset), Value value) in _memory)
            if (value.Kind == Kind.Cfa)
                foreach (int register in (int[])[Rbp, Rsp, 3, 12, 13, 14, 15])
                    if (_registers[register].Kind == Kind.Aligned && _registers[register].At == at && (lost >> register & 1) == 0)
                    {
                        rule = new Rule(register, -value.Number, offset - _registers[register].Number);
                        return true;
                    }
        rule = default;
        return false;
    }

    /// <summary>Where a register of the caller's is.</summary>
    /// <param name="register">Its number.</param>
    /// <param name="lost">The registers that the answer may not go by, as <see cref="TryFindCfa"/> has it.</param>
    /// <returns>The place. The register itself as long as it has it, for the reason that <see cref="TryFindCfa"/> has; but not at a call of a routine that uses it as its own, as it may where the caller has saved it.</returns>
    internal Place Find(int register, int lost)
    {
        var wanted = new Value(Kind.Callers, register);
        if (_registers[register] == wanted && (lost >> register & 1) == 0)
            return default;
        foreach (((ulong at, long offset), Value value) in _memory)
            if (value == wanted && at == 0)
                return new Place(Where.FromCfa, 0, offset);
        // In a part of the stack that was aligned: as far from rsp, or from another register that has to do with that, as it was put.
        foreach (((ulong at, long offset), Value value) in _memory)
            if (value == wanted)
                foreach (int holder in (int[])[Rsp, .. Kept])
                    if (_registers[holder].Kind == Kind.Aligned && _registers[holder].At == at && (lost >> holder & 1) == 0)
                        return new Place(Where.FromRegister, holder, offset - _registers[holder].Number);
        return _registers[register] == wanted ? default : new Place(Where.Nowhere);
    }
}

/// <summary>What a <see cref="Place"/> is.</summary>
internal enum Where : byte
{
    /// <summary>The register itself: it has what the caller had in it, still or again.</summary>
    Itself,
    /// <summary>In memory, at a distance from the CFA.</summary>
    FromCfa,
    /// <summary>In memory, at a distance from what another register holds.</summary>
    FromRegister,
    /// <summary>Nowhere: the function does not give it back.</summary>
    Nowhere,
}

/// <summary>Where a register of the caller's is kept.</summary>
/// <param name="Where">In which way.</param>
/// <param name="Register">The other register's number (<see cref="Where.FromRegister"/>).</param>
/// <param name="Offset">The distance.</param>
internal readonly record struct Place(Where Where, int Register = 0, long Offset = 0);

/// <summary>How a debugger finds the CFA: a register and a distance; or what lies in memory so far from that register, and the distance from there; or, in a loop that takes the stack a page at a time, a register, a distance, and so much
/// more for each round that is still to come.</summary>
/// <param name="Register">The register.</param>
/// <param name="Offset">The distance.</param>
/// <param name="Slot">Where in memory the place is kept, from the register on; null: the register has it itself.</param>
/// <param name="Counter">The register that counts the rounds still to come; -1: no such loop.</param>
/// <param name="Each">What each of these will take of the stack.</param>
internal readonly record struct Rule(int Register, long Offset, long? Slot = null, int Counter = -1, long Each = 0);

/// <summary>Follows every way through the code.</summary>
/// <param name="library">The library.</param>
internal sealed class Walk(Library library)
{
    /// <summary>So many different depths of the stack are looked at for one instruction: a loop that takes it a page at a time has one for each round, and the largest frame has 21 pages.</summary>
    private const int MostDepths = 64;

    /// <summary>What is known before each instruction, for each value of rsp that it is reached with.</summary>
    private readonly Dictionary<ulong, List<State>> _states = [];
    /// <summary>The instructions, once each.</summary>
    private readonly Dictionary<ulong, Instruction> _code = [];
    /// <summary>What to go on with.</summary>
    private readonly Stack<(ulong Address, State State)> _next = new();
    /// <summary>What was known at each call of a routine, by where that begins: for one that does not come back.</summary>
    private readonly Dictionary<ulong, List<State>> _calls = [];
    /// <summary>The instructions that call a routine, by where that begins.</summary>
    private readonly Dictionary<ulong, HashSet<ulong>> _sites = [];
    /// <summary>The registers that a routine was seen to return with something else in them than it was called with, though a function gives them back, a bit for each: among our own some hand a place to write at, or a count, on in rbx.</summary>
    private readonly Dictionary<ulong, int> _changes = [];
    /// <summary>Where a routine went on as a part of its caller, and what was known there.</summary>
    private readonly Dictionary<ulong, List<(ulong Address, State State)>> _exits = [];
    /// <summary>Says which registers an instruction writes.</summary>
    private readonly InstructionInfoFactory _info = new();

    /// <summary>The places that are in <see cref="Troubles"/> already.</summary>
    private readonly HashSet<ulong> _troubled = [];

    /// <summary>What could not be followed, each place in a line.</summary>
    internal List<string> Troubles { get; } = [];

    /// <summary>How many instructions were reached.</summary>
    internal int Count => _states.Count;

    /// <summary>What is known before an instruction, for each depth of the stack.</summary>
    /// <param name="address">Its address.</param>
    /// <returns>The states; null: nothing leads there.</returns>
    internal List<State>? At(ulong address) => _states.GetValueOrDefault(address);

    /// <summary>The instruction at an address that was reached.</summary>
    /// <param name="address">It.</param>
    /// <returns>The instruction.</returns>
    internal Instruction Code(ulong address) => _code[address];

    /// <summary>The registers that a call may leave with anything in them.</summary>
    /// <param name="call">The instruction. Of one that calls through a register or a table nobody knows whom, so that is taken to keep to the rules.</param>
    /// <returns>A bit for each of the sixteen; 0 for an instruction that calls nobody.</returns>
    internal int Lost(in Instruction call)
    {
        if (call.FlowControl is not (FlowControl.Call or FlowControl.IndirectCall))
            return 0;
        int lost = 0;
        foreach (int register in State.Given)
            lost |= 1 << register;
        return call.Op0Kind == OpKind.NearBranch64 ? lost | _changes.GetValueOrDefault(call.NearBranchTarget) : lost;
    }

    /// <summary>Goes every way, from each function's beginning on.</summary>
    internal void Follow()
    {
        foreach (ulong address in library.Declared.Keys)
            _next.Push((address, new State { Routines = [address] }));
        Go();
        // What has a function's name and was not come to yet is called by its address: a thread's function, a callback. (First of all those that are come to by a jump alone, which are no functions, whatever their name.)
        foreach ((ulong address, _) in library.Functions)
            if (!_states.ContainsKey(address))
                _next.Push((address, new State { Routines = [address] }));
        Go();
    }

    /// <summary>The labels that no way leads to, and which are not the end of anything: a table among the code has one, and so has code that is there for nothing.</summary>
    /// <returns>Their addresses.</returns>
    internal IEnumerable<ulong> Left() => library.Labels.Where(l => !_states.ContainsKey(l.Key) && !l.Value.Any(static name => name.EndsWith(".end", StringComparison.Ordinal) || name.StartsWith("..@", StringComparison.Ordinal))).Select(static l => l.Key);

    /// <summary>The places that a table of jumps names: each entry is the distance from the table's own beginning, in 32 bits. It ends where one names no label of the function that jumps.</summary>
    /// <param name="table">The table's address.</param>
    /// <param name="from">The jump.</param>
    /// <returns>The places.</returns>
    private List<ulong> Targets(ulong table, ulong from)
    {
        int function = library.FunctionOf(from);
        ulong begin = library.Functions[function].Address, end = library.EndOf(function);
        var targets = new List<ulong>();
        for (ulong at = table; library.At(at, 4) is { Length: 4 } entry; at += 4)
        {
            ulong target = table + (ulong)(long)BinaryPrimitives.ReadInt32LittleEndian(entry);
            if (target < begin || target >= end || !library.Labels.ContainsKey(target))
                break;
            targets.Add(target);
        }
        return targets;
    }

    /// <summary>Goes on with what there is to go on with, until there is nothing.</summary>
    private void Go()
    {
        while (_next.TryPop(out (ulong Address, State State) next))
        {
            (ulong address, State state) = next;
            while (Arrive(address, ref state))
            {
                Instruction i = _code[address];
                State before = state;
                if (!state.TryFindCfa(out _, Lost(i)))
                {
                    Trouble(address, "nothing that outlives this call knows where the caller's frame begins");
                    break;
                }
                state = state.Copy();
                if (!Run(i, state, out string? trouble))
                {
                    Trouble(address, trouble!);
                    break;
                }
                state.Trim();
                if (i.FlowControl != FlowControl.Return && state[State.Rsp] is { Kind: Kind.Cfa, Number: >= 0 })
                {
                    // It has taken its own return address from the stack: whoever called it goes on here.
                    Leave(i.NextIP, state);
                    break;
                }
                if (i.FlowControl is FlowControl.ConditionalBranch or FlowControl.UnconditionalBranch && i.Op0Kind == OpKind.NearBranch64)
                {
                    bool? taken = i.FlowControl == FlowControl.UnconditionalBranch ? true : i.ConditionCode switch { ConditionCode.e => before.IsZero, ConditionCode.ne => !before.IsZero, _ => null };
                    if (i.NearBranchTarget < library.Begin || i.NearBranchTarget >= library.End)
                    {
                        // (out of the library: a last call of another one's function, by the table of those)
                        if (state[State.Rsp] != new Value(Kind.Cfa, -8))
                            Trouble(address, "it goes to another library, and the stack is not as at a call");
                    }
                    else if (taken != false)
                        _next.Push((i.NearBranchTarget, state.Copy()));
                    if (taken == true)
                        break;
                }
                else if (i.FlowControl == FlowControl.IndirectBranch)
                {
                    // Through a table; or to another function's beginning, as a last call, with the stack as it was at our own.
                    if (i.Op0Kind == OpKind.Register && state[Number(i.Op0Register)] is { Kind: Kind.Target } place)
                        foreach (ulong target in Targets((ulong)place.Number, address))
                            _next.Push((target, state.Copy()));
                    else if (state[State.Rsp] != new Value(Kind.Cfa, -8))
                        Trouble(address, "where it goes is not known, and the stack is not as at a call");
                    break;
                }
                else if (i.FlowControl == FlowControl.Return)
                {
                    if (before[State.Rsp] != new Value(Kind.Cfa, -8))
                        Trouble(address, $"it returns, and its return address is not on top of the stack ({before[State.Rsp]})");
                    foreach (ulong routine in before.Routines)
                        Change(routine, before.Changed());
                    break;
                }
                else if (i.FlowControl is FlowControl.Exception or FlowControl.Interrupt && i.Mnemonic != Mnemonic.Int3)
                {
                    break;
                }
                else if (i.FlowControl == FlowControl.Call && i.Op0Kind == OpKind.NearBranch64 && i.NearBranchTarget >= library.Begin && i.NearBranchTarget < library.End)
                {
                    Enter(i.NearBranchTarget, address, before);
                }
                address = i.NextIP;
            }
        }
    }

    /// <summary>A routine returns with something else in registers than it was called with: whoever calls it knows less behind the call than was thought.</summary>
    /// <param name="routine">Where it begins.</param>
    /// <param name="changed">The registers, a bit for each.</param>
    private void Change(ulong routine, int changed)
    {
        int known = _changes.GetValueOrDefault(routine);
        if ((known | changed) == known)
            return;
        _changes[routine] = known | changed;
        if (!_sites.TryGetValue(routine, out HashSet<ulong>? sites))
            return;
        foreach (ulong site in sites)
            foreach (State state in _states[site])
            {
                State behind = state.Copy();
                if (Run(_code[site], behind, out string? trouble))
                {
                    behind.Trim();
                    _next.Push((_code[site].NextIP, behind));
                }
                else
                    Trouble(site, trouble);
            }
    }

    /// <summary>A call: whatever is called begins with its return address on top of the stack, a function as well as a routine inside one.</summary>
    /// <param name="routine">Where it begins.</param>
    /// <param name="site">The instruction that calls it.</param>
    /// <param name="caller">What is known at the call.</param>
    private void Enter(ulong routine, ulong site, State caller)
    {
        if (!_calls.TryGetValue(routine, out List<State>? calls))
        {
            _calls.Add(routine, calls = []);
            _sites.Add(routine, []);
            _next.Push((routine, new State { Routines = [routine] }));
        }
        _sites[routine].Add(site);
        if (calls.Find(c => c[State.Rsp] == caller[State.Rsp]) is { } known)
        {
            if (!known.Meet(caller))
                return;                                 // (somebody who knew no more called it before, at the same depth)
            caller = known;
        }
        else
            calls.Add(caller.Copy());
        if (_exits.TryGetValue(routine, out List<(ulong Address, State State)>? exits))
            foreach ((ulong address, State state) in exits)
                _next.Push((address, state.In(caller)));
    }

    /// <summary>A routine goes on as a part of its caller, without its return address: with a failure, as a rule, that ends the function.</summary>
    /// <param name="address">Where.</param>
    /// <param name="state">What is known there, in the routine's terms.</param>
    private void Leave(ulong address, State state)
    {
        foreach (ulong routine in state.Routines)
        {
            if (!_exits.TryGetValue(routine, out List<(ulong Address, State State)>? exits))
                _exits.Add(routine, exits = []);
            exits.Add((address, state.Copy()));
            if (!_calls.TryGetValue(routine, out List<State>? calls))
            {
                Trouble(address, $"a function takes its own return address from the stack, and nobody is known who called it: {library.Words(routine)}");
                continue;
            }
            foreach (State caller in calls)
                _next.Push((address, state.In(caller)));
        }
    }

    /// <summary>Notes what cannot be followed.</summary>
    /// <param name="address">Where.</param>
    /// <param name="what">What.</param>
    private void Trouble(ulong address, string what)
    {
        if (_troubled.Add(address))
            Troubles.Add($"{library.Words(address)}: {(_code.TryGetValue(address, out Instruction i) ? i.ToString() : "nothing that is code")}: {what}");
    }

    /// <summary>Comes to an instruction.</summary>
    /// <param name="address">It.</param>
    /// <param name="state">What is known on this way; behind the call, what is known on all ways that came here with the same rsp.</param>
    /// <returns>Whether to go on from here: somebody was here before who knew no more than that.</returns>
    private bool Arrive(ulong address, ref State state)
    {
        if (!_code.ContainsKey(address))
        {
            Instruction i = library.Instruction(address);
            if (i.IsInvalid)
            {
                Trouble(address, "a way leads here");
                return false;
            }
            _code.Add(address, i);
        }
        if (_code[address] is { Op0Kind: OpKind.MemoryESRDI, Mnemonic: Mnemonic.Stosb or Mnemonic.Stosd or Mnemonic.Stosq or Mnemonic.Movsb or Mnemonic.Movsd or Mnemonic.Movsq } text && (!text.HasRepPrefix || state[1].Kind == Kind.Number))
        {
            // It writes from rdi on, piece by piece, and a debugger may stop it between two of them: what it covers is gone before it is over. (Where nobody knows how many pieces there are, they are somebody's text in a buffer
            // that is large enough for it. A frame that is wiped has a size that the code says.)
            state = state.Copy();
            state.Write(state[7], default, text.MemorySize.GetSize() * (text.HasRepPrefix ? state[1].Number : 1));
        }
        if (!_states.TryGetValue(address, out List<State>? here))
            _states.Add(address, here = []);
        Value top = state[State.Rsp];
        State? known = here.Find(s => s[State.Rsp] == top);
        if (known is null)
        {
            if (here.Count == MostDepths)
                return false;                           // (a loop whose rounds nobody knows beforehand: what these have in common, the next ones have as well, or Table refuses it)
            here.Add(state.Copy());
            return true;
        }
        if (!known.Meet(state))
            return false;
        state = known.Copy();
        return true;
    }

    /// <summary>A register's number.</summary>
    /// <param name="register">The register, or a part of it.</param>
    /// <returns>It; -1 for one that is none of the sixteen.</returns>
    private static int Number(Register register) => register.IsGPR() ? register.GetFullRegister() - Register.RAX : -1;

    /// <summary>The place that a memory operand names, where it is in the stack.</summary>
    /// <param name="i">The instruction.</param>
    /// <param name="state">What is known.</param>
    /// <returns>It.</returns>
    private static Value Place(in Instruction i, State state) => i.MemoryIndex == Register.None && Number(i.MemoryBase) is >= 0 and int register ? state[register].Plus((long)i.MemoryDisplacement64) : default;

    /// <summary>What one instruction changes of what is known.</summary>
    /// <param name="i">The instruction.</param>
    /// <param name="state">What is known before it; behind the call, behind it.</param>
    /// <param name="trouble">Why it cannot be followed.</param>
    /// <returns>Whether it can.</returns>
    private bool Run(in Instruction i, State state, [NotNullWhen(false)] out string? trouble)
    {
        trouble = null;
        bool? isZero = null;
        int first = i.OpCount > 0 && i.Op0Kind == OpKind.Register ? Number(i.Op0Register) : -1;
        bool isWhole = first >= 0 && i.Op0Register.IsGPR64(), isSimple = false;
        switch (i.Mnemonic)
        {
            case Mnemonic.Push:
                Value pushed = first >= 0 ? state[first] : default;
                state[State.Rsp] = state[State.Rsp].Plus(-8);
                state.Write(state[State.Rsp], pushed, 8);
                return true;
            case Mnemonic.Pushfq:
                state[State.Rsp] = state[State.Rsp].Plus(-8);
                state.Write(state[State.Rsp], default, 8);
                return true;
            case Mnemonic.Pop when first >= 0:
                Value popped = state.Read(state[State.Rsp]);
                state[State.Rsp] = state[State.Rsp].Plus(8);
                state[first] = popped;
                isSimple = true;
                break;
            case Mnemonic.Popfq:
                state[State.Rsp] = state[State.Rsp].Plus(8);
                state.IsZero = null;
                return true;
            case Mnemonic.Mov when isWhole:
                state[first] = i.Op1Kind switch
                {
                    OpKind.Register when Number(i.Op1Register) is >= 0 and int from => state[from],
                    OpKind.Memory => state.Read(Place(i, state)),
                    OpKind.Memory or OpKind.Register => default,
                    _ => new Value(Kind.Number, (long)i.GetImmediate(1)),
                };
                isSimple = true;
                break;
            case Mnemonic.Mov when first >= 0 && i.Op0Register.IsGPR32() && i.Op1Kind is not (OpKind.Register or OpKind.Memory):
                state[first] = new Value(Kind.Number, (long)(uint)i.GetImmediate(1));       // (the upper half goes to zero)
                isSimple = true;
                break;
            case Mnemonic.Mov when i.Op0Kind == OpKind.Memory:
                state.Write(Place(i, state), i.Op1Kind == OpKind.Register && i.Op1Register.IsGPR64() ? state[Number(i.Op1Register)] : default, i.MemorySize.GetSize());
                return true;
            case Mnemonic.Lea when isWhole:
                state[first] = i.IsIPRelativeMemoryOperand ? new Value(Kind.Number, (long)i.IPRelativeMemoryAddress) : Place(i, state);
                isSimple = true;
                break;
            case Mnemonic.Movsxd when isWhole && i.Op1Kind == OpKind.Memory && i.MemoryIndexScale == 4 && i.MemoryDisplacement64 == 0 && Number(i.MemoryBase) is >= 0 and int table && state[table].Kind == Kind.Number:
                state[first] = new Value(Kind.Entry, state[table].Number);
                isSimple = true;
                break;
            case Mnemonic.Add when isWhole && state[first].Kind == Kind.Entry && i.Op1Kind == OpKind.Register && state[Number(i.Op1Register)] == new Value(Kind.Number, state[first].Number):
                state[first] = new Value(Kind.Target, state[first].Number);
                isSimple = true;
                break;
            case Mnemonic.Add or Mnemonic.Sub when isWhole:
                Value by = i.Op1Kind == OpKind.Register ? state[Number(i.Op1Register)] : i.Op1Kind == OpKind.Memory ? default : new Value(Kind.Number, (long)i.GetImmediate(1));
                state[first] = by.Kind == Kind.Number ? state[first].Plus(i.Mnemonic == Mnemonic.Add ? by.Number : -by.Number) : default;
                isSimple = true;
                break;
            case Mnemonic.Inc or Mnemonic.Dec when first >= 0 && state[first].Kind == Kind.Number && (isWhole || i.Op0Register.IsGPR32()):
                state[first] = state[first].Plus(i.Mnemonic == Mnemonic.Inc ? 1 : -1);
                isZero = state[first].Number == 0;
                isSimple = true;
                break;
            case Mnemonic.Test when first >= 0 && i.Op1Kind == OpKind.Register && i.Op0Register == i.Op1Register && state[first].Kind == Kind.Number:
                isZero = state[first].Number == 0;
                isSimple = true;
                break;
            case Mnemonic.Xor when first >= 0 && i.Op1Kind == OpKind.Register && i.Op0Register == i.Op1Register && (isWhole || i.Op0Register.IsGPR32()):
                state[first] = new Value(Kind.Number, 0);
                isZero = true;
                isSimple = true;
                break;
            case Mnemonic.And when first == State.Rsp && isWhole && i.Op1Kind != OpKind.Register:
                state[State.Rsp] = new Value(Kind.Aligned, 0, i.IP);
                isSimple = true;
                break;
            case Mnemonic.Leave:
                state[State.Rsp] = state[State.Rbp].Plus(8);
                state[State.Rbp] = state.Read(state[State.Rbp]);
                isSimple = true;
                break;
        }
        if (!isSimple)
        {
            // Whatever it writes is not known any more, but by a call, which leaves rsp and what the one called gives back.
            foreach (UsedRegister used in _info.GetInfo(i).GetUsedRegisters())
                if (used.Access is OpAccess.Write or OpAccess.ReadWrite or OpAccess.CondWrite or OpAccess.ReadCondWrite && Number(used.Register) is >= 0 and int written && !(written == State.Rsp && i.FlowControl is FlowControl.Call or FlowControl.IndirectCall))
                    state[written] = default;
            for (int lost = Lost(i), register = 0; lost != 0; lost >>= 1, register++)
                if ((lost & 1) != 0)
                    state[register] = default;
            // What it writes to memory: a place that matters may hold something else now.
            if (i.OpCount > 0 && i.Op0Kind == OpKind.Memory && i.Mnemonic is not (Mnemonic.Cmp or Mnemonic.Test or Mnemonic.Prefetchw or Mnemonic.Or))
                state.Write(Place(i, state), default, i.MemorySize.GetSize());
        }
        if (i.Mnemonic is Mnemonic.Inc or Mnemonic.Dec || (i.RflagsModified & RflagsBits.ZF) != 0)
            state.IsZero = isZero;
        if (state[State.Rsp].Kind is not (Kind.Cfa or Kind.Aligned))
            state[State.Rsp] = new Value(Kind.Aligned, 0, i.IP);                    // (a frame whose size is worked out as the function runs: a place of its own, as one that was aligned)
        if (!state.TryFindCfa(out _) && i.FlowControl != FlowControl.Return)
        {
            trouble = "nothing knows behind it where the caller's frame begins";
            return false;
        }
        return true;
    }
}

/// <summary>What holds from an instruction on.</summary>
/// <param name="Address">The instruction.</param>
/// <param name="Cfa">How to find the CFA.</param>
/// <param name="Saved">Where the caller's registers are, in the order of <see cref="State.Kept"/>.</param>
internal sealed record Row(ulong Address, Rule Cfa, Place[] Saved);

/// <summary>A function, and how to walk out of each of its instructions.</summary>
/// <param name="Begin">Its first octet.</param>
/// <param name="End">Behind its last one.</param>
/// <param name="Name">Its name.</param>
/// <param name="Distance">How far it is from <see cref="Library.From"/>.</param>
/// <param name="Rows">What holds where, each until the next one.</param>
internal sealed record Entry(ulong Begin, ulong End, string Name, long Distance, List<Row> Rows);

/// <summary>Makes the table and writes it.</summary>
internal static class Table
{
    /// <summary>DWARF's numbers of the registers, by the processor's.</summary>
    internal static readonly byte[] Numbers = [0, 2, 1, 3, 7, 6, 4, 5, 8, 9, 10, 11, 12, 13, 14, 15];

    /// <summary>What holds at each instruction of each function.</summary>
    /// <param name="library">The library.</param>
    /// <param name="walk">What the walk found, without a trouble.</param>
    /// <returns>The functions.</returns>
    /// <exception cref="InvalidDataException">An instruction has several depths of the stack, and no register says which.</exception>
    internal static List<Entry> Of(Library library, Walk walk)
    {
        var entries = new List<Entry>();
        ulong anchor = library.Anchor;
        for (int f = 0; f < library.Functions.Count; f++)
        {
            (ulong begin, string name) = library.Functions[f];
            ulong end = library.EndOf(f);
            var rows = new List<Row>();
            // (What nobody comes to, the filling between two functions and a table among the code, goes by the row before it: nobody is ever asked there.)
            for (ulong at = begin; at < end;)
            {
                if (walk.At(at) is not { } states)
                {
                    at++;
                    continue;
                }
                int lost = walk.Lost(walk.Code(at));
                var row = new Row(at, Cfa(states, library, at, lost), Saved(states, lost));
                if (rows.Count == 0 || rows[^1].Cfa != row.Cfa || !rows[^1].Saved.SequenceEqual(row.Saved))
                    rows.Add(row);
                at = walk.Code(at).NextIP;
            }
            entries.Add(new Entry(begin, end, name, (long)(begin - anchor), rows));
        }
        return entries;
    }

    /// <summary>How to find the CFA before an instruction, whatever the depth of its stack.</summary>
    /// <param name="states">What is known there, for each depth.</param>
    /// <param name="library">The library, for a name.</param>
    /// <param name="address">The instruction.</param>
    /// <param name="lost">The registers that it may not go by: as <see cref="State.TryFindCfa"/> has it.</param>
    /// <returns>The rule.</returns>
    /// <exception cref="InvalidDataException">No register says which depth it is.</exception>
    private static Rule Cfa(List<State> states, Library library, ulong address, int lost)
    {
        Rule[] rules = [.. states.Select(s => s.TryFindCfa(out Rule rule, lost) ? rule : default)];
        if (rules.All(r => r == rules[0]))
            return rules[0];
        // Something that does not move with the stack has it on every way: a register or a place that was set before the loop.
        foreach (int register in (int[])[.. State.Kept, .. State.Given])
            if ((lost >> register & 1) == 0 && states.All(s => s[register].Kind == Kind.Cfa && s[register] == states[0][register]))
                return new Rule(register, -states[0][register].Number);
        // A loop that takes the stack a page at a time: the register that counts its rounds says how much is taken.
        foreach (int counter in (int[])[.. State.Kept, .. State.Given])
        {
            if ((lost >> counter & 1) != 0 || states.Any(s => s[counter].Kind != Kind.Number || s[State.Rsp].Kind != Kind.Cfa))
                continue;
            long rounds = states[1][counter].Number - states[0][counter].Number, depth = states[0][State.Rsp].Number - states[1][State.Rsp].Number;
            if (rounds == 0 || depth % rounds != 0)
                continue;
            long each = depth / rounds, offset = -states[0][State.Rsp].Number - each * states[0][counter].Number;
            if (states.All(s => -s[State.Rsp].Number == offset + each * s[counter].Number))
                return new Rule(State.Rsp, offset, null, counter, each);
        }
        throw new InvalidDataException($"{library.Words(address)}: the stack has {states.Count} depths here, and no register says which");
    }

    /// <summary>Where the caller's registers are before an instruction: what every way to it agrees on.</summary>
    /// <param name="states">What is known there.</param>
    /// <param name="lost">The registers that none may go by, as <see cref="State.TryFindCfa"/> has it.</param>
    /// <returns>For each of <see cref="State.Kept"/>, its place.</returns>
    private static Place[] Saved(List<State> states, int lost) => [.. State.Kept.Select(register =>
    {
        Place place = states[0].Find(register, lost);
        return states.All(s => s.Find(register, lost) == place) ? place : new Place(Where.Nowhere);
    })];

    /// <summary>Writes the table in DWARF's form (.eh_frame: the x86-64 ABI, and the Linux Standard Base's "Exception Frames").</summary>
    /// <param name="entries">The functions.</param>
    /// <param name="places">Where in the section a function's address is to be put, and which one.</param>
    /// <returns>The section.</returns>
    internal static byte[] Write(List<Entry> entries, out List<(int At, long Distance)> places)
    {
        var to = new List<byte>();
        places = [];
        // What all entries have in common: CFA = rsp + 8 at a function's beginning, and the return address just below it.
        int start = Begin(to);
        Put32(to, 0);
        to.AddRange([1, (byte)'z', (byte)'R', 0, 1, 0x78, 16, 1, 0x1B]);            // version 1; code counted in octets, data in -8; the return address is column 16; addresses are 32 bits, from where they stand
        to.AddRange([0x0C, 7, 8, 0x80 | 16, 1]);                                    // DW_CFA_def_cfa rsp, 8; DW_CFA_offset rip, CFA - 8
        End(to, start);
        foreach (Entry entry in entries)
        {
            int at = Begin(to);
            Put32(to, at);                                                          // (how far back what they have in common begins: at 0, and the count is from here)
            places.Add((to.Count, entry.Distance));
            Put32(to, 0);
            Put32(to, (uint)(entry.End - entry.Begin));
            to.Add(0);
            var last = new Row(entry.Begin, new Rule(State.Rsp, 8), new Place[State.Kept.Length]);
            foreach (Row row in entry.Rows)
            {
                Advance(to, row.Address - last.Address);
                Change(to, last, row);
                last = row;
            }
            End(to, at);
        }
        return [.. to];
    }

    /// <summary>Begins an entry: its length comes at its end.</summary>
    /// <param name="to">The section.</param>
    /// <returns>Where what is counted begins.</returns>
    private static int Begin(List<byte> to)
    {
        Put32(to, 0);
        return to.Count;
    }

    /// <summary>Ends an entry: filled up to a multiple of eight octets, and its length written.</summary>
    /// <param name="to">The section.</param>
    /// <param name="begin">What <see cref="Begin"/> said.</param>
    private static void End(List<byte> to, int begin)
    {
        while (to.Count % 8 != 0)
            to.Add(0);                                                              // DW_CFA_nop
        Span<byte> length = stackalloc byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(length, to.Count - begin);
        for (int i = 0; i < 4; i++)
            to[begin - 4 + i] = length[i];
    }

    /// <summary>Moves on by so many octets of code.</summary>
    /// <param name="to">The section.</param>
    /// <param name="by">How many.</param>
    private static void Advance(List<byte> to, ulong by)
    {
        if (by == 0)
            return;
        if (by < 64)
            to.Add((byte)(0x40 | by));
        else if (by < 256)
            to.AddRange([2, (byte)by]);
        else if (by < 65536)
            to.AddRange([3, (byte)by, (byte)(by >> 8)]);
        else
        {
            to.Add(4);
            Put32(to, (uint)by);
        }
    }

    /// <summary>Writes what is different from one row to the next.</summary>
    /// <param name="to">The section.</param>
    /// <param name="last">What held so far.</param>
    /// <param name="row">What holds now.</param>
    /// <exception cref="InvalidDataException">A register is kept where nobody keeps one: at an address that is no multiple of eight.</exception>
    private static void Change(List<byte> to, Row last, Row row)
    {
        if (row.Cfa != last.Cfa)
        {
            byte register = Numbers[row.Cfa.Register];
            bool isPlain = row.Cfa.Slot is null && row.Cfa.Counter < 0, wasPlain = last.Cfa.Slot is null && last.Cfa.Counter < 0;
            if (isPlain && wasPlain && row.Cfa.Register == last.Cfa.Register)
            {
                to.Add(0x0E);                                                       // DW_CFA_def_cfa_offset
                PutUnsigned(to, (ulong)row.Cfa.Offset);
            }
            else if (isPlain)
            {
                to.AddRange([0x0C, register]);                                      // DW_CFA_def_cfa
                PutUnsigned(to, (ulong)row.Cfa.Offset);
            }
            else
            {
                var expression = new List<byte>();
                if (row.Cfa.Slot is long slot)
                {
                    expression.Add((byte)(0x70 + register));                        // DW_OP_breg: the register and the slot's distance,
                    PutSigned(expression, slot);
                    expression.Add(0x06);                                           // DW_OP_deref: what lies there,
                    expression.Add(0x23);                                           // DW_OP_plus_uconst: and the distance from that
                    PutUnsigned(expression, (ulong)row.Cfa.Offset);
                }
                else
                {
                    expression.Add((byte)(0x70 + register));
                    PutSigned(expression, row.Cfa.Offset);
                    expression.AddRange([(byte)(0x70 + Numbers[row.Cfa.Counter]), 0, 0x11]);    // the counter, DW_OP_consts
                    PutSigned(expression, row.Cfa.Each);
                    expression.AddRange([0x1E, 0x22]);                              // DW_OP_mul, DW_OP_plus
                }
                to.Add(0x0F);                                                       // DW_CFA_def_cfa_expression
                PutUnsigned(to, (ulong)expression.Count);
                to.AddRange(expression);
            }
        }
        for (int i = 0; i < State.Kept.Length; i++)
        {
            if (row.Saved[i] == last.Saved[i])
                continue;
            byte register = Numbers[State.Kept[i]];
            switch (row.Saved[i])
            {
                case { Where: Where.Nowhere }:
                    to.AddRange([0x07, register]);                                  // DW_CFA_undefined
                    break;
                case { Where: Where.Itself }:
                    to.AddRange([0x08, register]);                                  // DW_CFA_same_value
                    break;
                case { Where: Where.FromCfa, Offset: < 0 and long place } when place % 8 == 0:
                    to.Add((byte)(0x80 | register));                                // DW_CFA_offset, in eighths
                    PutUnsigned(to, (ulong)(-place / 8));
                    break;
                case { Where: Where.FromRegister } place:
                    var expression = new List<byte> { (byte)(0x70 + Numbers[place.Register]) };     // DW_OP_breg
                    PutSigned(expression, place.Offset);
                    to.AddRange([0x10, register]);                                  // DW_CFA_expression: it lies where that says
                    PutUnsigned(to, (ulong)expression.Count);
                    to.AddRange(expression);
                    break;
                default:
                    throw new InvalidDataException($"a register is kept at {row.Saved[i].Offset} from the caller's frame, which is no multiple of eight below it");
            }
        }
    }

    /// <summary>Writes 32 bits.</summary>
    /// <param name="to">Where.</param>
    /// <param name="value">What.</param>
    private static void Put32(List<byte> to, long value)
    {
        for (int i = 0; i < 4; i++)
            to.Add((byte)(value >> 8 * i));
    }

    /// <summary>Writes a number that is not below zero in as few octets as it takes (LEB128).</summary>
    /// <param name="to">Where.</param>
    /// <param name="value">What.</param>
    private static void PutUnsigned(List<byte> to, ulong value)
    {
        for (; value >= 128; value >>= 7)
            to.Add((byte)(value | 128));
        to.Add((byte)value);
    }

    /// <summary>The same for one that may be below zero.</summary>
    /// <param name="to">Where.</param>
    /// <param name="value">What.</param>
    private static void PutSigned(List<byte> to, long value)
    {
        while (value is < -64 or > 63)
        {
            to.Add((byte)(value | 128));
            value >>= 7;
        }
        to.Add((byte)(value & 127));
    }
}

/// <summary>Writes the object file that the second link takes: one section, a place to fill in for each function, and the name of the one that they count from.</summary>
internal static class ElfObject
{
    /// <summary>Writes it.</summary>
    /// <param name="frames">The section.</param>
    /// <param name="places">Where in it each function's address is to be put: as the distance from there.</param>
    /// <returns>The file.</returns>
    internal static byte[] Write(byte[] frames, List<(int At, long Distance)> places)
    {
        byte[] names = Encoding.ASCII.GetBytes($"\0{Library.From}\0"), sections = Encoding.ASCII.GetBytes("\0.eh_frame\0.rela.eh_frame\0.symtab\0.strtab\0.shstrtab\0.note.GNU-stack\0");
        uint Name(string name) => (uint)Encoding.ASCII.GetString(sections).IndexOf("\0" + name + "\0", StringComparison.Ordinal) + 1;
        var file = new MemoryStream();
        var writer = new BinaryWriter(file);
        file.Position = 64;
        var headers = new List<(string Name, uint Type, ulong Flags, long Offset, long Size, uint Link, uint Info, ulong Align, ulong Each)>();
        void Section(string name, uint type, ulong flags, uint link, uint info, ulong align, ulong each, Action write)
        {
            while (file.Position % (long)align != 0)
                writer.Write((byte)0);
            long begin = file.Position;
            write();
            headers.Add((name, type, flags, begin, file.Position - begin, link, info, align, each));
        }
        Section(".eh_frame", 1, 2, 0, 0, 8, 0, () => writer.Write(frames));
        Section(".rela.eh_frame", 4, 0x40, 3, 1, 8, 24, () =>
        {
            foreach ((int at, long distance) in places)
            {
                writer.Write((long)at);
                writer.Write(1L << 32 | 2);                                         // R_X86_64_PC32, to the second symbol
                writer.Write(distance);
            }
        });
        Section(".symtab", 2, 0, 4, 1, 8, 24, () =>
        {
            writer.Write(new byte[24]);
            writer.Write(1);
            writer.Write((byte)0x10);                                               // a name of another object's
            writer.Write((byte)0);                                                  // (not "hidden": a linker takes the narrowest word of all the objects, and the library would export that name no longer)
            writer.Write((short)0);
            writer.Write(0L);
            writer.Write(0L);
        });
        Section(".strtab", 3, 0, 0, 0, 1, 0, () => writer.Write(names));
        Section(".shstrtab", 3, 0, 0, 0, 1, 0, () => writer.Write(sections));
        Section(".note.GNU-stack", 1, 0, 0, 0, 1, 0, static () => { });
        while (file.Position % 8 != 0)
            writer.Write((byte)0);
        long table = file.Position;
        writer.Write(new byte[64]);
        foreach ((string name, uint type, ulong flags, long offset, long size, uint link, uint info, ulong align, ulong each) in headers)
        {
            writer.Write(Name(name));
            writer.Write(type);
            writer.Write(flags);
            writer.Write(0L);
            writer.Write(offset);
            writer.Write(size);
            writer.Write(link);
            writer.Write(info);
            writer.Write(align);
            writer.Write(each);
        }
        file.Position = 0;
        writer.Write([0x7F, (byte)'E', (byte)'L', (byte)'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        writer.Write((short)1);                                                     // an object
        writer.Write((short)62);                                                    // for x86-64
        writer.Write(1);
        writer.Write(0L);
        writer.Write(0L);
        writer.Write(table);
        writer.Write(0);
        writer.Write((short)64);
        writer.Write((short)0);
        writer.Write((short)0);
        writer.Write((short)64);
        writer.Write((short)(headers.Count + 1));
        writer.Write((short)5);                                                     // .shstrtab
        return file.ToArray();
    }
}

/// <summary>Holds the section of a linked library against what its code says.</summary>
internal static class Check
{
    /// <summary>Looks whether every function has its entry, at its address, and the same rows in it.</summary>
    /// <param name="library">The library, linked with the object.</param>
    /// <param name="entries">What its code says.</param>
    /// <returns>Whether all is so; what is not is printed.</returns>
    /// <remarks>The link may put the entries in any order and write what they have in common once more, so they are found by the function that they are for. What stands in them is compared octet by octet: the link changes the address alone.</remarks>
    internal static bool Against(Library library, List<Entry> entries)
    {
        ReadOnlySpan<byte> section = library.Section(".eh_frame", out ulong address);
        byte[] ours = Table.Write(entries, out List<(int At, long Distance)> places);
        var found = new Dictionary<ulong, byte[]>();
        for (int at = 0; at + 4 <= section.Length;)
        {
            int length = BinaryPrimitives.ReadInt32LittleEndian(section[at..]);
            if (length == 0)
                break;
            if (BinaryPrimitives.ReadInt32LittleEndian(section[(at + 4)..]) != 0)
                found[address + (ulong)(at + 8) + (ulong)(long)BinaryPrimitives.ReadInt32LittleEndian(section[(at + 8)..])] = section.Slice(at + 12, length - 8).ToArray();
            at += 4 + length;
        }
        int wrong = 0;
        for (int i = 0; i < entries.Count; i++)
        {
            int length = BinaryPrimitives.ReadInt32LittleEndian(ours.AsSpan(places[i].At - 8));
            ReadOnlySpan<byte> expected = ours.AsSpan(places[i].At + 4, length - 8);
            if (found.TryGetValue(entries[i].Begin, out byte[]? there) && expected.SequenceEqual(there))
                continue;
            if (wrong++ < 20)
                Console.Error.WriteLine($"stacks: {entries[i].Name}: {(there is null ? "the library has no entry for it" : "its entry is not what its code says")}");
        }
        if (wrong == 0 && found.Count == entries.Count)
        {
            Console.WriteLine($"stacks: the library has an entry for each of its {entries.Count} functions, and each says what the code does");
            return true;
        }
        Console.Error.WriteLine($"stacks: {wrong} of {entries.Count} functions are not as their code says; the library has {found.Count} entries");
        return false;
    }
}

/// <summary>Takes out of a linked library every name but its functions'.</summary>
internal static class Names
{
    /// <summary>A section header's size, and a symbol's.</summary>
    private const int Header = 64, Symbol = 24;

    /// <summary>Writes the library anew: what a process maps, and every other section before the symbols, octet by octet as it was, and behind that a table of symbols that has the functions alone.</summary>
    /// <param name="file">The library.</param>
    /// <param name="library">The same, read.</param>
    /// <returns>The library with fewer names; null where it has no other names already.</returns>
    /// <exception cref="InvalidDataException">Behind the symbols lies something that a process maps, or that is no table of names: then this program does not know what it would take away.</exception>
    /// <remarks>The build id stays what it was, though the linker made it of the whole file: it is the name of this code, and a debugger that finds another file with the same one takes that for its symbols.</remarks>
    internal static byte[]? Keep(byte[] file, Library library)
    {
        int table = (int)BinaryPrimitives.ReadInt64LittleEndian(file.AsSpan(0x28)), count = BinaryPrimitives.ReadUInt16LittleEndian(file.AsSpan(0x3C)), names = BinaryPrimitives.ReadUInt16LittleEndian(file.AsSpan(0x3E));
        ReadOnlySpan<byte> HeaderOf(int i) => file.AsSpan(table + i * Header, Header);
        uint TypeOf(int i) => BinaryPrimitives.ReadUInt32LittleEndian(HeaderOf(i)[4..]);
        int first = Enumerable.Range(0, count).First(i => TypeOf(i) == 2);                          // SHT_SYMTAB
        int symbols = (int)(BinaryPrimitives.ReadInt64LittleEndian(HeaderOf(first)[32..]) / Symbol);
        var wanted = new List<(ulong Address, string Name, bool IsExported)>();
        foreach ((ulong address, SortedSet<string> here) in library.Labels)
            foreach (string name in here)
                if (!name.Contains('.'))
                    wanted.Add((address, name, library.Exported.Contains(name)));
        if (symbols == wanted.Count + 1)
            return null;
        long end = 0;
        for (int i = 0; i < count; i++)
        {
            bool isMapped = (BinaryPrimitives.ReadInt64LittleEndian(HeaderOf(i)[8..]) & 2) != 0;    // SHF_ALLOC
            if (i >= first && (isMapped || TypeOf(i) is not (2 or 3)))
                throw new InvalidDataException("behind the library's symbols lies something else");
            if (i < first && TypeOf(i) != 8)                                                        // (one that has no octets in the file, SHT_NOBITS)
                end = Math.Max(end, BinaryPrimitives.ReadInt64LittleEndian(HeaderOf(i)[24..]) + BinaryPrimitives.ReadInt64LittleEndian(HeaderOf(i)[32..]));
        }
        var to = new MemoryStream();
        var writer = new BinaryWriter(to);
        writer.Write(file.AsSpan(0, (int)end));
        void Align(int by)
        {
            while (to.Position % by != 0)
                writer.Write((byte)0);
        }
        // The symbols: nothing, then those of the library's own, and then the names that others may call, as an ELF file has to have them.
        Align(8);
        long symbolsAt = to.Position;
        writer.Write(new byte[Symbol]);
        var text = new MemoryStream();
        text.WriteByte(0);
        foreach ((ulong address, string name, bool isExported) in wanted.OrderBy(static w => w.IsExported).ThenBy(static w => w.Address))
        {
            writer.Write((uint)text.Position);
            writer.Write((byte)((isExported ? 1 : 0) << 4 | 2));                                    // a function
            writer.Write((byte)0);
            writer.Write((ushort)library.CodeSection);
            writer.Write(address);
            // Until the next function begins, where the source does not say how large it is.
            writer.Write(library.Declared.TryGetValue(address, out ulong size) && size != 0 ? size : library.EndOf(library.FunctionOf(address)) - address);
            text.Write(Encoding.ASCII.GetBytes(name + "\0"));
        }
        long textAt = to.Position;
        writer.Write(text.ToArray());
        // The sections' names, as they are but for those of what is gone; and the sections.
        (string Name, uint Type, long Offset, long Size, int Link, int Info, long Align, long Each)[] own =
        [
            (".symtab", 2, symbolsAt, textAt - symbolsAt, first + 1, wanted.Count(static w => !w.IsExported) + 1, 8, Symbol),
            (".strtab", 3, textAt, text.Length, 0, 0, 1, 0),
            (".shstrtab", 3, 0, 0, 0, 0, 1, 0),
        ];
        long namesAt = to.Position;
        int namesFrom = (int)BinaryPrimitives.ReadInt64LittleEndian(HeaderOf(names)[24..]);
        var nameOf = new List<uint>();
        writer.Write((byte)0);
        for (int i = 0; i < first + own.Length; i++)
        {
            string name = i >= first ? own[i - first].Name : NameAt(file, namesFrom + (int)BinaryPrimitives.ReadUInt32LittleEndian(HeaderOf(i)));
            nameOf.Add(name.Length == 0 ? 0 : (uint)(to.Position - namesAt));
            if (name.Length != 0)
                writer.Write(Encoding.ASCII.GetBytes(name + "\0"));
        }
        own[2].Offset = namesAt;
        own[2].Size = to.Position - namesAt;
        Align(8);
        long tableAt = to.Position;
        for (int i = 0; i < first; i++)
        {
            writer.Write(nameOf[i]);
            writer.Write(HeaderOf(i)[4..]);
        }
        for (int i = 0; i < own.Length; i++)
        {
            writer.Write(nameOf[first + i]);
            writer.Write(own[i].Type);
            writer.Write(0L);
            writer.Write(0L);
            writer.Write(own[i].Offset);
            writer.Write(own[i].Size);
            writer.Write(own[i].Link);
            writer.Write(own[i].Info);
            writer.Write(own[i].Align);
            writer.Write(own[i].Each);
        }
        byte[] written = to.ToArray();
        BinaryPrimitives.WriteInt64LittleEndian(written.AsSpan(0x28), tableAt);
        BinaryPrimitives.WriteUInt16LittleEndian(written.AsSpan(0x3C), (ushort)(first + own.Length));
        BinaryPrimitives.WriteUInt16LittleEndian(written.AsSpan(0x3E), (ushort)(first + 2));
        Console.WriteLine($"names: {wanted.Count} functions' names, of {symbols} there were; {written.Length} octets, of {file.Length}");
        return written;
    }

    /// <summary>A name in the file, closed by a zero.</summary>
    /// <param name="file">The file.</param>
    /// <param name="at">Where.</param>
    /// <returns>It.</returns>
    private static string NameAt(byte[] file, int at) => Encoding.ASCII.GetString(file, at, Array.IndexOf(file, (byte)0, at) - at);
}
