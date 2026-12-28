using System.Runtime.CompilerServices;
using System.Text;
using HttpAsm.AspNetCore.Kestrel.Interop;
using Microsoft.Extensions.Primitives;

namespace HttpAsm.AspNetCore.Kestrel.Internal;

/// <summary>
/// An answer's headers as the library takes them: field records and their octets, in memory that does not move. They stay
/// for the next answer. An app gives the same names and mostly the same values to one answer after the other - its content
/// types are constants - and headers made of the very strings that these were made of need no second encoding.
/// </summary>
/// <remarks>
/// Whether they are the same is asked by reference (<see cref="Are"/>), which costs a few comparisons where the encoding
/// costs hundreds of cycles, and can only err on the safe side: an equal string of its own is encoded again. Strings do not
/// change, so the same one has the same octets.
/// </remarks>
internal sealed unsafe class AnswerFields
{
    /// <summary>The value of the Server field that the server adds (Kestrel's AddServerHeader sends "Kestrel").</summary>
    private const string ServerName = "HttpAsm";

    /// <summary>How many octets of records and text are there from the beginning, and stay: a head of ten fields.</summary>
    private const int Kept = 1024;

    /// <summary>Whether an answer that names no Server gets the one of <see cref="ServerName"/>.</summary>
    private readonly bool _addsServer;
    /// <summary>The records, and behind them the names and values that they point at. Pinned for good, so that the pointers hold
    /// from one answer to the next.</summary>
    private byte[] _memory = GC.AllocateUninitializedArray<byte>(Kept, pinned: true);
    /// <summary>The names that the records were made of, <see cref="_made"/> of them.</summary>
    private readonly string[] _names = new string[ResponseHeaders.Most];
    /// <summary>The value under each.</summary>
    private readonly string?[] _values = new string?[ResponseHeaders.Most];
    /// <summary>How many names the records were made of; -1: they fit no other answer, for a name had several values, or there
    /// were more than the arrays take.</summary>
    private int _made = -1;

    /// <summary>No records yet.</summary>
    /// <param name="addsServer">Whether an answer that names no Server gets the server's own.</param>
    internal AnswerFields(bool addsServer) => _addsServer = addsServer;

    /// <summary>The records, <see cref="Count"/> of them, good until the next <see cref="Write"/>.</summary>
    internal HttpAsmField* Records => (HttpAsmField*)Unsafe.AsPointer(ref _memory[0]);

    /// <summary>How many records there are.</summary>
    internal uint Count { get; private set; }

    /// <summary>Whether the records are these headers'.</summary>
    /// <param name="names">The names.</param>
    /// <param name="values">The values under each.</param>
    /// <returns>True when they were made of the same strings in the same order; false says nothing.</returns>
    internal bool Are(ReadOnlySpan<string> names, ReadOnlySpan<StringValues> values)
    {
        if (names.Length != _made)
            return false;
        for (int i = 0; i < names.Length; i++)
            if (!ReferenceEquals(names[i], _names[i]) || values[i].Count != 1 || !ReferenceEquals(values[i][0], _values[i]))
                return false;
        return true;
    }

    /// <summary>
    /// Makes the records of these headers: a line for each value; without those that the library writes itself, and with a
    /// Server where the app named none.
    /// </summary>
    /// <param name="names">The names.</param>
    /// <param name="values">The values under each.</param>
    internal void Write(ReadOnlySpan<string> names, ReadOnlySpan<StringValues> values)
    {
        int count = 0;
        long octets = 0;
        bool hasServer = false, single = names.Length <= _names.Length;
        for (int i = 0; i < names.Length; i++)
        {
            string name = names[i];
            int several = values[i].Count;
            single &= several == 1;
            if (IsLibrarys(name))
                continue;
            hasServer |= Same(name, "Server");
            count += several;
            for (int k = 0; k < several; k++)
                octets += name.Length + (long)(values[i][k]?.Length ?? 0);
        }
        bool addsServer = _addsServer && !hasServer;
        if (addsServer)
        {
            count++;
            octets += "Server".Length + ServerName.Length;
        }

        _made = -1;                             // (until the end: what is half written fits nothing)
        int size = checked((int)(count * (long)sizeof(HttpAsmField) + octets));
        if (size > _memory.Length)
            _memory = GC.AllocateUninitializedArray<byte>(size, pinned: true);
        HttpAsmField* record = Records;
        byte* text = (byte*)(record + count);
        for (int i = 0; i < names.Length; i++)
        {
            if (IsLibrarys(names[i]))
                continue;
            int several = values[i].Count;
            for (int k = 0; k < several; k++)
                text = Put(record++, names[i], values[i][k] ?? string.Empty, text);
        }
        if (addsServer)
            Put(record, "Server", ServerName, text);
        Count = (uint)count;
        if (!single)
            return;
        for (int i = 0; i < names.Length; i++)
        {
            _names[i] = names[i];
            _values[i] = values[i][0];
        }
        _made = names.Length;
    }

    /// <summary>Lets go of memory that a large head took, and of its strings: a context may rest for long.</summary>
    internal void Reset()
    {
        if (_memory.Length <= Kept)
            return;
        _memory = GC.AllocateUninitializedArray<byte>(Kept, pinned: true);
        _made = -1;
        Array.Clear(_names);
        Array.Clear(_values);
    }

    /// <summary>One record and its octets: the name and the value as Latin-1, for a header's string has one octet in each
    /// char.</summary>
    /// <param name="record">The record.</param>
    /// <param name="name">The name.</param>
    /// <param name="value">The value.</param>
    /// <param name="text">Where the octets go.</param>
    /// <returns>Where the next ones go.</returns>
    private static byte* Put(HttpAsmField* record, string name, string value, byte* text)
    {
        record->Name = text;
        record->NameLength = (uint)Encoding.Latin1.GetBytes(name, new Span<byte>(text, name.Length));
        text += name.Length;
        record->Value = text;
        record->ValueLength = (uint)Encoding.Latin1.GetBytes(value, new Span<byte>(text, value.Length));
        text += value.Length;
        record->Id = 0;
        record->Flags = 0;
        record->Reserved = 0;
        return text;
    }

    /// <summary>Whether the library writes this field itself (httpasm_exchange_respond adds Date, Content-Length or chunked, and
    /// Connection): an app's own is dropped, for the library would refuse it. Asked by length first, where most names end.</summary>
    /// <param name="name">The name.</param>
    /// <returns>True for the six.</returns>
    private static bool IsLibrarys(string name) => name.Length switch
    {
        2 => Same(name, "TE"),
        4 => Same(name, "Date"),
        10 => Same(name, "Connection") || Same(name, "Keep-Alive"),
        14 => Same(name, "Content-Length"),
        17 => Same(name, "Transfer-Encoding"),
        _ => false,
    };

    /// <summary>Whether two names are the same one: field names do not go by the case of their letters.</summary>
    /// <param name="name">One.</param>
    /// <param name="other">The other.</param>
    /// <returns>True when they are.</returns>
    private static bool Same(string name, string other) => name.Length == other.Length && name.Equals(other, StringComparison.OrdinalIgnoreCase);
}
