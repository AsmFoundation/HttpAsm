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
    /// <summary>The app's ResponseHeaderEncodingSelector (null: it has none). What it says of a name it may say otherwise of the next answer's, so the records fit no other answer where there is one.</summary>
    private readonly Func<string, Encoding?>? _encodings;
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
    /// <param name="encodings">The app's ResponseHeaderEncodingSelector: by a header's name the encoding of its values, or null for ASCII; null: it has none.</param>
    internal AnswerFields(bool addsServer, Func<string, Encoding?>? encodings = null)
    {
        _addsServer = addsServer;
        _encodings = encodings;
    }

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
    /// Makes the records of these headers: a line for each value; without those that are the library's or the connection's (<see
    /// cref="IsDropped"/>), and with a Server where the app named none.
    /// </summary>
    /// <param name="names">The names.</param>
    /// <param name="values">The values under each. A null is none, as on Kestrel, and has no line.</param>
    /// <param name="multiplexed">Whether the request came over HTTP/2 (or a later version), where Upgrade must not be sent.</param>
    /// <exception cref="InvalidOperationException">They are not what they were a moment ago, when the room for them was reckoned: another thread changes them, a task
    /// of the app's that nobody awaited. There are no records then. (Until 2026-12-28 a value that had grown was written beyond that room, over whatever lies
    /// there; and where a name had gone, a record was left as it was, whose pointers the library follows.)</exception>
    internal void Write(ReadOnlySpan<string> names, ReadOnlySpan<StringValues> values, bool multiplexed)
    {
        int count = 0;
        long octets = 0;
        bool hasServer = false, single = names.Length <= _names.Length && _encodings is null;
        for (int i = 0; i < names.Length; i++)
        {
            string name = names[i];
            int several = values[i].Count;
            // (An Upgrade is sent or not by the request's version: records with one, or without it, fit this answer alone.)
            single &= several == 1 && !Same(name, "Upgrade");
            if (IsDropped(name, multiplexed))
                continue;
            hasServer |= Same(name, "Server");
            Encoding encoding = EncodingOf(name);
            for (int k = 0; k < several; k++)
                if (values[i][k] is { } value)
                {
                    count++;
                    octets += name.Length + (long)encoding.GetByteCount(Trimmed(value));
                }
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
        HttpAsmField* record = Records, last = record + count;
        byte* text = (byte*)last, end = (byte*)record + size;
        for (int i = 0; i < names.Length; i++)
        {
            string name = names[i];
            bool dropped = IsDropped(name, multiplexed);
            if (single)
                (_names[i], _values[i]) = (name, null);
            int several = values[i].Count;
            Encoding encoding = dropped ? Encoding.Latin1 : EncodingOf(name);
            for (int k = 0; k < several; k++)
            {
                string? value = values[i][k];
                if (single)
                    _values[i] = value;         // (read once: what a record says and what it is remembered by are one string)
                if (value is not null && !dropped)
                    text = Put(record++, last, name, Trimmed(value), encoding, text, end);
            }
        }
        if (addsServer)
            Put(record++, last, "Server", ServerName, Encoding.Latin1, text, end);
        if (record != last)
            throw Changed();
        Count = (uint)count;
        if (single)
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

    /// <summary>A value as it is sent: without the spaces and tabs around it, which are no part of it (RFC 9110 5.5) and which HTTP/2
    /// forbids (RFC 9113 8.2.1). Kestrel sends them. The library refuses them, and so a space behind some app's value made
    /// a 500 of its answer until 2026-12-28.</summary>
    /// <param name="value">The value.</param>
    /// <returns>What is sent.</returns>
    private static ReadOnlySpan<char> Trimmed(string value) => value.AsSpan().Trim(" \t");

    /// <summary>What a name's values are encoded in: what the app's selector says, or Latin-1, which is ASCII here, for a value with anything else is refused where it is set (<see cref="ResponseHeaders"/>).</summary>
    /// <param name="name">The name.</param>
    /// <returns>The encoding.</returns>
    private Encoding EncodingOf(string name) => _encodings?.Invoke(name) ?? Encoding.Latin1;

    /// <summary>One record and its octets: the name, which has one in each char, and the value in its encoding.</summary>
    /// <param name="record">The record.</param>
    /// <param name="last">Where the records end.</param>
    /// <param name="name">The name.</param>
    /// <param name="value">The value.</param>
    /// <param name="encoding">Its encoding.</param>
    /// <param name="text">Where the octets go.</param>
    /// <param name="end">Where the room for them ends.</param>
    /// <returns>Where the next ones go.</returns>
    /// <exception cref="InvalidOperationException">There is no room for it (<see cref="Changed"/>).</exception>
    private static byte* Put(HttpAsmField* record, HttpAsmField* last, string name, ReadOnlySpan<char> value, Encoding encoding, byte* text, byte* end)
    {
        if (record >= last || name.Length > end - text)
            throw Changed();
        record->Name = text;
        record->NameLength = (uint)Encoding.Latin1.GetBytes(name, new Span<byte>(text, name.Length));
        text += name.Length;
        if (!encoding.TryGetBytes(value, new Span<byte>(text, checked((int)(end - text))), out int octets))
            throw Changed();
        record->Value = text;
        record->ValueLength = (uint)octets;
        text += octets;
        record->Id = 0;
        record->Flags = 0;
        record->Reserved = 0;
        return text;
    }

    /// <summary>What is wrong where the headers do not fit the room that was reckoned for them.</summary>
    /// <returns>The error, for <see cref="Write"/> to throw.</returns>
    private static InvalidOperationException Changed() => new("The response's headers were changed while they were sent.");

    /// <summary>Whether an app's own field is left out: the library would refuse the answer for it. The body's length and the connection are its
    /// own to speak of (httpasm_exchange_respond adds Content-Length or chunked, and Connection), and Upgrade is HTTP/1.1's
    /// alone (RFC 9113 8.2.2), where Kestrel leaves it out as well. A Date of the app's is sent in place of the library's. Asked by length first,
    /// where most names end.</summary>
    /// <param name="name">The name.</param>
    /// <param name="multiplexed">Whether the request came over HTTP/2.</param>
    /// <returns>True for the six, and over HTTP/2 for Upgrade.</returns>
    private static bool IsDropped(string name, bool multiplexed) => name.Length switch
    {
        2 => Same(name, "TE"),
        7 => multiplexed && Same(name, "Upgrade"),
        10 => Same(name, "Connection") || Same(name, "Keep-Alive"),
        14 => Same(name, "Content-Length"),
        16 => Same(name, "Proxy-Connection"),
        17 => Same(name, "Transfer-Encoding"),
        _ => false,
    };

    /// <summary>Whether two names are the same one: field names do not go by the case of their letters.</summary>
    /// <param name="name">One.</param>
    /// <param name="other">The other.</param>
    /// <returns>True when they are.</returns>
    private static bool Same(string name, string other) => name.Length == other.Length && name.Equals(other, StringComparison.OrdinalIgnoreCase);
}
