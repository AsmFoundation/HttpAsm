using System.Collections;
using System.Runtime.InteropServices;
using System.Text;
using HttpAsm.AspNetCore.Kestrel.Interop;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Primitives;
using Microsoft.Net.Http.Headers;

namespace HttpAsm.AspNetCore.Kestrel.Internal;

/// <summary>
/// The request's headers as the app reads them: a copy of the worker's field lines, from which a value becomes a string
/// once the app asks for its name, and not before. An app reads one to three names of the ten to twenty that a client
/// sends; a dictionary of them all, with two strings a line, took longer than many an app's own work.
/// </summary>
/// <remarks>
/// <para>Only asking for a name is this class' own (the indexer, TryGetValue, ContainsKey, ContentLength). The first call for
/// anything else - counting, enumerating, changing - makes a <see cref="HeaderDictionary"/> of all the lines, which answers
/// from then on: so its rules hold here because it applies them itself. A line with nothing behind its colon has a value,
/// "", as on Kestrel.</para>
/// <para>The octets are a copy, taken before the app runs (<see cref="Load"/>), because the worker's memory is another
/// request's once the answer has left, and headers are read behind that: by an OnCompleted callback, and by hosting when it
/// logs the finished request.</para>
/// <para>There is one for each <see cref="RequestContext{TContext}"/>, used again for its next request. Footgun, as on
/// Kestrel: an app that keeps the collection beyond its request reads a later request's headers.</para>
/// </remarks>
internal sealed unsafe class RequestHeaders : IHeaderDictionary
{
    /// <summary>One field line: where its name and its value lie in <see cref="_octets"/>.</summary>
    private struct Line
    {
        /// <summary>Where the name begins.</summary>
        public int Name;
        /// <summary>How many octets it has.</summary>
        public int NameLength;
        /// <summary>Where the value begins.</summary>
        public int Value;
        /// <summary>How many octets it has.</summary>
        public int ValueLength;
    }

    /// <summary>The most octets of heads that are kept for the next request: a context that once had a head of 64 KiB does
    /// not hold on to them, for thousands of contexts may rest in the pool.</summary>
    private const int Kept = 4096;

    /// <summary>The longest host that is remembered for the next request: a name has 253 octets at the most, a port six.</summary>
    private const int KeptHost = 260;

    /// <summary>The names and values of this request's lines, one behind the other.</summary>
    private byte[] _octets = new byte[1024];
    /// <summary>The lines, <see cref="_count"/> of them.</summary>
    private Line[] _lines = new Line[16];
    /// <summary>The values that were asked for, as strings, by line (null: not asked for yet), so that asking twice gives the
    /// same string.</summary>
    private string?[] _texts = new string?[16];
    /// <summary>How many lines the request has, the one that is made of :authority among them.</summary>
    private int _count;
    /// <summary>The line of Host, or -1.</summary>
    private int _hostLine = -1;
    /// <summary>What Host was the last time that this object made a string of it. Nearly every request of a server names the
    /// same host, and hosting's own middleware reads it for each.</summary>
    private string? _host;
    /// <summary>All the lines in a dictionary of the framework's, from the first call on that needs more than names looked up
    /// (null: none yet).</summary>
    private HeaderDictionary? _all;

    /// <summary>
    /// Takes over a new request's field lines, by copying them. Host is made of :authority where no line has it, which is how
    /// HTTP/2 names the host (as Kestrel maps it); and it is the target's where the target is a whole URI, whatever the line
    /// says (RFC 9112 3.2.2): a proxy in front goes by the target, and an app that went by the line instead could be told
    /// another host than the one that the proxy let the request through for.
    /// </summary>
    /// <param name="request">The request, in the worker's memory; not read after this returns.</param>
    internal void Load(HttpAsmRequest* request)
    {
        int count = (int)request->FieldCount;
        HttpAsmField* fields = request->Fields;
        if (_lines.Length <= count)             // (one more than the request has: Host's)
        {
            _lines = new Line[count + 8];
            _texts = new string?[count + 8];
        }
        ReadOnlySpan<byte> host = "Host"u8;
        long octets = host.Length + (long)request->AuthorityLength;
        for (int i = 0; i < count; i++)
            octets += (long)fields[i].NameLength + fields[i].ValueLength;
        if (_octets.Length < octets)
            _octets = new byte[checked((int)octets)];

        int at = 0;
        _hostLine = -1;
        fixed (byte* copy = _octets)
        {
            for (int i = 0; i < count; i++)
            {
                HttpAsmField* field = fields + i;
                byte* value = field->Value;
                uint valueLength = field->ValueLength;
                if (field->Id == Native.FieldHost && _hostLine < 0)
                {
                    _hostLine = i;
                    if (request->TargetForm == RequestTarget.Absolute)
                    {
                        value = request->Authority;
                        valueLength = request->AuthorityLength;
                    }
                }
                Put(ref _lines[i], copy, ref at, field->Name, (int)field->NameLength, value, (int)valueLength);
            }
            if (_hostLine < 0 && request->Authority is not null)
            {
                fixed (byte* name = host)
                    Put(ref _lines[count], copy, ref at, name, host.Length, request->Authority, (int)request->AuthorityLength);
                _hostLine = count++;
            }
        }
        _count = count;

        // One line's name and value, copied to where the last one's ended. (As spans: a value of no octets may have no
        // address either.)
        static void Put(ref Line line, byte* copy, ref int at, byte* name, int nameLength, byte* value, int valueLength)
        {
            line.Name = at;
            line.NameLength = nameLength;
            new ReadOnlySpan<byte>(name, nameLength).CopyTo(new Span<byte>(copy + at, nameLength));
            at += nameLength;
            line.Value = at;
            line.ValueLength = valueLength;
            new ReadOnlySpan<byte>(value, valueLength).CopyTo(new Span<byte>(copy + at, valueLength));
            at += valueLength;
        }
    }

    /// <summary>Forgets the request, but for its host's name and for as much room as most heads need.</summary>
    internal void Reset()
    {
        _texts.AsSpan(0, _count).Clear();
        _count = 0;
        _hostLine = -1;
        _all = null;
        if (_octets.Length > Kept)
            _octets = new byte[Kept];
    }

    /// <summary>A line's name.</summary>
    /// <param name="line">The line.</param>
    /// <returns>Its octets.</returns>
    private ReadOnlySpan<byte> Name(in Line line) => _octets.AsSpan(line.Name, line.NameLength);

    /// <summary>Whether a line has this name, whatever the case of its letters.</summary>
    /// <param name="line">The line.</param>
    /// <param name="key">The name.</param>
    /// <returns>True when it does. (A name of a request's has ASCII alone, so a key with anything else fits none, as in a
    /// dictionary that goes by OrdinalIgnoreCase.)</returns>
    private bool Has(in Line line, string key) => line.NameLength == key.Length && Ascii.EqualsIgnoreCase(Name(line), key);

    /// <summary>A line's value as a string: one char an octet (Latin-1), so nothing of it is lost.</summary>
    /// <param name="index">The line's number.</param>
    /// <returns>The same string each time for one request, and for Host over all requests that name the same one.</returns>
    private string Text(int index)
    {
        if (_texts[index] is { } made)
            return made;
        ReadOnlySpan<byte> octets = _octets.AsSpan(_lines[index].Value, _lines[index].ValueLength);
        string text;
        if (index != _hostLine)
            text = Encoding.Latin1.GetString(octets);
        else if (_host is { } last && Ascii.Equals(octets, last))
            text = last;
        else
        {
            text = Encoding.Latin1.GetString(octets);
            _host = text.Length <= KeptHost ? text : null;
        }
        return _texts[index] = text;
    }

    /// <summary>The values under a name, of every line that has it, in their order.</summary>
    /// <param name="key">The name.</param>
    /// <returns>The values; none (Count 0) when no line has the name. (A line with nothing behind its colon has one: "".)</returns>
    /// <exception cref="ArgumentNullException"><paramref name="key"/> is null.</exception>
    private StringValues Find(string key)
    {
        ArgumentNullException.ThrowIfNull(key);
        string? first = null;
        string[]? several = null;
        for (int i = 0; i < _count; i++)
        {
            if (!Has(_lines[i], key))
                continue;
            if (first is null)
                first = Text(i);
            else                                // (rare, and never many: a new array for each)
                several = several is null ? [first, Text(i)] : [.. several, Text(i)];
        }
        return several is null ? new StringValues(first) : new StringValues(several);
    }

    /// <summary>The framework's dictionary with all the lines, made on the first call: it answers everything from then on.
    /// (Filled by hand, for the framework's own Append takes an empty value for none: a line that a client sent empty was never
    /// seen until 2026-12-28.)</summary>
    /// <returns>The dictionary.</returns>
    private HeaderDictionary All()
    {
        if (_all is { } made)
            return made;
        var store = new Dictionary<string, StringValues>(_count, StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < _count; i++)
        {
            ref StringValues values = ref CollectionsMarshal.GetValueRefOrAddDefault(store, Encoding.ASCII.GetString(Name(_lines[i])), out bool more);
            values = more ? StringValues.Concat(values, Text(i)) : Text(i);
        }
        return _all = new HeaderDictionary(store);
    }

    /// <summary>The values under a name; none for a name that no line has. Setting one makes the dictionary.</summary>
    /// <param name="key">The name.</param>
    /// <exception cref="ArgumentNullException"><paramref name="key"/> is null.</exception>
    public StringValues this[string key]
    {
        get => _all is null ? Find(key) : _all[key];
        set => All()[key] = value;
    }

    /// <summary>The same through the dictionary's interface, which has a name that is not there throw.</summary>
    /// <param name="key">The name.</param>
    /// <exception cref="KeyNotFoundException">No line has it.</exception>
    StringValues IDictionary<string, StringValues>.this[string key]
    {
        get => ((IDictionary<string, StringValues>)All())[key];
        set => this[key] = value;
    }

    /// <summary>Content-Length as a number: null where the request has none, or one that is no number.</summary>
    public long? ContentLength
    {
        get
        {
            if (_all is not null)
                return _all.ContentLength;
            StringValues raw = Find(HeaderNames.ContentLength);
            return raw.Count == 1 && !string.IsNullOrEmpty(raw[0]) && HeaderUtilities.TryParseNonNegativeInt64(new StringSegment(raw[0]).Trim(), out long length) ? length : null;
        }
        set => All().ContentLength = value;
    }

    /// <summary>Whether a line has this name.</summary>
    /// <param name="key">The name.</param>
    /// <returns>True when one does.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="key"/> is null.</exception>
    public bool ContainsKey(string key)
    {
        if (_all is not null)
            return _all.ContainsKey(key);
        ArgumentNullException.ThrowIfNull(key);
        for (int i = 0; i < _count; i++)
            if (Has(_lines[i], key))
                return true;
        return false;
    }

    /// <summary>The values under a name, and whether there are any.</summary>
    /// <param name="key">The name.</param>
    /// <param name="value">The values; none when no line has the name.</param>
    /// <returns>True when one does.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="key"/> is null.</exception>
    public bool TryGetValue(string key, out StringValues value)
    {
        if (_all is not null)
            return _all.TryGetValue(key, out value);
        value = Find(key);
        return value.Count > 0;
    }

    // ---- whatever needs all the lines: the framework's dictionary ------------------------------------

    /// <inheritdoc/>
    public ICollection<string> Keys => All().Keys;
    /// <inheritdoc/>
    public ICollection<StringValues> Values => All().Values;
    /// <inheritdoc/>
    public int Count => All().Count;
    /// <summary>False: middleware may change a request's headers (ForwardedHeaders does).</summary>
    public bool IsReadOnly => false;
    /// <inheritdoc/>
    public void Add(string key, StringValues value) => All().Add(key, value);
    /// <inheritdoc/>
    public void Add(KeyValuePair<string, StringValues> item) => All().Add(item);
    /// <inheritdoc/>
    public void Clear() => All().Clear();
    /// <inheritdoc/>
    public bool Contains(KeyValuePair<string, StringValues> item) => All().Contains(item);
    /// <inheritdoc/>
    public void CopyTo(KeyValuePair<string, StringValues>[] array, int arrayIndex) => All().CopyTo(array, arrayIndex);
    /// <inheritdoc/>
    public bool Remove(string key) => All().Remove(key);
    /// <inheritdoc/>
    public bool Remove(KeyValuePair<string, StringValues> item) => All().Remove(item);
    /// <inheritdoc/>
    public IEnumerator<KeyValuePair<string, StringValues>> GetEnumerator() => ((IEnumerable<KeyValuePair<string, StringValues>>)All()).GetEnumerator();
    /// <inheritdoc/>
    IEnumerator IEnumerable.GetEnumerator() => GetEnumerator();
}
