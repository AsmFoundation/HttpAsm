using System.Buffers;
using System.Collections;
using System.Text;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Primitives;
using Microsoft.Net.Http.Headers;

namespace HttpAsm.AspNetCore.Kestrel.Internal;

/// <summary>
/// The answer's headers as the app sets them: a list, for an answer has two to ten of them, and to go through so few costs
/// less than to hash one name. It is what the answer is written from, too, without an enumerator between.
/// </summary>
/// <remarks>
/// <para>Setting and asking by name are this class' own, by <see cref="HeaderDictionary"/>'s rules: names go by
/// OrdinalIgnoreCase and keep the spelling that came first, setting no values removes a name, and an empty value is a value,
/// whose field is sent. Everything else, a change once the answer has started, and an answer with more than <see
/// cref="Most"/> names are the framework's dictionary's, which takes the list over on the first such call.</para>
/// <para>What nobody could send is refused where the app sets it, as on Kestrel and in its words (<see cref="ThrowIfUnsendable"/>).
/// The framework's dictionary takes everything.</para>
/// <para>There is one for each request, and it ends with it (<see cref="Next"/>): only its arrays are used again.</para>
/// <para>From the answer's start on its app only reads here, as often as it likes, while the server may write the answer from another thread (<see cref="Caretaker"/>). So nothing that an app can call changes anything of what <see cref="All"/> gives from then on: the
/// dictionary that answers it then is a copy (<see cref="TakenOver"/>).</para>
/// </remarks>
internal sealed class ResponseHeaders : IHeaderDictionary
{
    /// <summary>The most names that the list takes. Beyond it a search by hash is the cheaper one, and an app that sets a
    /// name for each of a thousand rows must not wait for a million comparisons.</summary>
    internal const int Most = 16;

    /// <summary>What a field's name is made of: a token's characters (RFC 9110 5.6.2).</summary>
    private static readonly SearchValues<char> s_ofNames = SearchValues.Create("!#$%&'*+-.0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ^_`abcdefghijklmnopqrstuvwxyz|~");

    /// <summary>What no value may have in it, whatever it is encoded in: the control characters, but for the tab. They could end the field's line and begin another.</summary>
    private static readonly SearchValues<char> s_ofNone = SearchValues.Create([.. Enumerable.Range(0, 0x20).Where(static c => c != '\t').Select(static c => (char)c), '\x7f']);

    /// <summary>What a value may have in it that is sent as ASCII: all of ASCII that is printed, the space and the tab.</summary>
    private static readonly SearchValues<char> s_ofValues = SearchValues.Create("\t !\"#$%&'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmnopqrstuvwxyz{|}~");

    /// <summary>The names, <see cref="_count"/> of them, in the order in which they were set.</summary>
    private string[] _names;
    /// <summary>The values under each of them, one at the least.</summary>
    private StringValues[] _values;
    /// <summary>How many names there are.</summary>
    private int _count;
    /// <summary>Whether Content-Length may be among them. Most answers never have it, and each is asked for it at every write.</summary>
    private bool _mayHaveLength;
    /// <summary>The framework's dictionary, once it has taken over (null: it has not).</summary>
    private HeaderDictionary? _all;
    /// <summary>The same of an answer that had started before anybody asked for that: a copy, and the list stays what the answer is written from (null: nobody has).</summary>
    private HeaderDictionary? _copy;
    /// <summary>Whether the answer has started.</summary>
    private bool _isReadOnly;
    /// <summary>The app's ResponseHeaderEncodingSelector (null: it has none, and every value is ASCII).</summary>
    private readonly Func<string, Encoding?>? _encodings;

    /// <summary>The headers of a context's first answer: none yet.</summary>
    /// <param name="encodings">The app's ResponseHeaderEncodingSelector: a name that it has an encoding for takes values beyond ASCII. Null: none does.</param>
    internal ResponseHeaders(Func<string, Encoding?>? encodings = null) : this(new string[Most], new StringValues[Most], encodings)
    {
    }

    /// <summary>An answer's headers, none yet, in arrays that are there already.</summary>
    /// <param name="names">The names' array, with nothing in it.</param>
    /// <param name="values">The values', as long and as empty.</param>
    /// <param name="encodings">As above.</param>
    private ResponseHeaders(string[] names, StringValues[] values, Func<string, Encoding?>? encodings)
    {
        _names = names;
        _values = values;
        _encodings = encodings;
    }

    /// <summary>Whether the answer has started: from then on every change throws, with the framework's own words.</summary>
    public bool IsReadOnly
    {
        get => _isReadOnly;
        set
        {
            _isReadOnly = value;
            if (_all is not null)
                _all.IsReadOnly = value;
        }
    }

    /// <summary>Forgets every name and that the answer had started.</summary>
    internal void Reset()
    {
        // (The strings and arrays of values are let go of, and arrays that had to grow: a context may rest for long.)
        if (_names.Length > Most)
        {
            _names = new string[Most];
            _values = new StringValues[Most];
        }
        else
        {
            _names.AsSpan(0, _count).Clear();
            _values.AsSpan(0, _count).Clear();
        }
        _count = 0;
        _mayHaveLength = false;
        _all = _copy = null;
        _isReadOnly = false;
    }

    /// <summary>
    /// Ends these headers with their request. A task that nobody awaited may hold them still: it finds them empty from here on, and closed as they are
    /// behind an answer, whatever the server does next. The arrays go on to the next request's headers.
    /// </summary>
    /// <returns>The next request's: none yet, and its answer has not started.</returns>
    internal ResponseHeaders Next()
    {
        Reset();
        var next = new ResponseHeaders(_names, _values, _encodings);
        _names = [];
        _values = [];
        _isReadOnly = true;
        return next;
    }

    /// <summary>
    /// The headers for whoever writes the answer: everything that was set, as two arrays side by side. They are this object's
    /// own, good until the next change or <see cref="Reset"/>.
    /// </summary>
    /// <param name="names">The names.</param>
    /// <param name="values">The values under each, in the same order.</param>
    internal void All(out ReadOnlySpan<string> names, out ReadOnlySpan<StringValues> values)
    {
        if (_all is not null)
        {
            // What the dictionary has goes back into the arrays, which it left empty when it took over.
            if (_names.Length < _all.Count)
            {
                _names = new string[_all.Count];
                _values = new StringValues[_all.Count];
            }
            _count = 0;
            foreach (KeyValuePair<string, StringValues> pair in _all)
            {
                _names[_count] = pair.Key;
                _values[_count++] = pair.Value;
            }
        }
        names = _names.AsSpan(0, _count);
        values = _values.AsSpan(0, _count);
    }

    /// <summary>Where a name stands in the list.</summary>
    /// <param name="key">The name.</param>
    /// <returns>Its place, or -1.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="key"/> is null.</exception>
    private int IndexOf(string key)
    {
        ArgumentNullException.ThrowIfNull(key);
        string[] names = _names;
        for (int i = 0; i < _count; i++)
        {
            string name = names[i];
            // (The framework's own names are one string each, so most searches end at the first look.)
            if (ReferenceEquals(name, key) || (name.Length == key.Length && name.Equals(key, StringComparison.OrdinalIgnoreCase)))
                return i;
        }
        return -1;
    }

    /// <summary>Hands the list over to a dictionary of the framework's, which answers everything from then on. Once the answer has started it is a copy, and the list stays: somebody may be writing the answer from it at this moment.</summary>
    /// <returns>The dictionary.</returns>
    /// <remarks>Until 2027-01-02 the list was emptied for it then as well, and an answer that left just then, 10 ms into an app that listed its headers, came without its fields or as a 500.</remarks>
    private HeaderDictionary TakenOver()
    {
        if ((_all ?? _copy) is { } made)
            return made;
        var store = new Dictionary<string, StringValues>(_count + 1, StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < _count; i++)
            store.Add(_names[i], _values[i]);
        if (_isReadOnly)
            return _copy = new HeaderDictionary(store) { IsReadOnly = true };
        _names.AsSpan(0, _count).Clear();
        _values.AsSpan(0, _count).Clear();
        _count = 0;
        return _all = new HeaderDictionary(store);
    }

    /// <summary>
    /// Refuses a field that nobody could send, in Kestrel's words. Here, where the app sets it and an exception names the line: the library
    /// refuses such a field too, but with the whole answer, and its client got a 500 while the log said a number. And letters that
    /// Latin-1 does not have were sent as question marks. (Both until 2026-12-28.)
    /// </summary>
    /// <param name="key">The name.</param>
    /// <param name="values">The values under it. (A null among them is none, and left out where the answer is written.)</param>
    /// <exception cref="ArgumentNullException"><paramref name="key"/> is null.</exception>
    /// <exception cref="InvalidOperationException">The name is empty or no token; a value has a control character, which could end the field's
    /// line and begin another, or anything beyond ASCII where the app has no encoding for the name; or it is a Content-Length that is no number.</exception>
    private void ThrowIfUnsendable(string key, StringValues values)
    {
        ArgumentNullException.ThrowIfNull(key);
        if (key.Length == 0)
            throw new InvalidOperationException("Header name cannot be a null or empty string.");
        ThrowIfOther(key, s_ofNames);
        if (_encodings?.Invoke(key) is null)
            for (int i = 0; i < values.Count; i++)
                ThrowIfOther(values[i], s_ofValues);
        else
            for (int i = 0; i < values.Count; i++)
                if (values[i].AsSpan().IndexOfAny(s_ofNone) is >= 0 and int at)
                    throw Unsendable(values[i]![at]);
        if (key.Length == HeaderNames.ContentLength.Length && key.Equals(HeaderNames.ContentLength, StringComparison.OrdinalIgnoreCase)
            && !(values.Count == 1 && HeaderUtilities.TryParseNonNegativeInt64(values[0], out _)))
            throw new InvalidOperationException($"Invalid Content-Length: \"{values}\". Value must be a positive integral number.");
    }

    /// <summary>Refuses text with a character that has no place in it.</summary>
    /// <param name="text">The text; null has none.</param>
    /// <param name="allowed">The characters that have one.</param>
    /// <exception cref="InvalidOperationException">There is another, which the message names by its number.</exception>
    private static void ThrowIfOther(string? text, SearchValues<char> allowed)
    {
        int at = text.AsSpan().IndexOfAnyExcept(allowed);
        if (at >= 0)
            throw Unsendable(text![at]);
    }

    /// <summary>The refusal of a character, in Kestrel's words.</summary>
    /// <param name="character">The character.</param>
    /// <returns>The exception.</returns>
    private static InvalidOperationException Unsendable(char character) => new($"Invalid non-ASCII or control character in header: 0x{(int)character:X4}");

    /// <summary>The values under a name; none for one that was not set. Setting no values removes the name.</summary>
    /// <param name="key">The name.</param>
    /// <exception cref="ArgumentNullException"><paramref name="key"/> is null.</exception>
    /// <exception cref="InvalidOperationException">Set once the answer has started, or to something that nobody could send (<see
    /// cref="ThrowIfUnsendable"/>).</exception>
    public StringValues this[string key]
    {
        get
        {
            if (_all is not null)
                return _all[key];
            int at = IndexOf(key);
            return at < 0 ? StringValues.Empty : _values[at];
        }
        set
        {
            if (_isReadOnly)
                TakenOver()[key] = value;       // (which throws, for the answer has started)
            if (value.Count != 0)
                ThrowIfUnsendable(key, value);
            if (_all is not null)
            {
                _all[key] = value;
                return;
            }
            int at = IndexOf(key);
            if (value.Count == 0)
            {
                if (at >= 0)
                    RemoveAt(at);
            }
            else if (at >= 0)
                _values[at] = value;
            else if (_count == Most)
                TakenOver()[key] = value;
            else
            {
                _names[_count] = key;
                _values[_count++] = value;
                _mayHaveLength |= key.Length == HeaderNames.ContentLength.Length && key.Equals(HeaderNames.ContentLength, StringComparison.OrdinalIgnoreCase);
            }
        }
    }

    /// <summary>Takes a name out of the list; those behind it move up, so that the order stays.</summary>
    /// <param name="at">Its place.</param>
    private void RemoveAt(int at)
    {
        _count--;
        Array.Copy(_names, at + 1, _names, at, _count - at);
        Array.Copy(_values, at + 1, _values, at, _count - at);
        _names[_count] = null!;
        _values[_count] = default;
    }

    /// <summary>The same through the dictionary's interface, which has a name that is not there throw.</summary>
    /// <param name="key">The name.</param>
    /// <exception cref="KeyNotFoundException">It was not set.</exception>
    /// <exception cref="InvalidOperationException">Set once the answer has started, or to something that nobody could send.</exception>
    StringValues IDictionary<string, StringValues>.this[string key]
    {
        get => ((IDictionary<string, StringValues>)TakenOver())[key];
        set => this[key] = value;
    }

    /// <summary>Content-Length as a number: null where none is set, or one that is no number. The library writes that field
    /// itself, by the body's octets; this is what the app said.</summary>
    /// <exception cref="InvalidOperationException">Set once the answer has started.</exception>
    public long? ContentLength
    {
        get
        {
            if (_all is not null)
                return _all.ContentLength;
            if (!_mayHaveLength)
                return null;
            StringValues raw = this[HeaderNames.ContentLength];
            return raw.Count == 1 && !string.IsNullOrEmpty(raw[0]) && HeaderUtilities.TryParseNonNegativeInt64(new StringSegment(raw[0]).Trim(), out long length) ? length : null;
        }
        set
        {
            if (_isReadOnly)
                TakenOver().ContentLength = value;  // (which throws, whatever the length)
            else
                this[HeaderNames.ContentLength] = value is long length ? HeaderUtilities.FormatNonNegativeInt64(length) : StringValues.Empty;
        }
    }

    /// <summary>Whether a name was set.</summary>
    /// <param name="key">The name.</param>
    /// <returns>True when it was.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="key"/> is null.</exception>
    public bool ContainsKey(string key) => _all is null ? IndexOf(key) >= 0 : _all.ContainsKey(key);

    /// <summary>The values under a name, and whether there are any.</summary>
    /// <param name="key">The name.</param>
    /// <param name="value">The values; none when it was not set.</param>
    /// <returns>True when it was.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="key"/> is null.</exception>
    public bool TryGetValue(string key, out StringValues value)
    {
        if (_all is not null)
            return _all.TryGetValue(key, out value);
        int at = IndexOf(key);
        value = at < 0 ? default : _values[at];
        return at >= 0;
    }

    /// <summary>How many names were set.</summary>
    public int Count => _all is null ? _count : _all.Count;

    // ---- the rest: the framework's dictionary --------------------------------------------------------

    /// <inheritdoc/>
    public ICollection<string> Keys => TakenOver().Keys;
    /// <inheritdoc/>
    public ICollection<StringValues> Values => TakenOver().Values;
    /// <summary>Sets a name that was not set.</summary>
    /// <param name="key">The name.</param>
    /// <param name="value">The values.</param>
    /// <exception cref="ArgumentNullException"><paramref name="key"/> is null.</exception>
    /// <exception cref="ArgumentException">It was set.</exception>
    /// <exception cref="InvalidOperationException">The answer has started, or nobody could send this (<see cref="ThrowIfUnsendable"/>).</exception>
    public void Add(string key, StringValues value)
    {
        if (!_isReadOnly)
            ThrowIfUnsendable(key, value);
        TakenOver().Add(key, value);
    }

    /// <summary>The same with the pair.</summary>
    /// <param name="item">The name and its values.</param>
    /// <exception cref="ArgumentNullException">The name is null.</exception>
    /// <exception cref="ArgumentException">It was set.</exception>
    /// <exception cref="InvalidOperationException">The answer has started, or nobody could send this.</exception>
    public void Add(KeyValuePair<string, StringValues> item) => Add(item.Key, item.Value);
    /// <inheritdoc/>
    public void Clear() => TakenOver().Clear();
    /// <inheritdoc/>
    public bool Contains(KeyValuePair<string, StringValues> item) => TakenOver().Contains(item);
    /// <inheritdoc/>
    public void CopyTo(KeyValuePair<string, StringValues>[] array, int arrayIndex) => TakenOver().CopyTo(array, arrayIndex);
    /// <inheritdoc/>
    public bool Remove(string key) => TakenOver().Remove(key);
    /// <inheritdoc/>
    public bool Remove(KeyValuePair<string, StringValues> item) => TakenOver().Remove(item);
    /// <inheritdoc/>
    public IEnumerator<KeyValuePair<string, StringValues>> GetEnumerator() => ((IEnumerable<KeyValuePair<string, StringValues>>)TakenOver()).GetEnumerator();
    /// <inheritdoc/>
    IEnumerator IEnumerable.GetEnumerator() => GetEnumerator();
}
