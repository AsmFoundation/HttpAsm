using System.Collections;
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
/// <para>There is one for each <see cref="RequestContext{TContext}"/>, used again for its next request, as on Kestrel.</para>
/// </remarks>
internal sealed class ResponseHeaders : IHeaderDictionary
{
    /// <summary>The most names that the list takes. Beyond it a search by hash is the cheaper one, and an app that sets a
    /// name for each of a thousand rows must not wait for a million comparisons.</summary>
    internal const int Most = 16;

    /// <summary>The names, <see cref="_count"/> of them, in the order in which they were set.</summary>
    private string[] _names = new string[Most];
    /// <summary>The values under each of them, one at the least.</summary>
    private StringValues[] _values = new StringValues[Most];
    /// <summary>How many names there are.</summary>
    private int _count;
    /// <summary>The framework's dictionary, once it has taken over (null: it has not).</summary>
    private HeaderDictionary? _all;
    /// <summary>Whether the answer has started.</summary>
    private bool _isReadOnly;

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
        _all = null;
        _isReadOnly = false;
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

    /// <summary>Hands the list over to a dictionary of the framework's, which answers everything from then on.</summary>
    /// <returns>The dictionary.</returns>
    private HeaderDictionary TakenOver()
    {
        if (_all is { } made)
            return made;
        var store = new Dictionary<string, StringValues>(_count + 1, StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < _count; i++)
            store.Add(_names[i], _values[i]);
        _names.AsSpan(0, _count).Clear();
        _values.AsSpan(0, _count).Clear();
        _count = 0;
        return _all = new HeaderDictionary(store) { IsReadOnly = _isReadOnly };
    }

    /// <summary>The values under a name; none for one that was not set. Setting no values removes the name.</summary>
    /// <param name="key">The name.</param>
    /// <exception cref="ArgumentNullException"><paramref name="key"/> is null.</exception>
    /// <exception cref="InvalidOperationException">Set once the answer has started.</exception>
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
            if (_all is not null || _isReadOnly)
            {
                TakenOver()[key] = value;       // (which throws, once the answer has started)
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
    /// <exception cref="InvalidOperationException">Set once the answer has started.</exception>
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
    /// <inheritdoc/>
    public void Add(string key, StringValues value) => TakenOver().Add(key, value);
    /// <inheritdoc/>
    public void Add(KeyValuePair<string, StringValues> item) => TakenOver().Add(item);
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
