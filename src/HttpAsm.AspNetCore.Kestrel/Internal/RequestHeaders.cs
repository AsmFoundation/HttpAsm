using System.Collections;
using System.Collections.Frozen;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Unicode;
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
/// <para>A value is UTF-8, as on Kestrel, and a request with one that is not never reaches the app. (Until 2026-12-28 each octet was a letter
/// of its own, Latin-1's: a name with an accent, as a proxy sends it that has logged somebody in, read "Zo\u00c3\u00ab" for "Zo\u00eb".) Where the app has a
/// RequestHeaderEncodingSelector every value is made a string before the app runs, in the encoding that this names: what is none of that encoding has to be known before.</para>
/// <para>There is one for each request, and it ends with it (<see cref="Next"/>): an app that keeps the collection finds nothing in it then.
/// Only its arrays are used again. (On Kestrel it is used again itself, and has a later request's headers.)</para>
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
    private byte[] _octets;
    /// <summary>The lines, <see cref="_count"/> of them.</summary>
    private Line[] _lines;
    /// <summary>The values that were asked for, as strings, by line (null: not asked for yet), so that asking twice gives the
    /// same string.</summary>
    private string?[] _texts;
    /// <summary>How many lines the request has, the one that is made of :authority among them.</summary>
    private int _count;
    /// <summary>The line of Host, or -1.</summary>
    private int _hostLine = -1;
    /// <summary>Whether the request's lines are ASCII, as nearly every request's are: then a value becomes a string by the shorter way.</summary>
    private bool _isAscii;
    /// <summary>What Host was the last time that this object made a string of it. Nearly every request of a server names the
    /// same host, and hosting's own middleware reads it for each.</summary>
    private string? _host;
    /// <summary>Whether it may be the next request's too (<see cref="RequestRules.KeepsStrings"/>).</summary>
    private bool _keepsHost;
    /// <summary>All the lines in a dictionary of the framework's, from the first call on that needs more than names looked up
    /// (null: none yet).</summary>
    private HeaderDictionary? _all;

    /// <summary>The names that Kestrel gives to an app's RequestHeaderEncodingSelector as the RFCs write them, however the client wrote them: HTTP/2 and HTTP/3 have small letters alone, and a selector asks for
    /// "Cookie". Any other name is given to it as it came. (Kestrel 10's list: its HttpRequestHeaders.Append.)</summary>
    private static readonly FrozenSet<string> s_known = FrozenSet.ToFrozenSet(
        [
            HeaderNames.Accept, HeaderNames.AcceptCharset, HeaderNames.AcceptEncoding, HeaderNames.AcceptLanguage, HeaderNames.AccessControlRequestHeaders, HeaderNames.AccessControlRequestMethod, HeaderNames.Authorization,
            HeaderNames.Baggage, HeaderNames.CacheControl, HeaderNames.Connection, HeaderNames.ContentLength, HeaderNames.ContentType, HeaderNames.Cookie, HeaderNames.CorrelationContext, HeaderNames.Date, HeaderNames.Expect,
            HeaderNames.From, HeaderNames.GrpcAcceptEncoding, HeaderNames.GrpcEncoding, HeaderNames.GrpcTimeout, HeaderNames.Host, HeaderNames.IfMatch, HeaderNames.IfModifiedSince, HeaderNames.IfNoneMatch, HeaderNames.IfRange,
            HeaderNames.IfUnmodifiedSince, HeaderNames.KeepAlive, HeaderNames.MaxForwards, HeaderNames.Origin, HeaderNames.Pragma, HeaderNames.ProxyAuthorization, HeaderNames.Range, HeaderNames.Referer, HeaderNames.RequestId,
            HeaderNames.TE, HeaderNames.TraceParent, HeaderNames.TraceState, HeaderNames.TransferEncoding, HeaderNames.Translate, HeaderNames.Upgrade, HeaderNames.UpgradeInsecureRequests, HeaderNames.UserAgent, HeaderNames.Via,
            HeaderNames.Warning,
        ], StringComparer.OrdinalIgnoreCase);

    /// <summary>The headers of a context's first request, none yet, with the room that most heads need.</summary>
    internal RequestHeaders() : this(new byte[1024], new Line[16], new string?[16], null)
    {
    }

    /// <summary>A request's headers, none yet, in arrays that are there already.</summary>
    /// <param name="octets">Room for the lines' octets.</param>
    /// <param name="lines">Room for the lines.</param>
    /// <param name="texts">Room for as many strings, with none in it.</param>
    /// <param name="host">What Host was last (<see cref="_host"/>).</param>
    private RequestHeaders(byte[] octets, Line[] lines, string?[] texts, string? host)
    {
        _octets = octets;
        _lines = lines;
        _texts = texts;
        _host = host;
    }

    /// <summary>
    /// Takes over a new request's field lines, by copying them. Host is made of :authority where no line has it, which is how
    /// HTTP/2 names the host (as Kestrel maps it). Where an HTTP/1.1 request's target names a host as well, the two have to be one (RFC 9112 3.2.2): a proxy in front goes by the target, and an app that went by the line could be told
    /// another host than the one that the proxy let the request through for.
    /// </summary>
    /// <param name="request">The request, in the worker's memory; not read after this returns.</param>
    /// <param name="rules">What the app's options say of hosts, strings and encodings.</param>
    /// <returns>What is wrong with them, and then no app gets the request: <see cref="RequestFault.Unreadable"/>, for no app can be told what the client sent there, or <see cref="RequestFault.TwoHosts"/>.
    /// <see cref="RequestFault.None"/>: nothing.</returns>
    /// <remarks>An exception of the app's RequestHeaderEncodingSelector goes to the caller.</remarks>
    internal RequestFault Load(HttpAsmRequest* request, RequestRules rules)
    {
        _keepsHost = rules.KeepsStrings;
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
                    if (request->TargetForm is RequestTarget.Absolute or RequestTarget.Authority && request->Version < 20 && !IsHostOfTarget(request, new ReadOnlySpan<byte>(value, (int)valueLength)))
                    {
                        if (!rules.GoesByTarget || request->TargetForm != RequestTarget.Absolute)
                            return RequestFault.TwoHosts;
                        // In the form that .NET's Uri has it in, for an app on Kestrel is told that one: small letters, and no port that is the scheme's own.
                        Put(ref _lines[i], copy, ref at, field->Name, (int)field->NameLength, request->Authority, WithoutOwnPort(request, new ReadOnlySpan<byte>(request->Authority, (int)request->AuthorityLength)).Length);
                        Ascii.ToLowerInPlace(new Span<byte>(copy + _lines[i].Value, _lines[i].ValueLength), out _);
                        continue;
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
        if (rules.RequestEncoding is { } encodings)
            return ReadAll(encodings);
        // All of them in one pass, 16 octets at a time. (A value's end and the next one's beginning cannot make a letter together that neither has:
        // a name stands between them, and names are ASCII, for the library lets no other through.)
        ReadOnlySpan<byte> all = _octets.AsSpan(0, at);
        _isAscii = Ascii.IsValid(all);
        return _isAscii || Utf8.IsValid(all) ? RequestFault.None : RequestFault.Unreadable;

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

    /// <summary>
    /// Whether an HTTP/1.1 request's Host line says the same host as its target. Where the target is a whole URI: whatever the case of its letters, and with the port that is the scheme's own or without one. CONNECT's target is a host and
    /// a port: the line says the same, or the host alone, as RFC 9110 9.3.6 has it in its example.
    /// </summary>
    /// <param name="request">The request, whose target has a host.</param>
    /// <param name="line">The line's value, a valid one or empty, for the library lets no other through.</param>
    /// <returns>False: the request names two hosts.</returns>
    /// <remarks>Kestrel takes a host in the line that has other letters than small ones for another than a whole URI's, and CONNECT's without the port too.</remarks>
    private static bool IsHostOfTarget(HttpAsmRequest* request, ReadOnlySpan<byte> line)
    {
        var target = new ReadOnlySpan<byte>(request->Authority, (int)request->AuthorityLength);
        return request->TargetForm == RequestTarget.Authority
            ? Ascii.EqualsIgnoreCase(line, target) || Ascii.EqualsIgnoreCase(line, target[..target.LastIndexOf((byte)':')])
            : Ascii.EqualsIgnoreCase(WithoutOwnPort(request, line), WithoutOwnPort(request, target));
    }

    /// <summary>A host without the port that its target's scheme has by itself, which says nothing: "http://a" and "http://a:80" are one.</summary>
    /// <param name="request">The request, whose target is a whole URI.</param>
    /// <param name="host">The host, with a port or without.</param>
    /// <returns>Its beginning, or all of it.</returns>
    private static ReadOnlySpan<byte> WithoutOwnPort(HttpAsmRequest* request, ReadOnlySpan<byte> host)
    {
        var scheme = new ReadOnlySpan<byte>(request->Scheme, (int)request->SchemeLength);
        ReadOnlySpan<byte> port = Ascii.EqualsIgnoreCase(scheme, "http"u8) ? ":80"u8 : Ascii.EqualsIgnoreCase(scheme, "https"u8) ? ":443"u8 : [];
        return !port.IsEmpty && host.EndsWith(port) ? host[..^port.Length] : host;
    }

    /// <summary>Makes a string of every value, each in the encoding that the app's selector names for it: UTF-8 where it names none.</summary>
    /// <param name="encodings">The selector, which is asked once for each line.</param>
    /// <returns><see cref="RequestFault.Unreadable"/> where a value is none of its encoding, or has a zero or a line's end in it, which no header has; else <see cref="RequestFault.None"/>.</returns>
    private RequestFault ReadAll(Func<string, Encoding?> encodings)
    {
        for (int i = 0; i < _count; i++)
        {
            string name = Encoding.ASCII.GetString(Name(_lines[i]));
            ReadOnlySpan<byte> value = _octets.AsSpan(_lines[i].Value, _lines[i].ValueLength);
            Encoding? encoding = encodings(s_known.TryGetValue(name, out string? known) ? known : name);
            if (encoding is null && !Utf8.IsValid(value))
                return RequestFault.Unreadable;
            string text;
            try
            {
                text = (encoding ?? Encoding.UTF8).GetString(value);
            }
            catch (DecoderFallbackException)    // (an encoding that is made to throw, rather than to put a question mark)
            {
                return RequestFault.Unreadable;
            }
            if (text.AsSpan().ContainsAny('\r', '\n', '\0'))
                return RequestFault.Unreadable;
            _texts[i] = text;
        }
        return RequestFault.None;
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

    /// <summary>
    /// Ends these headers with their request. A task that nobody awaited may hold them still: it finds none from here on, and never the next
    /// request's, which has the arrays and is an object of its own.
    /// </summary>
    /// <returns>The next request's headers: none until <see cref="Load"/>.</returns>
    internal RequestHeaders Next()
    {
        Reset();
        var next = new RequestHeaders(_octets, _lines, _texts, _host);
        _octets = [];
        _lines = [];
        _texts = [];
        _host = null;
        return next;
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

    /// <summary>A line's value as a string.</summary>
    /// <param name="index">The line's number.</param>
    /// <returns>The same string each time for one request, and for Host over all requests that name the same one.</returns>
    private string Text(int index)
    {
        if (_texts[index] is { } made)
            return made;
        ReadOnlySpan<byte> octets = _octets.AsSpan(_lines[index].Value, _lines[index].ValueLength);
        string text;
        if (index != _hostLine)
            text = Read(octets);
        else if (_host is { } last && Ascii.Equals(octets, last))
            text = last;
        else
        {
            text = Read(octets);
            _host = _keepsHost && text.Length <= KeptHost ? text : null;
        }
        return _texts[index] = text;
    }

    /// <summary>A value's octets as text: UTF-8, by the shorter way where the whole request is ASCII. (Whether they are any <see cref="Load"/> has seen.)</summary>
    /// <param name="octets">The octets.</param>
    /// <returns>The text.</returns>
    private string Read(ReadOnlySpan<byte> octets) => _isAscii ? Encoding.Latin1.GetString(octets) : Encoding.UTF8.GetString(octets);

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
