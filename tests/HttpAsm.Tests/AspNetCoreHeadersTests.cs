using System.Diagnostics;
using System.Reflection;
using System.Reflection.Emit;
using System.Runtime.InteropServices;
using System.Text;
using HttpAsm.AspNetCore.Kestrel;
using HttpAsm.AspNetCore.Kestrel.Internal;
using HttpAsm.AspNetCore.Kestrel.Interop;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Primitives;
using KestrelNative = HttpAsm.AspNetCore.Kestrel.Interop.Native;

namespace HttpAsm.Tests;

/// <summary>
/// What the ASP.NET Core server gives an app in place of the framework's own classes - the headers of a request and of an
/// answer, the features - held to those classes: each of thousands of operations is made on both, and both have to say the
/// same, exceptions with their words among it. (But for a header that nobody could send: the framework's class takes it, and Kestrel's
/// does not.) And what stays from one request for the next: that it is the next one's.
/// </summary>
/// <remarks>Plain .NET, no server and no library: these run everywhere. A whole server beside Kestrel is
/// <see cref="AspNetCoreSideBySideTests"/>.</remarks>
public sealed class AspNetCoreHeadersTests
{
    /// <summary>Names as clients send them and apps ask for them: some twice in other letters, some that are nearly another.</summary>
    private static readonly string[] s_names =
    [
        "Host", "host", "HOST", "Accept", "accept", "User-Agent", "Content-Length", "content-length", "Content-Type", "Cookie",
        "X-A", "x-a", "X-B", "X-Ab", "Authorization", "Date", "Server", "server", "TE", "Connection", "Keep-Alive", "Transfer-Encoding",
    ];

    /// <summary>Values: none at all, numbers good and bad, a list, one with a tab in it, one with a letter beyond ASCII, a long one.</summary>
    private static readonly string[] s_values =
        ["", "a", "42", " 17 ", "-1", "9223372036854775807", "9223372036854775808", "text/html, */*", "a\tb", "caf\u00e9", new('v', 300), "localhost:5000", "example.org"];

    /// <summary>Those that a request may have: the same, and one with letters of three and of four octets, which no answer's has.</summary>
    private static readonly string[] s_sent = [.. s_values, "\u6771\u4eac \ud83d\ude00"];

    /// <summary>Names that no field can have: with a space, a colon, a letter beyond ASCII; and none.</summary>
    private static readonly string[] s_badNames = ["X A", "X:A", "X-\u00e9", ""];

    /// <summary>Values that no field can have: with the end of a line, a zero, a DEL, letters of Latin-1 and beyond.</summary>
    private static readonly string[] s_badValues = ["a\r\nX-Injected: b", "a\nb", "\0", "a\u007f", "caf\u00e9", "\u05e9\u05dc\u05d5\u05dd"];

    /// <summary>
    /// A request's headers answer everything as the framework's dictionary of the same lines does, whatever was asked before,
    /// from a copy: the memory that they came from is another request's by then, and here it is overwritten.
    /// </summary>
    /// <param name="seed">The cases' seed.</param>
    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(4)]
    public void ARequestsHeadersAnswerAsTheFrameworks(int seed)
    {
        var random = new Random(seed);
        var headers = new RequestHeaders();         // (one for all of them, as a context has)
        int alone = 0;
        for (int request = 0; request < 1500; request++)
        {
            var lines = new List<(string Name, string Value)>();
            for (int i = random.Next(12); i > 0; i--)
                lines.Add((Pick(random, s_names), Pick(random, s_sent)));
            if (random.Next(40) == 0)               // (more lines than it has room for at first, and more octets)
                for (int i = 0; i < 60; i++)
                    lines.Add(($"X-Many-{i}", new string('m', random.Next(1, 200))));
            string? authority = random.Next(3) == 0 ? null : Pick(random, ["localhost:5000", "example.org", "caf\u00e9.example", new string('h', 270)]);
            var framework = new HeaderDictionary();
            foreach ((string name, string value) in lines)
                framework[name] = StringValues.Concat(framework[name], value);      // (Append would leave the empty ones out)
            if (authority is not null && !framework.ContainsKey("Host"))
                framework["Host"] = authority;

            Load(headers, lines, authority);
            bool asked = false;
            for (int i = random.Next(1, 12); i > 0; i--)
            {
                // (Mostly what the class answers by itself; the first of the others hands all of it to a dictionary.)
                int what = random.Next(8) == 0 ? random.Next(4, 18) : random.Next(4);
                asked |= what >= 4;
                Assert.Equal(Told(framework, what, random.Next(), readOnly: false), Told(headers, what, s_last, readOnly: false));
            }
            alone += asked ? 0 : 1;
            headers.Reset();
        }
        Assert.InRange(alone, 200, 1300);           // (both ways were gone, each often)
    }

    /// <summary>
    /// An answer's headers do what the framework's dictionary does, up to the refusal of every change once the answer has
    /// started, and refuse beyond that what nobody could send, as Kestrel's do; and whoever writes the answer gets just what is in them,
    /// also with more names than their list takes.
    /// </summary>
    /// <param name="seed">The cases' seed.</param>
    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(4)]
    public void AnAnswersHeadersDoAsTheFrameworks(int seed)
    {
        var random = new Random(seed);
        var headers = new ResponseHeaders();
        int refused = 0, many = 0, unsendable = 0;
        for (int answer = 0; answer < 1500; answer++)
        {
            var framework = new HeaderDictionary();
            int steps = random.Next(1, 25);
            if (random.Next(20) == 0)
                for (int i = random.Next(14, 40); i > 0; i--)
                    framework[$"X-Many-{i}"] = headers[$"X-Many-{i}"] = "m";
            for (int i = 0; i < steps; i++)
            {
                if (random.Next(30) == 0)
                    framework.IsReadOnly = headers.IsReadOnly = true;
                int what = random.Next(6) == 0 ? random.Next(8, 18) : random.Next(9);
                string told = Told(framework, what, random.Next(), framework.IsReadOnly, answers: true);
                refused += told.Contains("already started", StringComparison.Ordinal) ? 1 : 0;
                unsendable += told.Contains("Exception: Invalid ", StringComparison.Ordinal) ? 1 : 0;
                Assert.Equal(told, Told(headers, what, s_last, framework.IsReadOnly, answers: true));
                Assert.Equal(framework.IsReadOnly, headers.IsReadOnly);
            }
            Assert.Equal(framework.Count, headers.Count);
            headers.All(out ReadOnlySpan<string> names, out ReadOnlySpan<StringValues> values);
            var written = new List<string>();
            for (int i = 0; i < names.Length; i++)
                written.Add($"{names[i]}={Said(values[i])}");
            // (The order is the framework's own business once a name was removed: it fills the place that this one left.)
            Assert.Equal(framework.Select(pair => $"{pair.Key}={Said(pair.Value)}").Order(StringComparer.Ordinal), written.Order(StringComparer.Ordinal));
            many += names.Length > ResponseHeaders.Most ? 1 : 0;
            headers.Reset();
            Assert.Empty(headers);
            headers.Reset();
        }
        Assert.True(refused > 100, $"{refused} changes were refused");
        Assert.True(unsendable > 100, $"{unsendable} headers could not be sent");
        Assert.True(many > 20, $"{many} answers had more names than the list takes");
    }

    /// <summary>What an app may do with its answer's headers, by name, and whether that is a change. (There are three of them: x-a, x-b and the length, 7.)</summary>
    private static readonly Dictionary<string, (bool IsChange, Action<IHeaderDictionary> Does)> s_uses = new()
    {
        ["each of them"] = (false, static headers => Assert.Equal(3, headers.Sum(static _ => 1))),
        ["each of them, without their type"] = (false, static headers => Assert.Equal(3, ((System.Collections.IEnumerable)headers).Cast<object>().Count())),
        ["their names"] = (false, static headers => Assert.Contains("x-a", headers.Keys)),
        ["their values"] = (false, static headers => Assert.Contains("1", headers.Values)),
        ["whether there is a pair"] = (false, static headers => Assert.Contains(new KeyValuePair<string, StringValues>("x-a", "1"), headers)),
        ["a copy"] = (false, static headers => headers.CopyTo(new KeyValuePair<string, StringValues>[3], 0)),
        ["a name's value"] = (false, static headers => Assert.Equal("1", headers["X-A"])),
        ["a name's value, as any dictionary has it"] = (false, static headers => Assert.Equal("1", ((IDictionary<string, StringValues>)headers)["x-a"])),
        ["a value that there may be"] = (false, static headers => Assert.True(headers.TryGetValue("x-b", out _) && !headers.TryGetValue("x-c", out _))),
        ["whether there is a name"] = (false, static headers => Assert.True(headers.ContainsKey("x-b") && !headers.ContainsKey("x-c"))),
        ["how many, and the length"] = (false, static headers => Assert.Equal((3, 7L), (headers.Count, headers.ContentLength))),
        ["another value"] = (true, static headers => headers["x-a"] = "2"),
        ["another value, as any dictionary has it"] = (true, static headers => ((IDictionary<string, StringValues>)headers)["x-a"] = "2"),
        ["an empty value"] = (true, static headers => headers["x-a"] = default),
        ["a new name"] = (true, static headers => headers["x-c"] = "3"),
        ["a new name, added"] = (true, static headers => ((IDictionary<string, StringValues>)headers).Add("x-c", "3")),
        ["a new pair"] = (true, static headers => headers.Add(new KeyValuePair<string, StringValues>("x-c", "3"))),
        ["one more value"] = (true, static headers => headers.Append("x-a", "2")),
        ["another length"] = (true, static headers => headers.ContentLength = 8),
        ["no length"] = (true, static headers => headers.ContentLength = null),
        ["a name less"] = (true, static headers => headers.Remove("x-a")),
        ["a pair less"] = (true, static headers => headers.Remove(new KeyValuePair<string, StringValues>("x-a", "1"))),
        ["none at all"] = (true, static headers => headers.Clear()),
    };

    /// <summary>
    /// Once an answer has started, one thread may be writing it, from the lists of its headers, while its app goes on on another: nothing that the app does with them then, whether it reads them or tries a change, touches what the first one has in its hands, or changes what is written next. (Until 2027-01-02
    /// whatever needed the framework's dictionary emptied the lists, and a client could get an answer without its fields.)
    /// </summary>
    /// <param name="takenOver">Whether that dictionary had the headers before the answer started.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void NothingTouchesTheHeadersThatAreWritten(bool takenOver)
    {
        foreach ((string use, (bool isChange, Action<IHeaderDictionary> does)) in s_uses)
        {
            var headers = new ResponseHeaders { ["x-a"] = "1", ["x-b"] = "2", ContentLength = 7 };
            if (takenOver)
                Assert.Equal(3, headers.Keys.Count);
            headers.IsReadOnly = true;
            headers.All(out ReadOnlySpan<string> names, out ReadOnlySpan<StringValues> values);
            string stood = Written(names, values);
            for (int twice = 0; twice < 2; twice++)     // (the second time finds whatever the first had to make)
            {
                bool refused = false;
                try
                {
                    does(headers);
                }
                catch (InvalidOperationException)
                {
                    refused = true;
                }
                headers.All(out ReadOnlySpan<string> namesThen, out ReadOnlySpan<StringValues> valuesThen);
                Assert.Equal((use, stood, stood, isChange), (use, Written(names, values), Written(namesThen, valuesThen), refused));
            }
            headers.Reset();
            Assert.Empty(headers);
            headers["x-d"] = "4";
            headers.All(out names, out values);
            Assert.Equal("x-d=4", Written(names, values));
        }

        static string Written(ReadOnlySpan<string> names, ReadOnlySpan<StringValues> values)
        {
            var lines = new List<string>();
            for (int i = 0; i < names.Length; i++)
                lines.Add($"{names[i]}={values[i]}");
            return string.Join("; ", lines);
        }
    }

    /// <summary>
    /// An empty value is a value: a field that a client sent empty is there, and one that the app sets empty is sent, before
    /// and after the framework's dictionary has taken over. That this is Kestrel's rule is what <see
    /// cref="AspNetCoreSideBySideTests"/> shows.
    /// </summary>
    /// <param name="takenOver">Whether something was asked before that needs the dictionary.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void AnEmptyValueIsAValue(bool takenOver)
    {
        var request = new RequestHeaders();
        Load(request, [("X-A", ""), ("X-B", ""), ("X-B", "b"), ("X-B", "")], null);
        var answer = new ResponseHeaders { ["X-A"] = "", ["X-B"] = new StringValues(["", "b", ""]) };
        foreach (IHeaderDictionary headers in new IHeaderDictionary[] { request, answer })
        {
            if (takenOver)
                Assert.Equal(2, headers.Keys.Count);    // (not Count, which an answer's headers know by themselves)
            Assert.Equal("[1: ]", Said(headers["X-A"]));
            Assert.True(headers.ContainsKey("x-a"));
            Assert.True(headers.TryGetValue("X-A", out StringValues value));
            Assert.Equal(1, value.Count);
            Assert.Equal("[3: |b|]", Said(headers["X-B"]));
            headers["X-B"] = "";
            headers["X-C"] = "";
            Assert.Equal("[1: ]", Said(headers["X-B"]));
            Assert.Equal("[1: ]", Said(headers["X-C"]));
            headers["X-B"] = default;
            Assert.False(headers.ContainsKey("X-B"));
            Assert.Equal(["X-A=[1: ]", "X-C=[1: ]"], headers.Select(pair => $"{pair.Key}={Said(pair.Value)}").Order());
        }
    }

    /// <summary>Names stay in the order in which they were set, one that is set again in its first place, and those behind a
    /// removed one move up: the answer's fields leave in this order.</summary>
    [Fact]
    public void AnAnswersHeadersKeepTheirOrder()
    {
        var headers = new ResponseHeaders { ["B"] = "1", ["A"] = "2", ["C"] = "3", ["D"] = "4" };
        headers["a"] = "5";
        headers["B"] = default;
        headers["E"] = "6";
        headers.All(out ReadOnlySpan<string> names, out ReadOnlySpan<StringValues> values);
        Assert.Equal(["A", "C", "D", "E"], names.ToArray());
        Assert.Equal(["5", "3", "4", "6"], values.ToArray().Select(value => (string?)value));
    }

    /// <summary>
    /// The records for the library say what the headers say: a line for each value in its order, without the spaces around it; none of
    /// the six that are the library's and the connection's, and no Upgrade over HTTP/2; a Server where the app named none and the option
    /// is on. They are kept for the next answer where that has the same strings, and made anew for any other; and they do not move when
    /// the collector moves things.
    /// </summary>
    /// <param name="addsServer">The option AddServerHeader.</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public unsafe void TheRecordsSayWhatTheHeadersSay(bool addsServer)
    {
        var random = new Random(7);
        var fields = new AnswerFields(addsServer);
        string[] librarys = ["Content-Length", "Transfer-Encoding", "Connection", "Keep-Alive", "TE", "Proxy-Connection"], others = [.. s_names, "Upgrade"];
        int kept = 0, upgrades = 0;
        string[] names = [];
        StringValues[] values = [];
        for (int answer = 0; answer < 4000; answer++)
        {
            if (random.Next(3) != 0 || answer == 0)
            {
                names = [.. Enumerable.Range(0, random.Next(5)).Select(i => Cased(random, i == 0 && random.Next(2) == 0 ? Pick(random, librarys) : Pick(random, others)))];
                values = [.. names.Select(_ => random.Next(6) switch
                {
                    0 => new StringValues([Pick(random, s_values), Pick(random, s_values)]),
                    1 => new StringValues([Pick(random, s_values), null, "third"]),
                    _ => new StringValues(Pick(random, s_values)),
                })];
                if (random.Next(50) == 0)
                    names = [.. names, .. Enumerable.Range(0, 30).Select(i => $"X-Many-{i}")];
                values = [.. values, .. Enumerable.Repeat(new StringValues(new string('w', 100)), names.Length - values.Length)];
            }
            bool same = fields.Are(names, values), multiplexed = random.Next(2) == 0, upgrade = names.Contains("Upgrade", StringComparer.OrdinalIgnoreCase);
            if (same)
                kept++;
            else
                fields.Write(names, values, multiplexed);
            upgrades += upgrade ? 1 : 0;
            Assert.Equal(names.Length <= ResponseHeaders.Most && values.All(value => value.Count == 1) && !upgrade, fields.Are(names, values));
            if (random.Next(300) == 0)
                GC.Collect(2, GCCollectionMode.Forced, blocking: true, compacting: true);

            var expected = new List<string>();
            for (int i = 0; i < names.Length; i++)
                if (!librarys.Contains(names[i], StringComparer.OrdinalIgnoreCase) && !(multiplexed && names[i].Equals("Upgrade", StringComparison.OrdinalIgnoreCase)))
                    expected.AddRange(values[i].Where(value => value is not null).Select(value => $"{names[i]}: {value!.Trim(' ', '\t')}"));
            if (addsServer && !names.Contains("Server", StringComparer.OrdinalIgnoreCase))
                expected.Add("Server: HttpAsm");
            var said = new List<string>();
            for (uint i = 0; i < fields.Count; i++)
            {
                HttpAsmField record = fields.Records[i];
                Assert.Equal((0, 0, 0u), (record.Id, record.Flags, record.Reserved));
                said.Add($"{Encoding.Latin1.GetString(record.Name, (int)record.NameLength)}: {Encoding.Latin1.GetString(record.Value, (int)record.ValueLength)}");
            }
            Assert.Equal(expected, said);
            if (random.Next(4) == 0)
                fields.Reset();
        }
        Assert.InRange(kept, 300, 2000);
        Assert.True(upgrades > 100, $"{upgrades} answers had an Upgrade");
    }

    /// <summary>
    /// Headers that another thread changes while the records are made of them, which a task of an app's may do that goes on behind its answer: there are no
    /// records then, or right ones, within the memory that is theirs, and remembered by the string that they were made of. Until 2026-12-28 the room was
    /// reckoned by one look at a value, and filled by the next: what had grown between the two was written beyond it, over whatever lies there, and
    /// where a value had gone a record stood as the memory was, whose pointers the library follows.
    /// </summary>
    [Fact]
    public unsafe void HeadersThatChangeMeanwhileMakeRightRecordsOrNone()
    {
        const string Short = "short";
        string grown = new('g', 5000);
        string?[] value = [Short];
        string[] names = ["X-A"];
        StringValues[] values = [new StringValues(value)];
        FieldInfo memory = typeof(AnswerFields).GetField("_memory", BindingFlags.Instance | BindingFlags.NonPublic)!;
        var fields = new AnswerFields(addsServer: false);
        bool over = false;
        var other = new Thread(() =>
        {
            while (!Volatile.Read(ref over))
            {
                Volatile.Write(ref value[0], grown);
                Volatile.Write(ref value[0], null);
                Volatile.Write(ref value[0], Short);
            }
        });
        other.Start();
        int refused = 0, made = 0;
        try
        {
            var clock = Stopwatch.StartNew();
            while ((refused < 200 || made < 200) && clock.ElapsedMilliseconds < 10_000)
            {
                fields.Reset();                 // (which leaves one kibibyte: too little for the value that has grown)
                try
                {
                    fields.Write(names, values, multiplexed: false);
                }
                catch (InvalidOperationException)
                {
                    refused++;
                    continue;
                }
                made++;
                string? said = null;
                if (fields.Count != 0)
                {
                    HttpAsmField record = fields.Records[0];
                    byte* end = (byte*)fields.Records + ((byte[])memory.GetValue(fields)!).Length;
                    Assert.True(record.Value >= fields.Records && record.Value + record.ValueLength <= end, $"{record.ValueLength} octets lie beyond the records' memory");
                    said = Encoding.Latin1.GetString(record.Value, (int)record.ValueLength);
                }
                Assert.True(said is null or Short || said == grown, "a record of neither value");
                Assert.Equal((said == Short, said == grown), (fields.Are(names, [Short]), fields.Are(names, [grown])));
            }
        }
        finally
        {
            Volatile.Write(ref over, true);
            other.Join();
        }
        Assert.True(refused > 0 && made > 0, $"{refused} refused and {made} made, so this proved nothing");
    }

    /// <summary>Records are kept for the same strings alone: not for equal ones of their own (whose octets nobody compared), not for
    /// fewer or other names, and not for a value beside them.</summary>
    [Fact]
    public void TheRecordsAreKeptForTheSameStringsAlone()
    {
        var fields = new AnswerFields(addsServer: true);
        string name = "Content-Type", value = "text/plain", copy = new(value);
        fields.Write([name], [value], multiplexed: false);
        Assert.True(fields.Are([name], [value]));
        Assert.False(fields.Are([name], [copy]));
        Assert.False(fields.Are([new string(name)], [value]));
        Assert.False(fields.Are([name], [new StringValues([value, value])]));
        Assert.False(fields.Are([], []));
        Assert.False(fields.Are([name, "X-A"], [value, "a"]));
        fields.Write([], [], multiplexed: true);
        Assert.True(fields.Are([], []));
        Assert.Equal(1u, fields.Count);             // Server
    }

    /// <summary>
    /// Host is one string for all requests that name the same one, and another's as soon as one does; it comes of :authority
    /// where no line has it, and of the first line that does otherwise. With DisableStringReuse each request has one of its own.
    /// </summary>
    [Fact]
    public void HostIsOneStringForAllThatNameIt()
    {
        var headers = new RequestHeaders();
        RequestRules rules = s_rules;
        string First(string host, bool authority = false)
        {
            headers.Reset();
            Load(headers, authority ? [("X-A", "a")] : [("X-A", "a"), ("Host", host)], authority ? host : "other.example", rules);
            string? told = headers["Host"];
            Assert.Equal(host, told);
            Assert.Same(told, (string?)headers["host"]);
            return told!;
        }
        string one = First("example.org");
        Assert.Same(one, First("example.org"));
        Assert.Same(one, First("example.org", authority: true));
        Assert.NotSame(one, First("example.com"));
        Assert.NotSame(one, First("Example.org"));
        string far = new('h', 300);
        Assert.NotSame(First(far), First(far));     // (too long to rest in a pooled context)
        rules = new RequestRules(new KestrelServerOptions { DisableStringReuse = true });
        Assert.NotSame(First("example.org"), First("example.org"));
    }

    /// <summary>
    /// Where the app names encodings, an answer's records have each value in the one of its name, several octets for a letter where that is so, and are made anew for each answer, for the app may name another next time. And what changes between the
    /// two looks at a header, the encoding of its value here or its name, makes no record that is longer than its room.
    /// </summary>
    [Fact]
    public unsafe void TheRecordsAreInTheEncodingsThatTheAppNames()
    {
        var random = new Random(3);
        Encoding?[] encodings = [null, Encoding.Latin1, Encoding.UTF8, Encoding.BigEndianUnicode, Encoding.UTF32];
        Dictionary<string, Encoding?> named = [];
        var fields = new AnswerFields(addsServer: false, name => named[name]);
        int longer = 0;
        for (int answer = 0; answer < 2_000; answer++)
        {
            string[] names = [.. Enumerable.Range(0, random.Next(1, 6)).Select(static i => $"X-{i}")];
            named = names.ToDictionary(static name => name, _ => Pick(random, encodings));
            StringValues[] values = [.. names.Select(name => named[name] is null ? "plain" : named[name] == Encoding.Latin1 ? " caf\u00e9\t" : Pick(random, ["\u6771\u4eac", "\ud83d\ude00", "", new string('\u00e9', random.Next(2_000))]))];
            Assert.False(fields.Are(names, values));
            fields.Write(names, values, multiplexed: random.Next(2) == 0);
            Assert.False(fields.Are(names, values));
            Assert.Equal((uint)names.Length, fields.Count);
            for (int i = 0; i < names.Length; i++)
            {
                HttpAsmField record = fields.Records[i];
                byte[] expected = (named[names[i]] ?? Encoding.ASCII).GetBytes(values[i].ToString().Trim(' ', '\t'));
                longer += expected.Length > values[i].ToString().Length ? 1 : 0;
                Assert.Equal(names[i], Encoding.ASCII.GetString(record.Name, (int)record.NameLength));
                Assert.Equal(expected, new ReadOnlySpan<byte>(record.Value, (int)record.ValueLength).ToArray());
            }
        }
        Assert.True(longer > 1_000, $"{longer} values had more octets than letters");

        bool second = false;
        var other = new AnswerFields(addsServer: false, _ => (second = !second) ? Encoding.Latin1 : Encoding.UTF32);
        Assert.Throws<InvalidOperationException>(() => other.Write(["X-A"], [new string('a', 3_000)], multiplexed: false));
        Assert.Throws<InvalidOperationException>(() => other.Write(["X-A", "X-B", "X-C"], ["a", "a", "a"], multiplexed: false));       // (1, 4 and 1 octets, and then 4, 1 and 4)

        string[] renamed = ["X-A", "X-B"];
        int asked = 0;
        var third = new AnswerFields(addsServer: false, _ =>
        {
            if (++asked == 2)                   // (the last thing that the first look asks)
                renamed[0] = new string('n', 5_000);
            return Encoding.Latin1;
        });
        Assert.Throws<InvalidOperationException>(() => third.Write(renamed, ["a", "a"], multiplexed: false));
        Assert.Equal(3, asked);                 // (and once more for the name that has grown, before there was room to find)
    }

    /// <summary>
    /// Where the app names an encoding for a header of its answer, that name takes any value without a control character, and every other name takes ASCII alone, as by itself.
    /// </summary>
    [Fact]
    public void AnAnswersHeaderTakesWhatItsEncodingHas()
    {
        var headers = new ResponseHeaders(static name => name.StartsWith("X-Any", StringComparison.OrdinalIgnoreCase) ? Encoding.UTF8 : null);
        foreach (string text in new[] { "caf\u00e9", "\u6771\u4eac", "a\tb", "\u0080", "" })
        {
            headers["X-Any-1"] = text;
            headers.Append("x-any-2", text);
            Assert.Equal(text, (string?)headers["X-Any-1"]);
        }
        foreach (string text in new[] { "a\nb", "a\rb", "\0", "\u007f", "\u00e9\n", "\u001f" })
        {
            string letter = $"0x{(int)text.First(static c => c is < ' ' or '\u007f'):X4}";
            Assert.Equal($"Invalid non-ASCII or control character in header: {letter}", Assert.Throws<InvalidOperationException>(() => headers["X-Any-1"] = text).Message);
            Assert.Throws<InvalidOperationException>(() => headers["X-Any-1"] = new StringValues(["good", text]));
        }
        Assert.Equal("Invalid non-ASCII or control character in header: 0x00E9", Assert.Throws<InvalidOperationException>(() => headers["X-Other"] = "caf\u00e9").Message);
        Assert.Throws<InvalidOperationException>(() => headers["X-Any\u00e9"] = "a");             // (a name is a name)
        Assert.Throws<InvalidOperationException>(() => headers.Next()["X-Other"] = "caf\u00e9");      // (the next answer's headers go by the same selector)
    }

    /// <summary>
    /// A request's HttpContext finds every feature that the server has, by its type and by its type argument, says the same of one that the app
    /// replaced, added or took away as a collection of the framework's with those nine for defaults, and enumerates what it finds.
    /// </summary>
    [Fact]
    public void TheContextFindsItsFeatures()
    {
        var context = new RequestContext<object>(new Dispatcher<object>(new Nothing(), new HttpAsmServerOptions { ExecutionModel = HttpAsmExecutionModel.Inlined }, NullLogger.Instance));
        IFeatureCollection collection = new AppHttpContext<object>(context);
        FeatureCollection own = Own();
        // Every interface of the features that the three classes implement is one that is found. (But the two for the fields behind an answer's content and for a stream's reset: this request is no HTTP/2's. AspNetCoreSettingsTests.ARequestHasKestrelsFeaturesOrTheyAreMissedByName finds it.)
        Assert.Equal(new[] { typeof(AppHttpContext<object>), typeof(AppHttpRequest<object>), typeof(AppHttpResponse<object>) }.SelectMany(type => type.GetInterfaces())
            .Where(type => type.Name.EndsWith("Feature", StringComparison.Ordinal) && type != typeof(IHttpResponseTrailersFeature) && type != typeof(IHttpResetFeature)).Select(type => type.ToString()).Order(), own.Select(pair => pair.Key.ToString()).Order());
        Assert.Null(collection.Get<IHttpResponseTrailersFeature>());
        Assert.Null(collection.Get<IHttpResetFeature>());

        // (Beside two that nobody has and one that the framework has, seventeen that are the app's own, whatever they are: so the list of them has to grow, twice.)
        Type[] types = [.. own.Select(pair => pair.Key), typeof(IHttpUpgradeFeature), typeof(IItemsFeature), typeof(IFeatureCollection),
            typeof(int[]), typeof(uint[]), typeof(long[]), typeof(ulong[]), typeof(short[]), typeof(ushort[]), typeof(byte[]), typeof(sbyte[]), typeof(char[]), typeof(bool[]), typeof(float[]),
            typeof(double[]), typeof(decimal[]), typeof(string[]), typeof(object[]), typeof(Type[]), typeof(Uri[])];
        var framework = new FeatureCollection(own);
        var get = typeof(IFeatureCollection).GetMethod(nameof(IFeatureCollection.Get))!;
        var random = new Random(11);
        int most = 0;
        for (int i = 0; i < 30_000; i++)
        {
            Type type = Pick(random, types);
            if (random.Next(5) == 0)
            {
                object? feature = random.Next(3) == 0 ? null : Fits(random, type, own, framework);
                if (feature is not null && !type.IsInstanceOfType(feature))
                    continue;
                int revision = collection.Revision;
                framework[type] = collection[type] = feature;
                Assert.NotEqual(revision, collection.Revision);
            }
            Assert.Same(framework[type], collection[type]);
            Assert.Same(framework[type], get.MakeGenericMethod(type).Invoke(collection, null));
            if (i % 100 == 0)
            {
                Assert.Equal(framework.Select(pair => pair.Key.ToString()).Distinct().Order(), collection.Select(pair => pair.Key.ToString()).Order());
                Assert.All(collection, pair => Assert.Same(framework[pair.Key], pair.Value));
            }
            most = Math.Max(most, collection.Count());
            if (random.Next(300) == 0)
            {
                // The request is over: its HttpContext finds nothing any more, and the next one's nothing of it.
                context.Reset(stays: random.Next(2) == 0);
                ((AppHttpContext<object>)collection).End();
                Assert.False(context.OwnReplaced, "every later request would have to look for the server's own features");
                Assert.Throws<ObjectDisposedException>(() => collection[type]);
                Assert.Throws<ObjectDisposedException>(() => collection.Get<IItemsFeature>());
                Assert.Throws<ObjectDisposedException>(() => collection.Get<IHttpRequestFeature>());
                Assert.Throws<ObjectDisposedException>(() => collection[type] = null);
                Assert.Throws<ObjectDisposedException>(() => collection.Revision);
                Assert.Throws<ObjectDisposedException>(() => collection.Count());
                collection = new AppHttpContext<object>(context);
                own = Own();
                framework = new FeatureCollection(own);
            }
        }
        Assert.InRange(most, 9 + 17, types.Length);

        // The server's own features of a request that nobody has touched, in a collection of the framework's.
        FeatureCollection Own()
        {
            var found = new FeatureCollection();
            foreach ((Type type, object feature) in collection)
            {
                Assert.True(type.IsInstanceOfType(feature), $"{feature} is no {type}");
                found[type] = feature;
            }
            return found;
        }
    }

    /// <summary>A feature that somebody may put under a type: one of the server's own back in its place, or one of .NET's or the test's own.</summary>
    /// <param name="random">Chooses.</param>
    /// <param name="type">The type.</param>
    /// <param name="own">The server's own.</param>
    /// <param name="framework">A collection, which is a feature as well as anything.</param>
    /// <returns>The feature, which may not fit after all.</returns>
    private static object Fits(Random random, Type type, IFeatureCollection own, IFeatureCollection framework) =>
        type.IsArray ? Array.CreateInstance(type.GetElementType()!, 1)
        : random.Next(2) == 0 && own[type] is { } feature ? feature : Pick<object>(random, [new HttpRequestFeature(), new HttpResponseFeature(), new StreamResponseBodyFeature(Stream.Null),
            new HttpRequestLifetimeFeature(), new RouteValuesFeature(), new HttpConnectionFeature(), framework, new ItemsFeature()]);

    /// <summary>A context that rests holds nothing of the request that it served last, whose features may be large: none that was there at the end, and none that had been taken away before.</summary>
    [Fact]
    public void NothingThatWasAddedIsHeldBehindTheRequest()
    {
        var context = new RequestContext<object>(new Dispatcher<object>(new Nothing(), new HttpAsmServerOptions { ExecutionModel = HttpAsmExecutionModel.Inlined }, NullLogger.Instance));
        List<WeakReference> added = Added(context);
        context.Reset(stays: true);
        // (An assembly that can be unloaded goes in several steps.)
        for (int i = 0; i < 20 && added.Exists(each => each.IsAlive); i++)
        {
            GC.Collect();
            GC.WaitForPendingFinalizers();
        }
        Assert.Equal(13, added.Count);
        Assert.All(added, feature => Assert.False(feature.IsAlive, "a feature is held, or the type that it was added by"));
        GC.KeepAlive(context);
    }

    /// <summary>Adds features to a request and takes some of them away again. A method of its own, never inlined: so none of its locals holds one behind it.</summary>
    /// <param name="context">What serves the request.</param>
    /// <returns>The features, held by nobody else, and last a type out of an assembly that can be unloaded, as a plugin's is.</returns>
    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.NoInlining)]
    private static List<WeakReference> Added(RequestContext<object> context)
    {
        IFeatureCollection features = new AppHttpContext<object>(context);
        var added = new List<WeakReference>();
        Type[] types = [typeof(int[]), typeof(uint[]), typeof(long[]), typeof(ulong[]), typeof(short[]), typeof(ushort[]), typeof(byte[]), typeof(sbyte[]), typeof(char[]), typeof(float[])];
        foreach (Type type in types)
        {
            object feature = Array.CreateInstance(type.GetElementType()!, 1);
            features[type] = feature;
            added.Add(new WeakReference(feature));
        }
        // (The last one, one from the middle, and two that take the place of the server's own.)
        features[typeof(float[])] = null;
        features[typeof(long[])] = null;
        var own = new HttpRequestFeature();
        features.Set<IHttpRequestFeature>(own);
        added.Add(new WeakReference(own));
        var content = new StreamResponseBodyFeature(new MemoryStream());
        features.Set<IHttpResponseBodyFeature>(content);
        added.Add(new WeakReference(content));
        Type plugins = AssemblyBuilder.DefineDynamicAssembly(new AssemblyName("Plugin"), AssemblyBuilderAccess.RunAndCollect).DefineDynamicModule("Plugin").DefineType("Feature").CreateType();
        features[plugins] = new object();
        added.Add(new WeakReference(plugins));
        return added;
    }

    /// <summary>A feature that is a struct is found where there is one; where there is none, that is an exception and not a zero, in the framework's words.</summary>
    [Fact]
    public void AStructThatIsMissingIsNoZero()
    {
        var context = new RequestContext<object>(new Dispatcher<object>(new Nothing(), new HttpAsmServerOptions { ExecutionModel = HttpAsmExecutionModel.Inlined }, NullLogger.Instance));
        IFeatureCollection ours = new AppHttpContext<object>(context), framework = new FeatureCollection();
        foreach (IFeatureCollection each in new[] { ours, framework })
        {
            Assert.Null(each.Get<int?>());
            each.Set(5);
            Assert.Equal(5, each.Get<int>());
        }
        Assert.Equal(Assert.Throws<InvalidOperationException>(() => framework.Get<long>()).Message, Assert.Throws<InvalidOperationException>(() => ours.Get<long>()).Message);
        Assert.Throws<ArgumentNullException>(() => ours[null!]);
        Assert.Throws<ArgumentNullException>(() => ours[null!] = "text");
        // (One of the three that the server goes by itself cannot be replaced by something that is none.)
        Assert.Throws<InvalidCastException>(() => ours[typeof(IHttpRequestFeature)] = "text");
        Assert.IsType<AppHttpRequest<object>>(ours.Get<IHttpRequestFeature>());
    }

    /// <summary>A lane counts every request that began on it until it ended, on its own thread or on others.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task ALaneCountsWhatIsNotOver()
    {
        const int Requests = 40_000;
        var dispatcher = new Dispatcher<object>(new Nothing(), new HttpAsmServerOptions { ExecutionModel = HttpAsmExecutionModel.Inlined }, NullLogger.Instance);
        Lane lane = null!;
        long least = long.MaxValue;
        var elsewhere = new SemaphoreSlim(0);
        Task[] others = [];
        var thread = new Thread(() =>
        {
            lane = Lane.Open(dispatcher, onWorker: false);
            Assert.Same(lane, Lane.Here);
            others = [.. Enumerable.Range(0, 4).Select(_ => Task.Run(async () =>
            {
                Assert.Null(Lane.Here);
                for (int i = 0; i < Requests / 8; i++)
                {
                    await elsewhere.WaitAsync();
                    lane.EndElsewhere();
                }
            }))];
            for (int i = 0; i < Requests; i++)
            {
                lane.Begin();
                least = Math.Min(least, lane.InFlight);
                if ((i & 1) == 0)
                    lane.EndHere();
                else
                    elsewhere.Release();
            }
        });
        thread.Start();
        thread.Join();
        await Task.WhenAll(others);
        Assert.InRange(least, 1, 1);                // (the one that had just begun was always counted)
        Assert.Equal(0, lane.InFlight);
    }

    /// <summary>
    /// A context whose request ends where it began stays with that thread for its next request, unless one is there already. One
    /// that ends on another thread, behind an await, goes to the pool: what is a lane's is its own thread's alone. Each is
    /// counted out.
    /// </summary>
    [Fact]
    public void AContextStaysWithItsOwnThreadAlone()
    {
        var dispatcher = new Dispatcher<object>(new Nothing(), new HttpAsmServerOptions { ExecutionModel = HttpAsmExecutionModel.Inlined }, NullLogger.Instance);
        OnAThreadOfItsOwn(() =>
        {
            Lane lane = Lane.Open(dispatcher, onWorker: false);
            for (int i = 0; i < 3; i++)
                lane.Begin();
            OnAThreadOfItsOwn(() => dispatcher.Release(new RequestContext<object>(dispatcher), lane));
            Assert.Null(lane.Spare);
            Assert.Equal(2, lane.InFlight);
            var stays = new RequestContext<object>(dispatcher);
            dispatcher.Release(stays, lane);
            Assert.Same(stays, lane.Spare);
            dispatcher.Release(new RequestContext<object>(dispatcher), lane);
            Assert.Same(stays, lane.Spare);
            Assert.Equal(0, lane.InFlight);
        });
    }

    /// <summary>Runs something on a new thread, which has no lane, and waits for it.</summary>
    /// <param name="what">What to run.</param>
    /// <exception cref="Exception">Whatever it throws.</exception>
    private static void OnAThreadOfItsOwn(Action what)
    {
        System.Runtime.ExceptionServices.ExceptionDispatchInfo? failed = null;
        var thread = new Thread(() =>
        {
            try
            {
                what();
            }
            catch (Exception e)                     // (thrown there it would end the process)
            {
                failed = System.Runtime.ExceptionServices.ExceptionDispatchInfo.Capture(e);
            }
        });
        thread.Start();
        thread.Join();
        failed?.Throw();
    }

    // ---- helpers -----------------------------------------------------------------------------------------

    /// <summary>What the last call of <see cref="Told"/> was given to choose by, so that the second collection is asked the
    /// same.</summary>
    [ThreadStatic]
    private static int s_last;

    /// <summary>One operation on a collection of headers, and what it said: its result, or the exception's type and words, and
    /// for a change what the name has behind it.</summary>
    /// <param name="headers">The collection.</param>
    /// <param name="what">Which operation: 0 to 3 ask for a name; from 4 on they need all of a request's.</param>
    /// <param name="choice">What name and value it takes.</param>
    /// <param name="readOnly">Whether changes are refused: then a removal that would change nothing is still one.</param>
    /// <param name="answers">Whether they are an answer's: now and then something comes that nobody could send, and the framework's collection,
    /// which takes everything, is not asked then: Kestrel's words are the answer.</param>
    /// <returns>What it said.</returns>
    private static string Told(IHeaderDictionary headers, int what, int choice, bool readOnly, bool answers = false)
    {
        s_last = choice;
        var random = new Random(choice);
        string key = Pick(random, answers && random.Next(12) == 0 ? s_badNames : s_names), value = Pick(random, answers && random.Next(12) == 0 ? s_badValues : s_values);
        StringValues several = random.Next(5) switch { 0 => default, 1 => new StringValues([value, "second"]), _ => value };
        var pair = new KeyValuePair<string, StringValues>(key, several);
        if (answers && headers is HeaderDictionary { IsReadOnly: false })
        {
            string? refusal = what switch
            {
                4 when several.Count != 0 => Refusal(key, several),
                5 when key.Length != 0 && Appended(key, headers[key], several) is { Count: > 0 } all => Refusal(key, all),
                7 => Refusal("Content-Type", value),
                10 or 11 => Refusal(key, several),
                _ => null,
            };
            if (refusal is not null)
                return $"{nameof(InvalidOperationException)}: {refusal}";
        }
        try
        {
            switch (what)
            {
                case 0: return Said(headers[key]);
                case 1: return headers.TryGetValue(key, out StringValues found) + Said(found);
                case 2: return headers.ContainsKey(key).ToString();
                case 3: return $"{headers.ContentLength} {Said(headers.Host)} {Said(headers.Accept)} {Said(headers.ContentType)}";
                case 4: headers[key] = several; return Said(headers[key]);
                case 5: headers.Append(key, several); return Said(headers[key]);
                case 6: headers.ContentLength = random.Next(4) switch { 0 => null, 1 => 0, 2 => -5, _ => 77 }; return Said(headers.ContentLength);
                case 7: headers.ContentType = value; return Said(headers.ContentType);
                case 8: return headers.Count.ToString();
                case 9: return headers.Remove(key) + Said(headers[key]);
#pragma warning disable ASP0019 // (Add is what is asked: it throws for a name that is there, and both must.)
                case 10: headers.Add(key, several); return Said(headers[key]);
#pragma warning restore ASP0019
                case 11: headers.Add(pair); return Said(headers[key]);
                case 12: return headers.Remove(pair) + Said(headers[key]);
                case 13: return headers.Contains(pair).ToString();
                case 14: return Said(((IDictionary<string, StringValues>)headers)[key]);
                case 15: return string.Join(";", headers.Select(each => $"{each.Key}={Said(each.Value)}").Order(StringComparer.Ordinal));
                case 16:
                    var pairs = new KeyValuePair<string, StringValues>[headers.Count + 1];
                    headers.CopyTo(pairs, 1);
                    return string.Join(";", pairs.Select(each => $"{each.Key}={Said(each.Value)}").Order(StringComparer.Ordinal)) + headers.Keys.Count + headers.Values.Count;
                default: headers.Clear(); return headers.Count.ToString() + readOnly;
            }
        }
        catch (KeyNotFoundException e)
        {
            return e.GetType().Name;                // (the framework has two sentences for it, by whether anything was ever set)
        }
        catch (Exception e)
        {
            return $"{e.GetType().Name}: {e.Message}";
        }
    }

    /// <summary>What a name has once Append gave it more: the framework's own business, for onto nothing it takes no empty value.</summary>
    /// <param name="key">The name.</param>
    /// <param name="before">Its values before.</param>
    /// <param name="more">What is appended.</param>
    /// <returns>Its values.</returns>
    private static StringValues Appended(string key, StringValues before, StringValues more)
    {
        var alone = new HeaderDictionary { [key] = before };
        alone.Append(key, more);
        return alone[key];
    }

    /// <summary>What Kestrel says to an app that sets a header which nobody could send. Looked for letter by letter here, by the grammar (RFC
    /// 9110 5.6.2, 5.5 and 8.6).</summary>
    /// <param name="key">The name.</param>
    /// <param name="values">The values.</param>
    /// <returns>Its words, or null: the header is in order.</returns>
    private static string? Refusal(string key, StringValues values)
    {
        if (key.Length == 0)
            return "Header name cannot be a null or empty string.";
        IEnumerable<char> bad = key.Where(letter => !char.IsAsciiLetterOrDigit(letter) && !"!#$%&'*+-.^_`|~".Contains(letter))
            .Concat(values.SelectMany(value => (value ?? "").Where(letter => letter != '\t' && letter is < ' ' or > '~')));
        foreach (char letter in bad)
            return $"Invalid non-ASCII or control character in header: 0x{(int)letter:X4}";
        bool number = values.Count == 1 && !string.IsNullOrEmpty(values[0]) && values[0]!.All(char.IsAsciiDigit) && long.TryParse(values[0], out _);
        return key.Equals("Content-Length", StringComparison.OrdinalIgnoreCase) && !number ? $"Invalid Content-Length: \"{values}\". Value must be a positive integral number." : null;
    }

    /// <summary>Values as text: how many, and each.</summary>
    /// <param name="values">The values.</param>
    /// <returns>The text.</returns>
    private static string Said(StringValues values) => $"[{values.Count}: {string.Join("|", values.ToArray().Select(value => value ?? "(null)"))}]";

    /// <summary>A length as text.</summary>
    /// <param name="length">The length.</param>
    /// <returns>The text.</returns>
    private static string Said(long? length) => length?.ToString() ?? "none";

    /// <summary>One of some things.</summary>
    /// <typeparam name="T">What they are.</typeparam>
    /// <param name="random">Chooses.</param>
    /// <param name="from">The things.</param>
    /// <returns>The one.</returns>
    private static T Pick<T>(Random random, T[] from) => from[random.Next(from.Length)];

    /// <summary>A name in other letters now and then.</summary>
    /// <param name="random">Chooses.</param>
    /// <param name="name">The name.</param>
    /// <returns>The name.</returns>
    private static string Cased(Random random, string name) => random.Next(3) switch { 0 => name.ToLowerInvariant(), 1 => name.ToUpperInvariant(), _ => name };

    /// <summary>The rules of an app that has changed no option.</summary>
    private static readonly RequestRules s_rules = new(new KestrelServerOptions());

    /// <summary>
    /// Has the headers take over a request as the worker hands one over - records and octets in memory that is not .NET's, a
    /// value of no octets without an address, Host with its id - and overwrites and frees that memory at once.
    /// </summary>
    /// <param name="headers">The headers.</param>
    /// <param name="lines">The field lines.</param>
    /// <param name="authority">What the request names as its authority, or null.</param>
    /// <param name="rules">What an app's options say; null: what they say by themselves.</param>
    private static unsafe void Load(RequestHeaders headers, List<(string Name, string Value)> lines, string? authority, RequestRules? rules = null)
    {
        int octets = lines.Sum(line => line.Name.Length + Encoding.UTF8.GetByteCount(line.Value)) + Encoding.UTF8.GetByteCount(authority ?? "");
        int size = lines.Count * sizeof(HttpAsmField) + octets + 1;
        byte* memory = (byte*)NativeMemory.Alloc((nuint)size);
        var fields = (HttpAsmField*)memory;
        byte* text = memory + lines.Count * sizeof(HttpAsmField);
        byte* Put(string value, out uint length)
        {
            length = (uint)Encoding.UTF8.GetByteCount(value);
            if (length == 0)
                return null;
            byte* at = text;
            text += Encoding.UTF8.GetBytes(value, new Span<byte>(text, (int)length));
            return at;
        }
        for (int i = 0; i < lines.Count; i++)
        {
            (string name, string value) = lines[i];
            fields[i] = new HttpAsmField
            {
                Name = Put(name, out uint nameLength),
                NameLength = nameLength,
                Value = Put(value, out uint valueLength),
                ValueLength = valueLength,
                Id = name.Equals("Host", StringComparison.OrdinalIgnoreCase) ? KestrelNative.FieldHost : (ushort)0,
            };
        }
        var request = new HttpAsmRequest { Fields = fields, FieldCount = (uint)lines.Count };
        if (authority is not null)
        {
            request.Authority = Put(authority, out uint authorityLength);
            request.AuthorityLength = authorityLength;
        }
        Assert.Equal(RequestFault.None, headers.Load(&request, rules ?? s_rules));
        new Span<byte>(memory, size).Fill(0xEE);
        NativeMemory.Free(memory);
    }

    /// <summary>An app that nobody runs, for a dispatcher of nothing.</summary>
    private sealed class Nothing : IHttpApplication<object>
    {
        /// <summary>Never called.</summary>
        /// <param name="contextFeatures">Unused.</param>
        /// <returns>Nothing.</returns>
        /// <exception cref="NotSupportedException">Always.</exception>
        public object CreateContext(IFeatureCollection contextFeatures) => throw new NotSupportedException();

        /// <summary>Never called.</summary>
        /// <param name="context">Unused.</param>
        /// <param name="exception">Unused.</param>
        /// <exception cref="NotSupportedException">Always.</exception>
        public void DisposeContext(object context, Exception? exception) => throw new NotSupportedException();

        /// <summary>Never called.</summary>
        /// <param name="context">Unused.</param>
        /// <returns>Nothing.</returns>
        /// <exception cref="NotSupportedException">Always.</exception>
        public Task ProcessRequestAsync(object context) => throw new NotSupportedException();
    }
}
