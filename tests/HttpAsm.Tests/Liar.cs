using System.Buffers.Binary;
using System.Globalization;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) What a number makes a hostile server or proxy say: statuses that nobody gives, lengths that are none, fields by the dozen, contents in codings they are not in, frames where none belong. Whoever speaks to it is asked what
/// nobody thought of asking. Most of what it says is nearly right, for what is altogether wrong ends at a client's first look at it.
/// </summary>
/// <param name="seed">The number: the same one says the same for as long as nobody changes the lists below.</param>
/// <remarks>It names no host that would have to be looked up: a lookup that finds nothing takes seconds, a test asks some hundreds of these answers, and nobody's name server is to hear of them.</remarks>
internal sealed class Liar(int seed)
{
    /// <summary>What a server may say of its content's length, most of it none.</summary>
    private static readonly string[] s_lengths =
    [
        "0", "1", "7", "+7", "-1", "7, 7", "7, 8", "0x7", "007", "7 7", "7;a", "", " ", "\t7", "1e3", "2147483647", "2147483648", "4294967296", "9223372036854775807", "9223372036854775808", "18446744073709551615",
        "18446744073709551616", "99999999999999999999999999999999999999",
    ];

    /// <summary>What it may say of its transfer codings.</summary>
    private static readonly string[] s_transfers = ["chunked", "Chunked", "gzip, chunked", "chunked, chunked", "chunked, identity", "identity", "chunked;q=1", " chunked", "\"chunked\"", "", ",", "xchunked"];

    /// <summary>What it may say of its content's codings.</summary>
    private static readonly string[] s_codings = ["gzip", "deflate", "br", "zstd", "x-gzip", "gzip, br", "gzip, gzip, gzip, gzip, gzip", "identity", "GZip", "gzip;q=1", ",", "", "gzip,,br", "a", "gzip, a"];

    /// <summary>Statuses, known and unknown ones, and some that are none.</summary>
    private static readonly string[] s_statuses =
    [
        "200", "200", "200", "200", "200", "201", "204", "205", "206", "226", "300", "301", "302", "303", "304", "305", "307", "308", "400", "401", "401", "403", "404", "407", "408", "417", "421", "425", "426", "431", "451", "500", "502", "503",
        "511", "599", "600", "999", "100", "101", "102", "103", "199", "099", "000", "1000", "20", "2000", "2x0", "+20", "-20", "", " 200",
    ];

    /// <summary>What stands behind a status.</summary>
    private static readonly string[] s_reasons = [" OK", "", " ", " \t ", " \xE9t\xE9", " \x7F", " a\rb", " a\0b", " %0d%0a", "  two", "OK", " <b>"];

    /// <summary>What stands before it.</summary>
    private static readonly string[] s_versions = ["HTTP/1.1 ", "HTTP/1.0 ", "HTTP/1.2 ", "HTTP/2.0 ", "HTTP/0.9 ", "HTTP/3 ", "http/1.1 ", "HTTP/1.1", "HTTP/1.1  ", "HTTP/01.1 ", " HTTP/1.1 ", "ICY ", "\r\nHTTP/1.1 ", "\nHTTP/1.1 ", "HTTPS/1.1 ", "HTTP/1.10 "];

    /// <summary>Ends of a line, nearly all of them right.</summary>
    private static readonly string[] s_ends = [.. Enumerable.Repeat("\r\n", 30), "\n", "\r", "\r\n ", "\r\n\t", "\r\r\n", "\n\r", " \r\n"];

    /// <summary>Where a redirect may lead: here, or nowhere. (Port 1 of this machine is closed.)</summary>
    private static readonly string[] s_locations =
    [
        "/ok/there", "/ok/there#x", "ok/there", "?", "#", "", "//", "///", "////", "/\\", "\\\\", "http:", "http:/", "http://", "http://[", "http://[::1", "http://[]/", "http://[::1%25lo]/", "http://user:word@127.0.0.1:1/", "http://127.0.0.1:1/",
        "https://127.0.0.1:1/", "HTTPS://127.0.0.1:1", "ftp://127.0.0.1/", "javascript:alert(1)", "file:///etc/passwd", "data:,x", "unix:/x", "http://a\xEF\xBC\x8Fb/", "http://\xE2\x84\x80/", "http://a%EF%BC%8Fb/", "http://%C2%AD/", "http://%E2%80%8B/",
        "%", "%zz", "/%", "/%0d%0aX:y", "/\xFF\xFE", "/\xC3\xA9", "http://127.0.0.1:99999/", "http://127.0.0.1:0/", "http://127.0.0.1:1x/", "http://127.0.0.1:-1/", "..", "/../../..", "/.//..//x", "/%2e%2e/%2E./", "/%00", "/\x7F", "/ ", "/a b", "/\t", "/<>\"{}|\\^`",
        "http://127.0.0.1:1\\@x/", "http://127.0.0.1:1#@x/", "http://127.0.0.1:1?@x/", "http://1.2.3.4:1x/",
    ];

    /// <summary>What a cookie may be given with.</summary>
    private static readonly string[] s_attributes =
    [
        "Path=/", "Path=/ok", "Path=", "Path=x", "Path=/\0", "Domain=127.0.0.1", "Domain=.1", "Domain=0.0.1", "Domain=", "Domain=.", "Domain=localhost", "Domain=\"127.0.0.1\"", "Max-Age=0", "Max-Age=-1", "Max-Age=99999999999999999999", "Max-Age=9223372036854775807",
        "Max-Age=x", "Expires=Thu, 01 Jan 1970 00:00:00 GMT", "Expires=Wed, 31 Dec 9999 23:59:59 GMT", "Expires=0", "Expires=99999999999", "Expires=Sun, 06 Nov 94 08:49:37 GMT", "Expires=1 1 1 1 1 1:1:1", "Secure", "HttpOnly", "SameSite=None", "SameSite=", "=", "", " ", "\t", "a=b",
        "Partitioned", "Path=/; Path=/ok", "Version=1", "Port=\"80\"",
    ];

    /// <summary>What it may ask for.</summary>
    private static readonly string[] s_challenges =
    [
        "Basic realm=\"a\"", "Basic", "basic realm=a", "Basic realm=\"a", "Basic realm=\"\\\"", "Basic charset=\"UTF-8\", realm=\"\xE9\"", "Digest realm=\"a\", nonce=\"b\"", "Digest realm=\"a\", nonce=\"b\", qop=\"auth\"", "Digest realm=\"a\", nonce=\"b\", qop=\"auth-int\", algorithm=SHA-256",
        "Digest realm=\"a\\\"b\\\\\", nonce=\"c\\\"\", qop=auth, opaque=\"\\\"\"", "Digest realm=\"a\", nonce=\"\"", "Digest nonce=\"b\"", "Digest realm=\"a\", nonce=\"b\", algorithm=MD4", "Digest realm=\"a\", nonce=\"b\", stale=true", "Digest realm=\"a\", nonce=\"b\", qop=\"auth\", nonce=\"c\"",
        "Digest realm=\"a\r\n b\", nonce=\"b\"", "Digest realm=a b, nonce=b", "Digest", "Digest =", "Digest realm=\"a\", nonce=\"b\", algorithm=MD5-sess, qop=\"auth,auth-int,x\"", "Basic realm=\"a\", Digest realm=\"b\", nonce=\"c\"", "Digest realm=\"b\", nonce=\"c\", Basic realm=\"a\"", ",,,", "", "=", "\"",
        "a", "Bearer", "NTLM TlRMTVNTUAACAAAAAAAAADgAAAABAoECASNFZ4mrze8AAAAAAAAAADgAAAA4AAAA", "Negotiate oRQwEqADCgEBoQsGCSqGSIL3EgECAg==",
    ];

    /// <summary>More fields that mean something to somebody.</summary>
    private static readonly (string Name, string Value)[] s_fields =
    [
        ("Connection", "close"), ("Connection", "keep-alive"), ("Connection", "upgrade"), ("Connection", "a, b, , close"), ("Connection", ","), ("Keep-Alive", "timeout=0"), ("Keep-Alive", "timeout=99999999999999999999, max=0"), ("Keep-Alive", "timeout=-1"), ("Keep-Alive", "timeout=5, max=100"),
        ("Alt-Svc", "h3=\":443\""), ("Alt-Svc", "h3=\"[\"; ma=99999999999999999999"), ("Alt-Svc", "clear"), ("Alt-Svc", "h3=\":0\", h3=\":65536\", h3=\"\""), ("Upgrade", "h2c, websocket"), ("Trailer", "Content-Length, Set-Cookie"), ("Content-Range", "bytes 0-1/2"), ("Content-Range", "bytes 5-1/x"),
        ("Retry-After", "99999999999999999999"), ("Retry-After", "-1"), ("Date", "never"), ("Age", "-1"), ("Content-Type", "text/plain"), ("Content-Type", "multipart/x"), ("ETag", "\""), ("Content-Location", "http://["), ("Refresh", "0; url=/x"), ("Proxy-Connection", "close"), ("TE", "trailers"),
        ("Authentication-Info", "nextnonce=\"\", rspauth=\"0\""), ("Authentication-Info", "nextnonce=\"\\\"\", nc=99999999999"), ("Content-Md5", "x"), ("Vary", "*"), ("Host", "x"), ("Expect", "100-continue"), ("Cookie", "a=b"), ("Authorization", "Basic x"), ("Early-Data", "1"),
    ];

    /// <summary>Names of fields, few of them names.</summary>
    private static readonly string[] s_names = ["x", "X-Y", "", " x", "x ", "x y", "x:", ":status", ":", "\xE9", "x\0", "X\x7F", "(x)", "\"x\"", "x\tx", "transfer-encoding\0", new('n', 3000)];

    /// <summary>The number's own numbers.</summary>
    private readonly Random random = new(seed);

    /// <summary>Whether the last answer's frame was right from its first octet to its last (<see cref="Http1"/>): its connection may carry the next request, and a client that waits for more of it waits for nothing.</summary>
    internal bool IsWhole { get; private set; }

    /// <summary>Whether every frame of the last answer of HTTP/2 is as long as it says (<see cref="Http2"/>): after one that is longer no client can tell where the next answer begins, and none may be asked to.</summary>
    internal bool IsFramed { get; private set; }

    /// <summary>One of several.</summary>
    /// <typeparam name="T">What they are.</typeparam>
    /// <param name="of">Them.</param>
    /// <returns>It.</returns>
    internal T Pick<T>(IReadOnlyList<T> of) => of[random.Next(of.Count)];

    /// <summary>Whether this time something happens that happens now and then.</summary>
    /// <param name="in">Once in so many times.</param>
    /// <returns>True once in so many.</returns>
    internal bool Once(int @in) => random.Next(@in) == 0;

    /// <summary>A number below another.</summary>
    /// <param name="below">The other.</param>
    /// <returns>It.</returns>
    internal int Below(int below) => random.Next(below);

    /// <summary>An answer of HTTP/1.1, a proxy's to a CONNECT among them.</summary>
    /// <param name="statuses">What it takes its status from; null: its own list.</param>
    /// <returns>Its octets; <see cref="IsWhole"/> says whether its end can be told.</returns>
    internal byte[] Http1(string[]? statuses = null)
    {
        IsWhole = true;
        byte[] content = Content(out string? coding);
        List<string> fields = [.. Enumerable.Range(0, random.Next(6)).Select(_ => Field()).Select(field => $"{field.Name}: {field.Value}")];
        if (coding is not null)
        {
            fields.Add($"Content-Encoding: {coding}");
        }

        byte[] body = content;
        switch (random.Next(10))
        {
            case < 5:
                fields.Add($"Content-Length: {content.Length}");
                break;
            case < 8:
                fields.Add("Transfer-Encoding: chunked");
                body = Chunks(content);
                break;
            case 8:
                IsWhole = false;
                fields.Add(Once(2) ? $"Content-Length: {Pick(s_lengths)}" : $"Transfer-Encoding: {Pick(s_transfers)}");
                break;
            default:
                IsWhole = false;                                            // (to the connection's end)
                break;
        }

        string status = Pick(statuses ?? s_statuses);
        IsWhole &= !status.StartsWith('1');                                 // (an interim answer: more has to come)
        string line = Once(6) ? Pick(s_versions) + status + Pick(s_reasons) : $"HTTP/1.1 {status} OK";
        var text = new StringBuilder();
        for (int interims = Once(8) ? random.Next(1, 4) : 0; interims > 0; interims--)
        {
            text.Append(CultureInfo.InvariantCulture, $"HTTP/1.1 {Pick(["100", "102", "103", "199"])} soon\r\nLink: </a>\r\nSet-Cookie: early=1\r\n\r\n");
        }

        text.Append(line).Append("\r\n");
        foreach (string field in fields.OrderBy(_ => random.Next()))
        {
            text.Append(field).Append(Pick(s_ends));
        }

        // Where it leads is written behind what is changed at random: an address that a flipped octet makes a name of is looked up, for seconds.
        byte[] head = Changed(Encoding.Latin1.GetBytes(text.ToString()), 5);
        string location = Once(3) || status.StartsWith('3') ? $"Location: {Pick(s_locations)}\r\n" : "";
        return [.. head, .. Encoding.Latin1.GetBytes(location + "\r\n"), .. Changed(body, 8), .. Once(12) ? Behind() : []];
    }

    /// <summary>What a SOCKS server says, whatever it was asked.</summary>
    /// <param name="version">The version it is spoken to in, 4 or 5.</param>
    /// <returns>What it says first, and what it says to each message after that.</returns>
    internal byte[][] Socks(int version)
    {
        var said = new List<byte[]>();
        if (version == 5)
        {
            said.Add(Changed([5, Pick(new byte[] { 0, 0, 0, 1, 2, 2, 0xFF, 3 })], 4));
            said.Add(Changed([Pick(new byte[] { 1, 1, 5, 0 }), Pick(new byte[] { 0, 0, 1, 0xFF })], 4));
            byte kind = Pick(new byte[] { 1, 1, 3, 4, 0, 2, 0xFF });
            byte[] bound = kind switch { 1 => new byte[4], 4 => new byte[16], 3 => [(byte)random.Next(256), .. Noise(random.Next(256))], _ => Noise(random.Next(20)) };
            said.Add(Changed([Pick(new byte[] { 5, 5, 5, 5, 4, 0 }), Pick(new byte[] { 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0xFF }), Pick(new byte[] { 0, 0, 0, 1 }), kind, .. bound, .. Noise(2)], 4));
        }
        else
        {
            said.Add(Changed([Pick(new byte[] { 0, 0, 0, 0, 4, 5 }), Pick(new byte[] { 90, 90, 90, 91, 92, 93, 0, 94, 0xFF }), .. Noise(6)], 4));
        }

        if (Once(3))
        {
            said[^1] = [.. said[^1], .. Http1()];                           // (an answer before anybody asked the server behind it)
        }

        return [.. said];
    }

    /// <summary>What an HTTP/2 server sends for a request, frame after frame.</summary>
    /// <param name="stream">The request's stream.</param>
    /// <returns>The octets.</returns>
    internal byte[] Http2(int stream)
    {
        (IsWhole, IsFramed) = (true, true);
        var octets = new List<byte>();
        byte[] content = Content(out string? coding);
        List<(string Name, string Value)> head = Head(coding, content.Length);
        bool leads = Leads(head);
        Strays(octets, stream);
        bool ends = content.Length == 0;
        byte[] block = Once(12) ? Noise(random.Next(200)) : leads ? Hpack(head) : Changed(Hpack(head), 12);
        AddBlock(octets, stream, block, ends);
        Strays(octets, stream);
        foreach (byte[] piece in content.Chunk(random.Next(1, 4000)))
        {
            bool padded = Once(4);
            int pad = padded ? random.Next(256) : 0;
            octets.AddRange(Frame2(0, padded ? 8 : 0, stream, padded ? [(byte)pad, .. piece, .. new byte[Once(20) ? 0 : pad]] : piece));
            if (Once(8))
            {
                Strays(octets, stream);
            }
        }

        if (!ends)
        {
            if (Once(3))
            {
                AddBlock(octets, stream, Changed(Hpack(Trailers()), 8), ends: !Once(8));
            }
            else if (!Once(15))
            {
                octets.AddRange(Frame2(0, 1, stream, []));
            }
        }

        Strays(octets, stream);
        byte[] all = [.. octets], said = leads ? all : Changed(all, 25);
        IsFramed &= ReferenceEquals(said, all);
        return said;
    }

    /// <summary>Whether a head leads elsewhere. It is said as it is then: an address with an octet changed may be another host's name, which would be looked up, for seconds, by servers that are nobody's business here.</summary>
    /// <param name="head">The head.</param>
    /// <returns>True where it has a location.</returns>
    private static bool Leads(List<(string Name, string Value)> head) => head.Any(field => field.Name == "location");

    /// <summary>An honest answer of HTTP/2, written without any table: what a lie put into the client's cannot be known.</summary>
    /// <param name="stream">The request's stream.</param>
    /// <param name="text">What it says.</param>
    /// <returns>Its octets, a HEADERS frame and a DATA frame that ends the stream.</returns>
    internal static byte[] Truth2(int stream, string text)
    {
        var block = new List<byte>();
        foreach ((string name, string value) in ((string, string)[])[(":status", "200"), ("content-length", $"{text.Length}")])
        {
            block.Add(0);
            Text(block, name);
            Text(block, value);
        }

        return [.. Framed(1, 4, stream, [.. block]), .. Framed(0, 1, stream, Encoding.Latin1.GetBytes(text))];
    }

    /// <summary>What an HTTP/3 server writes on a request's stream.</summary>
    /// <returns>The octets.</returns>
    internal byte[] Http3()
    {
        IsWhole = true;
        var octets = new List<byte>();
        byte[] content = Content(out string? coding);
        Strays3(octets);
        List<(string Name, string Value)> head = Head(coding, content.Length);
        bool leads = Leads(head);
        byte[] section = Once(12) ? Noise(random.Next(200)) : leads ? Qpack(head) : Changed(Qpack(head), 12);
        octets.AddRange(Frame3(1, section));
        foreach (byte[] piece in content.Chunk(random.Next(1, 4000)))
        {
            Strays3(octets);
            octets.AddRange(Frame3(0, piece));
        }

        if (Once(3))
        {
            octets.AddRange(Frame3(1, Changed(Qpack(Trailers()), 8)));
        }

        Strays3(octets);
        return leads ? [.. octets] : Changed([.. octets], 25);
    }

    /// <summary>What it may write on its control stream, or on a new one.</summary>
    /// <returns>The octets: a frame, or several.</returns>
    internal byte[] Control3()
    {
        var octets = new List<byte>();
        for (int frames = random.Next(1, 4); frames > 0; frames--)
        {
            octets.AddRange(random.Next(7) switch
            {
                0 => Frame3(4, Noise(random.Next(20))),                     // (a second SETTINGS)
                1 => Frame3(7, Varint(4UL * (ulong)random.Next(100))),
                2 => Frame3(7, Varint((ulong)random.NextInt64(1L << 61))),
                3 => Frame3(3, Varint((ulong)random.Next(9))),
                4 => Frame3(13, Varint((ulong)random.Next(9))),
                5 => Frame3(0x21 + (0x1FUL * (ulong)random.Next(99)), Noise(random.Next(99))),
                _ => Frame3((ulong)random.Next(20), Noise(random.Next(20))),
            });
        }

        return [.. octets];
    }

    /// <summary>Octets as they were, or with a few of them changed, lost, doubled, or cut off.</summary>
    /// <param name="octets">Them.</param>
    /// <param name="in">Once in so many times.</param>
    /// <returns>The octets.</returns>
    private byte[] Changed(byte[] octets, int @in)
    {
        if (octets.Length == 0 || !Once(@in))
        {
            return octets;
        }

        IsWhole = false;
        List<byte> changed = [.. octets];
        for (int times = random.Next(1, 4); times > 0 && changed.Count > 0; times--)
        {
            int at = random.Next(changed.Count);
            switch (random.Next(6))
            {
                case 0:
                    changed[at] ^= (byte)(1 << random.Next(8));
                    break;
                case 1:
                    changed[at] = (byte)random.Next(256);
                    break;
                case 2:
                    changed.RemoveAt(at);
                    break;
                case 3:
                    changed.Insert(at, Pick("\r\n\0 \t:,;=\"\x7F\xFF"u8.ToArray()));
                    break;
                case 4:
                    changed.InsertRange(at, changed.GetRange(at, Math.Min(random.Next(1, 40), changed.Count - at)));
                    break;
                default:
                    changed.RemoveRange(at, changed.Count - at);
                    break;
            }
        }

        return [.. changed];
    }

    /// <summary>What comes behind an answer although nobody asked: another answer, or anything.</summary>
    /// <returns>It.</returns>
    private byte[] Behind()
    {
        IsWhole = false;
        return Once(2) ? "HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\npoisoned"u8.ToArray() : Noise(random.Next(1, 50));
    }

    /// <summary>Any octets.</summary>
    /// <param name="count">How many.</param>
    /// <returns>Them.</returns>
    private byte[] Noise(int count)
    {
        byte[] octets = new byte[count];
        random.NextBytes(octets);
        return octets;
    }

    /// <summary>A content, perhaps in a coding, perhaps in another one than it says, perhaps broken.</summary>
    /// <param name="coding">What its Content-Encoding says; null: it has none.</param>
    /// <returns>Its octets.</returns>
    private byte[] Content(out string? coding)
    {
        coding = null;
        byte[] text = CodedContent.Text(Pick([0, 0, 1, 7, 7, 300, 3000, 20_000]), random.Next());
        if (!Once(3))
        {
            return text;
        }

        coding = Pick(s_codings);
        return coding is "gzip" or "deflate" or "br" or "zstd" or "x-gzip" && !Once(6) ? Changed(CodedContent.Code(coding, text), 3) : text;
    }

    /// <summary>A content as chunks, with whatever else chunks may have.</summary>
    /// <param name="content">The content.</param>
    /// <returns>Its octets, to the end of its trailers.</returns>
    private byte[] Chunks(byte[] content)
    {
        var octets = new List<byte>();
        foreach (byte[] chunk in content.Chunk(random.Next(1, 5000)))
        {
            string extension = Once(6) ? Pick([";a", ";a=b", "; a=\"b\\\"\"", " ", ";", ";" + new string('e', 500)]) : "";
            octets.AddRange(CodedContent.Latin($"{(Once(6) ? "000" : "")}{chunk.Length:x}{extension}\r\n"));
            octets.AddRange(chunk);
            octets.AddRange("\r\n"u8);
        }

        octets.AddRange("0\r\n"u8);
        if (Once(4))
        {
            foreach ((string name, string value) in Trailers())
            {
                octets.AddRange(CodedContent.Latin($"{name}: {value}\r\n"));
            }
        }

        octets.AddRange("\r\n"u8);
        return [.. octets];
    }

    /// <summary>One field, a known one or not, with a value that may be none.</summary>
    /// <returns>It.</returns>
    private (string Name, string Value) Field() => random.Next(12) switch
    {
        0 => ("Set-Cookie", Cookie()),
        1 => ("Set-Cookie", Cookie()),
        2 => ("WWW-Authenticate", Pick(s_challenges)),
        3 => ("WWW-Authenticate", string.Join(", ", Enumerable.Range(0, random.Next(1, 5)).Select(_ => Pick(s_challenges)))),
        4 => ("Proxy-Authenticate", Pick(s_challenges)),
        5 => Once(4) ? (Pick(s_names), Encoding.Latin1.GetString(Noise(random.Next(20)))) : (Pick(s_names), "v"),
        6 => Once(6) ? ("Content-Length", Pick(s_lengths)) : ("X-Long", new string('l', random.Next(5000))),
        _ => Pick(s_fields),
    };

    /// <summary>A cookie.</summary>
    /// <returns>Its Set-Cookie value.</returns>
    private string Cookie()
    {
        string name = Pick(["a", "b", "c", "sid", "", " ", "__Host-x", "__Secure-y", "a b", "a\"", "\xE9", $"n{random.Next(300)}", Encoding.Latin1.GetString(Noise(3))]);
        string value = Pick(["1", "", "\"q\"", "a=b", "\xE9", "a b", "\x7F", "\t", "a,b", new string('v', 3000), Encoding.Latin1.GetString(Noise(random.Next(9)))]);
        return $"{name}={value}{string.Concat(Enumerable.Range(0, random.Next(4)).Select(_ => $"; {Pick(s_attributes)}"))}";
    }

    /// <summary>The head of an answer of HTTP/2 or 3.</summary>
    /// <param name="coding">Its content's coding, or null.</param>
    /// <param name="length">Its content's length.</param>
    /// <returns>Its fields in their order, :status first most of the time.</returns>
    private List<(string Name, string Value)> Head(string? coding, int length)
    {
        string status = Pick(s_statuses);
        List<(string, string)> head = [(":status", status)];
        if (Once(3) || status.StartsWith('3'))
        {
            head.Add(("location", Pick(s_locations)));
        }

        if (Once(2))
        {
            head.Add(("content-length", Once(8) ? Pick(s_lengths) : $"{length}"));
        }

        if (coding is not null)
        {
            head.Add(("content-encoding", coding));
        }

        for (int more = random.Next(6); more > 0; more--)
        {
            (string name, string value) = Field();
            if (name is "Connection" or "Keep-Alive" or "Proxy-Connection" or "Upgrade" or "Transfer-Encoding" && !Once(6))
            {
                continue;                                                   // (most often: one of these ends the look at an answer)
            }

            head.Insert(Once(12) ? random.Next(head.Count + 1) : head.Count, (Once(12) ? name : name.ToLowerInvariant(), value));
        }

        return head;
    }

    /// <summary>What may stand behind a content.</summary>
    /// <returns>Its fields.</returns>
    private List<(string Name, string Value)> Trailers() =>
        [.. Enumerable.Range(0, random.Next(5)).Select(_ => Once(8) ? (":status", "200") : Field()).Select(field => (field.Item1.ToLowerInvariant(), field.Item2))];

    /// <summary>A field block as HPACK writes it, each field by its letters: no name and no value is refused so, whatever it holds.</summary>
    /// <param name="fields">The fields.</param>
    /// <returns>The block.</returns>
    private byte[] Hpack(List<(string Name, string Value)> fields)
    {
        var block = new List<byte>();
        if (Once(8))
        {
            Integer(block, 0x20, 5, random.Next(5000));                     // (a table's new size)
        }

        foreach ((string name, string value) in fields)
        {
            if (Once(20))
            {
                Integer(block, 0x80, 7, random.Next(200));                  // (a field out of a table, or of none)
            }

            block.Add(Pick(new byte[] { 0, 0, 0x10, 0x40 }));
            Text(block, name);
            Text(block, value);
        }

        return [.. block];
    }

    /// <summary>The same as QPACK writes it, without its table.</summary>
    /// <param name="fields">The fields.</param>
    /// <returns>The section.</returns>
    private byte[] Qpack(List<(string Name, string Value)> fields)
    {
        List<byte> section = Once(20) ? [(byte)random.Next(256), (byte)random.Next(256)] : [0, 0];
        foreach ((string name, string value) in fields)
        {
            if (Once(20))
            {
                Integer(section, 0xC0, 6, random.Next(200));
            }

            byte[] octets = Encoding.Latin1.GetBytes(name);
            Integer(section, 0x20, 3, octets.Length);
            section.AddRange(octets);
            Text(section, value);
        }

        return [.. section];
    }

    /// <summary>A text as both write one: its length in seven bits and more, then its octets.</summary>
    /// <param name="to">What it is written to.</param>
    /// <param name="text">It.</param>
    private static void Text(List<byte> to, string text)
    {
        byte[] octets = Encoding.Latin1.GetBytes(text);
        Integer(to, 0, 7, octets.Length);
        to.AddRange(octets);
    }

    /// <summary>An integer as RFC 7541 5.1 writes it.</summary>
    /// <param name="to">What it is written to.</param>
    /// <param name="first">The first octet's other bits.</param>
    /// <param name="bits">How many of its bits the number has.</param>
    /// <param name="value">The number.</param>
    private static void Integer(List<byte> to, int first, int bits, int value)
    {
        int most = (1 << bits) - 1;
        if (value < most)
        {
            to.Add((byte)(first | value));
            return;
        }

        to.Add((byte)(first | most));
        for (value -= most; value >= 128; value >>= 7)
        {
            to.Add((byte)(value & 127 | 128));
        }

        to.Add((byte)value);
    }

    /// <summary>HEADERS, and CONTINUATION where the block is cut.</summary>
    /// <param name="to">Where they are put.</param>
    /// <param name="stream">The stream.</param>
    /// <param name="block">The block.</param>
    /// <param name="ends">Whether the stream ends with it.</param>
    private void AddBlock(List<byte> to, int stream, byte[] block, bool ends)
    {
        int cut = Once(5) || block.Length > 16384 ? random.Next(Math.Min(block.Length, 16384) + 1) : block.Length;
        to.AddRange(Frame2(1, (ends ? 1 : 0) | (cut == block.Length ? 4 : 0), stream, block[..cut]));
        while (cut < block.Length)
        {
            int next = Math.Min(block.Length, cut + 16384);
            to.AddRange(Frame2(9, next == block.Length ? 4 : 0, stream, block[cut..next]));
            cut = next;
        }
    }

    /// <summary>Frames of HTTP/2 that nobody asked for, now and then.</summary>
    /// <param name="to">Where they are put.</param>
    /// <param name="stream">The request's stream.</param>
    private void Strays(List<byte> to, int stream)
    {
        while (Once(6))
        {
            int other = Pick([0, stream, stream, stream + 2, 1, 2, 4, 0x7FFFFFFF]);
            to.AddRange(random.Next(14) switch
            {
                0 => Frame2(6, 0, 0, Noise(8)),
                1 => Frame2(6, Pick([0, 1]), Once(4) ? other : 0, Noise(Once(3) ? random.Next(20) : 8)),
                2 => Frame2(4, 0, 0, AnySetting()),
                3 => Frame2(4, Pick([0, 1]), 0, Noise(random.Next(14))),
                4 => Frame2(8, 0, other, Number(Pick([0u, 1u, 65535u, 0x7FFFFFFFu, 0x80000001u]))),
                5 => Frame2(3, 0, other, Number((uint)random.Next(16))),
                6 => Frame2(7, 0, 0, [.. Number((uint)Pick([0, stream, stream - 2, 0x7FFFFFFF])), .. Number((uint)random.Next(16)), .. Noise(random.Next(30))]),
                7 => Frame2(5, 4, stream, [0, 0, 0, 2, .. Hpack([(":method", "GET"), (":path", "/ok/pushed")])]),
                8 => Frame2(9, 4, other, Noise(random.Next(9))),
                9 => Frame2(0, 0, other, Noise(random.Next(99))),
                10 => Frame2(random.Next(10, 256), random.Next(256), other, Noise(random.Next(99))),
                11 => Frame2(2, 0, other, Noise(5)),
                12 => Frame2(0, 0, stream, []),
                _ => Frame2(random.Next(10), random.Next(256), other, Noise(random.Next(40))),
            });
        }
    }

    /// <summary>Frames of HTTP/3 that nobody asked for, now and then.</summary>
    /// <param name="to">Where they are put.</param>
    private void Strays3(List<byte> to)
    {
        while (Once(6))
        {
            to.AddRange(random.Next(5) switch
            {
                0 => Frame3(0x21 + (0x1FUL * (ulong)random.Next(99)), Noise(random.Next(99))),
                1 => Frame3((ulong)random.Next(20), Noise(random.Next(20))),
                2 => Frame3(0, []),
                3 => Frame3(5, [1, .. Qpack([(":method", "GET"), (":path", "/ok/pushed")])]),
                _ => [.. Varint((ulong)random.Next(3)), .. Varint((ulong)random.NextInt64(1L << 61))],          // (a length that nobody will ever send)
            });
        }
    }

    /// <summary>A frame of HTTP/2, whose length is not always its own.</summary>
    /// <param name="type">Its type.</param>
    /// <param name="flags">Its flags.</param>
    /// <param name="stream">Its stream.</param>
    /// <param name="payload">What it holds.</param>
    /// <returns>Its octets.</returns>
    private byte[] Frame2(int type, int flags, int stream, byte[] payload)
    {
        byte[] octets = Framed(type, flags, stream, payload);
        if (Once(60))
        {
            octets[1] = (byte)random.Next(256);
            IsFramed = false;
        }

        if (Once(60))
        {
            octets[5] |= 0x80;                                              // (a bit that nobody may look at)
        }

        return octets;
    }

    /// <summary>A frame of HTTP/2 as it should be.</summary>
    /// <param name="type">Its type.</param>
    /// <param name="flags">Its flags.</param>
    /// <param name="stream">Its stream.</param>
    /// <param name="payload">What it holds.</param>
    /// <returns>Its octets.</returns>
    private static byte[] Framed(int type, int flags, int stream, byte[] payload)
    {
        byte[] octets = new byte[9 + payload.Length];
        (octets[0], octets[1], octets[2], octets[3], octets[4]) = ((byte)(payload.Length >> 16), (byte)(payload.Length >> 8), (byte)payload.Length, (byte)type, (byte)flags);
        BinaryPrimitives.WriteInt32BigEndian(octets.AsSpan(5), stream);
        payload.CopyTo(octets, 9);
        return octets;
    }

    /// <summary>A setting.</summary>
    /// <param name="id">Which.</param>
    /// <param name="value">Its value.</param>
    /// <returns>Its six octets.</returns>
    private static byte[] Setting(int id, uint value) => [0, (byte)id, .. Number(value)];

    /// <summary>One of HTTP/2's settings, or of those that are none, with a value that it may not have. Only MAX_HEADER_LIST_SIZE is no small one here: a server that says it takes no fields is believed for as long as its connection lives, and nobody could ask it for
    /// the truth any more.</summary>
    /// <returns>Its octets.</returns>
    private byte[] AnySetting()
    {
        int id = random.Next(1, 9);
        uint value = Pick([0u, 1u, 100u, 16384u, 65535u, 0x7FFFFFFFu, 0x80000000u, uint.MaxValue]);
        return Setting(id, id == 6 ? Math.Max(value, 16384) : value);
    }

    /// <summary>A number of 32 bits.</summary>
    /// <param name="value">It.</param>
    /// <returns>Its four octets.</returns>
    private static byte[] Number(uint value)
    {
        byte[] octets = new byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(octets, value);
        return octets;
    }

    /// <summary>A frame of HTTP/3, whose length is not always its own.</summary>
    /// <param name="type">Its type.</param>
    /// <param name="payload">What it holds.</param>
    /// <returns>Its octets.</returns>
    private byte[] Frame3(ulong type, byte[] payload) => [.. Varint(type), .. Varint(Once(60) ? (ulong)random.Next(20_000) : (ulong)payload.Length), .. payload];

    /// <summary>A number as QUIC writes one, in the fewest octets.</summary>
    /// <param name="value">It, below 2^62.</param>
    /// <returns>Its octets.</returns>
    private static byte[] Varint(ulong value)
    {
        byte[] octets = new byte[8];
        switch (value)
        {
            case < 0x40:
                return [(byte)value];
            case < 0x4000:
                BinaryPrimitives.WriteUInt16BigEndian(octets, (ushort)(value | 0x4000));
                return octets[..2];
            case < 0x4000_0000:
                BinaryPrimitives.WriteUInt32BigEndian(octets, (uint)value | 0x8000_0000);
                return octets[..4];
            default:
                BinaryPrimitives.WriteUInt64BigEndian(octets, value | 0xC000_0000_0000_0000);
                return octets;
        }
    }
}
