using System.Globalization;
using System.IO.Compression;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) Coded contents for the handler's tests, each made by an encoder that is not the library's - .NET's gzip, ZLIB, DEFLATE and Brotli streams, libzstd -, and the HTTP/1.1 answers
/// that carry them.
/// </summary>
internal static class CodedContent
{
    /// <summary>What a test of every coding goes through: the four names, gzip's other one, and deflate as the servers send it that mean raw DEFLATE by the name.</summary>
    internal static readonly string[] Every = ["gzip", "x-gzip", "deflate", "raw deflate", "br", "zstd"];

    /// <summary>The name an answer gives its coding.</summary>
    /// <param name="coding">One of <see cref="Every"/>.</param>
    /// <returns>The name: "deflate" for both kinds of it.</returns>
    internal static string Name(string coding) => coding == "raw deflate" ? "deflate" : coding;

    /// <summary>A content coded whole.</summary>
    /// <param name="coding">One of <see cref="Every"/>.</param>
    /// <param name="content">The content.</param>
    /// <returns>The coded octets.</returns>
    /// <exception cref="ArgumentException">No such coding.</exception>
    internal static byte[] Code(string coding, byte[] content)
    {
        if (coding == "zstd")
        {
            // (a window of 8 MiB at the most, as HTTP allows: RFC 9659 3. The checksum makes a wrong octet a failure of its own.)
            return SystemZstd.Compress(content, level: 3, windowLog: 21, checksum: true, contentSize: content.Length <= 1 << 21, longDistance: false);
        }

        var coded = new MemoryStream();
        using (Stream encoder = Encoder(coding, coded))
        {
            encoder.Write(content);
        }

        return coded.ToArray();
    }

    /// <summary>One content in pieces, flushed after each: whoever has the coded pieces up to one can decode the content's up to it.</summary>
    /// <param name="coding">One of <see cref="Every"/>; "zstd" makes a frame of each piece.</param>
    /// <param name="pieces">The content's pieces.</param>
    /// <returns>As many coded pieces; the last ends the coded stream.</returns>
    /// <exception cref="ArgumentException">No such coding.</exception>
    internal static byte[][] Flushed(string coding, params byte[][] pieces)
    {
        if (coding == "zstd")
        {
            return [.. pieces.Select(piece => Code(coding, piece))];
        }

        var coded = new MemoryStream();
        var made = new List<byte[]>();
        using (Stream encoder = Encoder(coding, coded))
        {
            foreach (byte[] piece in pieces)
            {
                encoder.Write(piece);
                encoder.Flush();
                made.Add(Taken(coded));
            }
        }

        made[^1] = [.. made[^1], .. Taken(coded)];
        return [.. made];
    }

    /// <summary>What an encoder has written, taken out of the stream.</summary>
    /// <param name="coded">The stream; empty afterwards.</param>
    /// <returns>The octets.</returns>
    private static byte[] Taken(MemoryStream coded)
    {
        byte[] octets = coded.ToArray();
        coded.SetLength(0);
        return octets;
    }

    /// <summary>.NET's encoder of a coding.</summary>
    /// <param name="coding">One of <see cref="Every"/> but "zstd".</param>
    /// <param name="coded">Where it writes.</param>
    /// <returns>The encoder; its disposal ends the coded stream.</returns>
    /// <exception cref="ArgumentException">No such coding.</exception>
    private static Stream Encoder(string coding, Stream coded) => coding switch
    {
        "gzip" or "x-gzip" => new GZipStream(coded, CompressionLevel.Optimal, leaveOpen: true),
        "deflate" => new ZLibStream(coded, CompressionLevel.Optimal, leaveOpen: true),
        "raw deflate" => new DeflateStream(coded, CompressionLevel.Optimal, leaveOpen: true),
        "br" => new BrotliStream(coded, CompressionLevel.Optimal, leaveOpen: true),
        _ => throw new ArgumentException($"no encoder for {coding}", nameof(coding)),
    };

    /// <summary>A text like an API's answer: lines of JSON, most of each like the ones before it.</summary>
    /// <param name="length">Its octets.</param>
    /// <param name="seed">Different texts for different seeds.</param>
    /// <returns>The octets, all of them printable or line ends.</returns>
    internal static byte[] Text(int length, int seed = 1)
    {
        var random = new Random(seed);
        var text = new StringBuilder(length + 100);
        while (text.Length < length)
        {
            text.Append(CultureInfo.InvariantCulture, $"{{\"id\":{random.Next(1_000_000)},\"name\":\"{(char)('a' + random.Next(26))}{random.Next(1000):x}\",\"price\":{random.NextDouble():F4},\"tags\":[\"new\",\"sale\"]}}\n");
        }

        return Encoding.ASCII.GetBytes(text.ToString(0, length));
    }

    /// <summary>An answer that carries a body.</summary>
    /// <param name="body">The body as it is sent.</param>
    /// <param name="fields">Its field lines but the framing's, each "Name: value", joined by CRLF; empty for none.</param>
    /// <param name="framing">"length": Content-Length; "chunked": in chunks of 1,000 octets; "close": the connection's end is the body's.</param>
    /// <param name="status">The status line behind the version.</param>
    /// <returns>The reply.</returns>
    /// <exception cref="ArgumentException">No such framing.</exception>
    internal static UpstreamReply Answer(byte[] body, string fields, string framing = "length", string status = "200 OK")
    {
        string more = fields.Length > 0 ? fields + "\r\n" : "";
        return framing switch
        {
            "length" => new UpstreamReply([.. Latin($"HTTP/1.1 {status}\r\nContent-Length: {body.Length}\r\n{more}\r\n"), .. body]),
            "chunked" => new UpstreamReply([.. Latin($"HTTP/1.1 {status}\r\nTransfer-Encoding: chunked\r\n{more}\r\n"), .. Chunked(body), .. "0\r\n\r\n"u8]),
            "close" => new UpstreamReply([.. Latin($"HTTP/1.1 {status}\r\nConnection: close\r\n{more}\r\n"), .. body], Close: true),
            _ => throw new ArgumentException($"no framing {framing}", nameof(framing)),
        };
    }

    /// <summary>A body as chunks, without the last one, which ends it.</summary>
    /// <param name="body">The body.</param>
    /// <param name="size">The octets of each chunk but the last.</param>
    /// <returns>The chunks.</returns>
    internal static byte[] Chunked(byte[] body, int size = 1000) =>
        [.. body.Chunk(size).SelectMany(chunk => (byte[])[.. Latin($"{chunk.Length:x}\r\n"), .. chunk, .. "\r\n"u8])];

    /// <summary>A text's octets.</summary>
    /// <param name="text">Latin-1 text.</param>
    /// <returns>The octets.</returns>
    internal static byte[] Latin(string text) => Encoding.Latin1.GetBytes(text);
}
