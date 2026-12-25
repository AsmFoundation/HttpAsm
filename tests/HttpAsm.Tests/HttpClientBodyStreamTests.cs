using System.Globalization;
using System.IO.Compression;
using System.Net;
using System.Net.Http;
using System.Text;
using HttpAsm.Net.Http;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) The stream that a program reads an answer from, in what programs lean on beside its octets: a read into an empty buffer waits, a disposed stream says so, and what is no buffer is refused. Each beside .NET's handler, whose own
/// tests found the three (tests/dotnet-suite).
/// </summary>
public sealed class HttpClientBodyStreamTests
{
    /// <summary>The cancellation of the test itself.</summary>
    private static CancellationToken Ends => TestContext.Current.CancellationToken;

    /// <summary>Two values that a case has or has not.</summary>
    private static readonly bool[] s_both = [false, true];

    /// <summary>The cases of <see cref="WaitsWithAnEmptyBuffer"/>: each handler that streams an answer, each framing, coded or not, by either read.</summary>
    /// <returns>They.</returns>
    public static TheoryData<SideBySideHandler, string, bool, bool> Waits()
    {
        var cases = new TheoryData<SideBySideHandler, string, bool, bool>();
        foreach (SideBySideHandler which in new[] { SideBySideHandler.DotNet, SideBySideHandler.Workers })
        {
            foreach (string framing in new[] { "length", "chunked", "close" })
            {
                foreach (bool coded in s_both)
                {
                    foreach (bool sync in s_both)
                    {
                        cases.Add(which, framing, coded, sync);
                    }
                }
            }
        }

        return cases;
    }

    /// <summary>The cases of <see cref="SaysWhetherItCanBeReadAndRefusesWhatIsNoBuffer"/>: each handler, a short answer and a long one, coded or not.</summary>
    /// <returns>They.</returns>
    public static TheoryData<SideBySideHandler, int, bool> Streams()
    {
        var cases = new TheoryData<SideBySideHandler, int, bool>();
        foreach (SideBySideHandler which in Enum.GetValues<SideBySideHandler>())
        {
            foreach (int length in (int[])[12, 200_000])
            {
                foreach (bool coded in s_both)
                {
                    cases.Add(which, length, coded);
                }
            }
        }

        return cases;
    }

    /// <summary>What is read into an empty buffer.</summary>
    /// <param name="stream">Whose octets are waited for.</param>
    /// <param name="sync">By the read that blocks its thread.</param>
    /// <returns>What the read said.</returns>
    private static Task<int> Empty(Stream stream, bool sync) => sync ? Task.Run(() => stream.Read([], 0, 0), Ends) : stream.ReadAsync(Memory<byte>.Empty, Ends).AsTask();

    /// <summary>
    /// A read into an empty buffer is answered once there is something to read, or the end, and takes nothing: a proxy that carries many quiet streams waits so, with no buffer of its own for any of them, and takes one from its pool when the wait is
    /// over. Until 2026-12-25 ours was answered at once, and such a program asked again and again, or read with a buffer after all.
    /// </summary>
    /// <param name="which">Whose handler.</param>
    /// <param name="framing">How the content's end is told: "length", "chunked", or "close".</param>
    /// <param name="coded">Sent in gzip, and decoded by the handler.</param>
    /// <param name="sync">By the reads that block their thread.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Waits))]
    public async Task WaitsWithAnEmptyBuffer(SideBySideHandler which, string framing, bool coded, bool sync)
    {
        Platform.RequireLinuxX64();
        using var word = new SemaphoreSlim(0);
        byte[][] parts = coded ? Coded("first, ", "last.") : ["first, "u8.ToArray(), "last."u8.ToArray()];
        using var origin = new RawUpstream((socket, _) =>
        {
            RawUpstream.ReadHead(socket);
            string fields = $"{(coded ? "Content-Encoding: gzip\r\n" : "")}{framing switch { "length" => $"Content-Length: {parts[0].Length + parts[1].Length}\r\n", "chunked" => "Transfer-Encoding: chunked\r\n", _ => "" }}";
            byte[] Framed(byte[] part) => framing == "chunked" ? [.. Encoding.ASCII.GetBytes($"{part.Length:x}\r\n"), .. part, .. "\r\n"u8] : part;
            socket.Send(Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\n{fields}\r\n"));
            word.Wait(20_000, CancellationToken.None);
            socket.Send(Framed(parts[0]));
            word.Wait(20_000, CancellationToken.None);
            socket.Send([.. Framed(parts[1]), .. framing == "chunked" ? "0\r\n\r\n"u8 : []]);
            if (framing != "close")
            {
                RawUpstream.WaitForClose(socket);
            }
        });
        using HttpClient client = SideBySide.Client(which, settings => settings.AutomaticDecompression = DecompressionMethods.GZip);
        using HttpResponseMessage response = await client.GetAsync($"http://127.0.0.1:{origin.Port}/", HttpCompletionOption.ResponseHeadersRead, Ends);
        await using Stream stream = await response.Content.ReadAsStreamAsync(Ends);

        // (.NET's sockets may answer such a read for the event of octets that were read before it began, which a loop of a program's takes in its stride: it is asked once more then. CI, 2026-12-25.)
        async Task<Task<int>> AskAsync()
        {
            Task<int> asked = Empty(stream, sync);
            await Task.Delay(100, Ends);
            if (which == SideBySideHandler.DotNet && asked.IsCompleted)
            {
                asked = Empty(stream, sync);
                await Task.Delay(100, Ends);
            }

            return asked;
        }

        // Nothing came yet: the read waits, and says 0 once something did.
        Task<int> waits = await AskAsync();
        Assert.False(waits.IsCompleted, "nothing came, and the read was answered");
        word.Release();
        Assert.Equal(0, await waits.WaitAsync(TimeSpan.FromSeconds(20), Ends));

        // It took nothing; and while something of it is left, it does not wait.
        byte[] octets = new byte[7];
        Assert.Equal(1, await stream.ReadAsync(octets.AsMemory(0, 1), Ends));
        Assert.Equal(0, await Empty(stream, sync).WaitAsync(TimeSpan.FromSeconds(20), Ends));
        await stream.ReadExactlyAsync(octets.AsMemory(1), Ends);
        Assert.Equal("first, ", Encoding.ASCII.GetString(octets));

        // All of what came was read: it waits again.
        waits = await AskAsync();
        Assert.False(waits.IsCompleted, "everything that came was read, and the read was answered");
        word.Release();
        Assert.Equal(0, await waits.WaitAsync(TimeSpan.FromSeconds(20), Ends));
        Assert.Equal("last.", await new StreamReader(stream).ReadToEndAsync(Ends));

        // The end is an answer too, however often it is asked for.
        Assert.Equal(0, await Empty(stream, sync).WaitAsync(TimeSpan.FromSeconds(20), Ends));
        Assert.Equal(0, await Empty(stream, sync).WaitAsync(TimeSpan.FromSeconds(20), Ends));
    }

    /// <summary>A read into an empty buffer hears of a content that ends too early, as any other read does, and is ended by its token.</summary>
    /// <param name="which">Whose handler.</param>
    /// <param name="coded">Sent in gzip, and decoded by the handler.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(SideBySideHandler.DotNet, false)]
    [InlineData(SideBySideHandler.DotNet, true)]
    [InlineData(SideBySideHandler.Workers, false)]
    [InlineData(SideBySideHandler.Workers, true)]
    public async Task HearsOfTheEndWithAnEmptyBuffer(SideBySideHandler which, bool coded)
    {
        Platform.RequireLinuxX64();
        using var word = new SemaphoreSlim(0);
        using var origin = new RawUpstream((socket, number) =>
        {
            RawUpstream.ReadHead(socket);
            socket.Send(Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\n{(coded ? "Content-Encoding: gzip\r\n" : "")}Transfer-Encoding: chunked\r\n\r\n"));
            if (number == 1)
            {
                word.Wait(20_000, CancellationToken.None);                  // (then it closes, with no last chunk)
            }
            else
            {
                RawUpstream.WaitForClose(socket);
            }
        });
        using HttpClient client = SideBySide.Client(which, settings => settings.AutomaticDecompression = DecompressionMethods.GZip);
        using (HttpResponseMessage response = await client.GetAsync($"http://127.0.0.1:{origin.Port}/", HttpCompletionOption.ResponseHeadersRead, Ends))
        {
            await using Stream stream = await response.Content.ReadAsStreamAsync(Ends);
            Task<int> waits = Empty(stream, sync: false);
            word.Release();
            await Assert.ThrowsAnyAsync<IOException>(() => waits.WaitAsync(TimeSpan.FromSeconds(20), Ends));        // (an HttpIOException, as .NET's)
        }

        using (HttpResponseMessage response = await client.GetAsync($"http://127.0.0.1:{origin.Port}/", HttpCompletionOption.ResponseHeadersRead, Ends))
        {
            await using Stream stream = await response.Content.ReadAsStreamAsync(Ends);
            using var stop = new CancellationTokenSource();
            Task<int> waits = stream.ReadAsync(Memory<byte>.Empty, stop.Token).AsTask();
            Assert.False(waits.IsCompleted);
            await stop.CancelAsync();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => waits.WaitAsync(TimeSpan.FromSeconds(20), Ends));
        }
    }

    /// <summary>
    /// The stream can be read until it is disposed, and says so - what wraps a stream asks that before it takes it -, and it refuses a buffer that is none, or has no such place, with the exceptions of every .NET stream, before it reads: on each
    /// engine, whether the answer lies in memory or comes as it is read, and through the decoder.
    /// </summary>
    /// <param name="which">Whose handler.</param>
    /// <param name="length">The answer's octets: a short one is kept as a .NET MemoryStream by either of our engines, a long one is a stream of ours, the workers' or the blocking engine's.</param>
    /// <param name="coded">Sent in gzip, and decoded by the handler.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Streams))]
    public async Task SaysWhetherItCanBeReadAndRefusesWhatIsNoBuffer(SideBySideHandler which, int length, bool coded)
    {
        Platform.RequireLinuxX64();
        string all = string.Concat(Enumerable.Range(0, length / 4).Select(i => (i % 10_000).ToString("D4", CultureInfo.InvariantCulture)));
        byte[] sent = coded ? [.. Coded(all).SelectMany(part => part)] : Encoding.ASCII.GetBytes(all);
        using var origin = new RawUpstream((socket, _) =>
        {
            while (RawUpstream.TryReadHead(socket, out string _, out List<byte> _))
            {
                socket.Send([.. Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\n{(coded ? "Content-Encoding: gzip\r\n" : "")}Content-Length: {sent.Length}\r\n\r\n"), .. sent]);
            }
        });
        using HttpClient client = SideBySide.Client(which, settings => settings.AutomaticDecompression = DecompressionMethods.GZip);
        using HttpResponseMessage response = await client.GetAsync($"http://127.0.0.1:{origin.Port}/", HttpCompletionOption.ResponseHeadersRead, Ends);
        Stream stream = await response.Content.ReadAsStreamAsync(Ends);
        Assert.Equal(which == SideBySideHandler.DotNet || (length == 12 && !coded), stream.GetType().Assembly != typeof(HttpAsmHandler).Assembly);       // (ours, where it says so)
        Assert.True(stream.CanRead);
        Assert.False(stream.CanWrite);
        byte[] some = new byte[4];
        Assert.Throws<ArgumentNullException>(() => stream.Read(null!, 0, 0));
        Assert.Throws<ArgumentOutOfRangeException>(() => stream.Read(some, -1, 1));
        Assert.Throws<ArgumentOutOfRangeException>(() => stream.Read(some, 0, 5));
        Assert.Throws<ArgumentOutOfRangeException>(() => stream.Read(some, 4, 1));
        Assert.Throws<ArgumentNullException>(() => { _ = stream.ReadAsync(null!, 0, 0, Ends); });              // (the call itself throws, not its task)
        Assert.Throws<ArgumentOutOfRangeException>(() => { _ = stream.ReadAsync(some, 2, 3, Ends); });
        Assert.Throws<ArgumentNullException>(() => stream.CopyTo(null!));
        Assert.Throws<ArgumentOutOfRangeException>(() => stream.CopyTo(Stream.Null, 0));
        Assert.Throws<ArgumentNullException>(() => { _ = stream.CopyToAsync(null!, Ends); });
        Assert.Throws<ArgumentOutOfRangeException>(() => { _ = stream.CopyToAsync(Stream.Null, -1, Ends); });

        // None of them took anything, or ended the stream.
        Assert.Equal(4, await stream.ReadAtLeastAsync(some, 4, cancellationToken: Ends));
        Assert.Equal("0000", Encoding.ASCII.GetString(some));
        await stream.DisposeAsync();
        Assert.False(stream.CanRead);
        Assert.False(stream.CanSeek);
    }

    /// <summary>The cases of <see cref="ReadsNothingOnceItWasDisposed"/>: either engine of ours, a short answer and a long one, coded or not, read to its end before or not; and .NET's handler where it says the same each time.</summary>
    /// <returns>They.</returns>
    public static TheoryData<SideBySideHandler, int, bool, bool> Disposed()
    {
        var cases = new TheoryData<SideBySideHandler, int, bool, bool>();
        foreach (SideBySideHandler which in Enum.GetValues<SideBySideHandler>())
        {
            foreach (int length in (int[])[12, 200_000])
            {
                foreach (bool coded in s_both)
                {
                    foreach (bool whole in s_both)
                    {
                        if (which != SideBySideHandler.DotNet || (whole && !coded))
                        {
                            cases.Add(which, length, coded, whole);
                        }
                    }
                }
            }
        }

        return cases;
    }

    /// <summary>
    /// Whatever reads a disposed stream on hears that it was disposed, by each way there is to read one: whether the answer lay in memory or came as it was read, through the decoder too, and where its end had been read before as well.
    /// There .NET's handler says over HTTP/1.1 that the end is there; over HTTP/2 and HTTP/3 it refuses too, as .NET's own tests want it (tests/dotnet-suite), and one of ours did not.
    /// </summary>
    /// <param name="which">Whose handler.</param>
    /// <param name="length">The answer's octets (<see cref="SaysWhetherItCanBeReadAndRefusesWhatIsNoBuffer"/> says which stream each has).</param>
    /// <param name="coded">Sent in gzip, and decoded by the handler.</param>
    /// <param name="whole">Read to its end before; else the first octets alone.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Disposed))]
    public async Task ReadsNothingOnceItWasDisposed(SideBySideHandler which, int length, bool coded, bool whole)
    {
        Platform.RequireLinuxX64();
        string all = new('a', length);
        byte[] sent = coded ? [.. Coded(all).SelectMany(part => part)] : Encoding.ASCII.GetBytes(all);
        using var origin = new RawUpstream((socket, _) =>
        {
            while (RawUpstream.TryReadHead(socket, out string _, out List<byte> _))
            {
                socket.Send([.. Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\n{(coded ? "Content-Encoding: gzip\r\n" : "")}Content-Length: {sent.Length}\r\n\r\n"), .. sent]);
            }
        });
        using HttpClient client = SideBySide.Client(which, settings => settings.AutomaticDecompression = DecompressionMethods.GZip);
        using HttpResponseMessage response = await client.GetAsync($"http://127.0.0.1:{origin.Port}/", HttpCompletionOption.ResponseHeadersRead, Ends);
        Stream stream = await response.Content.ReadAsStreamAsync(Ends);
        byte[] some = new byte[4];
        if (whole)
        {
            var read = new MemoryStream();
            await stream.CopyToAsync(read, Ends);
            Assert.Equal(length, read.Length);
            Assert.Equal(0, await stream.ReadAsync(some, Ends));
        }
        else
        {
            Assert.Equal(4, await stream.ReadAtLeastAsync(some, 4, cancellationToken: Ends));
        }

        await stream.DisposeAsync();
        if (which == SideBySideHandler.DotNet)
        {
            Assert.Equal((0, 0), (stream.Read(some), await stream.ReadAsync(some, Ends)));
            return;
        }

        Assert.Throws<ObjectDisposedException>(() => stream.Read(some));
        Assert.Throws<ObjectDisposedException>(() => stream.Read(some, 0, 4));
        Assert.Throws<ObjectDisposedException>(() => stream.ReadByte());
        await Assert.ThrowsAsync<ObjectDisposedException>(async () => _ = await stream.ReadAsync(some, Ends));
        await Assert.ThrowsAsync<ObjectDisposedException>(async () => _ = await stream.ReadAsync(some, 0, 4, Ends));
        await Assert.ThrowsAsync<ObjectDisposedException>(() => stream.CopyToAsync(Stream.Null, Ends));
        Assert.Throws<ObjectDisposedException>(() => stream.CopyTo(Stream.Null));
    }

    /// <summary>A text in gzip, in parts each of which can be decoded when it came.</summary>
    /// <param name="parts">The text's parts.</param>
    /// <returns>As many parts of the coded octets.</returns>
    internal static byte[][] Coded(params string[] parts)
    {
        var all = new MemoryStream();
        List<byte[]> coded = [];
        using (var gzip = new GZipStream(all, CompressionLevel.Optimal, leaveOpen: true))
        {
            foreach (string part in parts[..^1])
            {
                int before = (int)all.Length;
                gzip.Write(Encoding.ASCII.GetBytes(part));
                gzip.Flush();
                coded.Add(all.ToArray()[before..]);
            }

            gzip.Write(Encoding.ASCII.GetBytes(parts[^1]));
        }

        coded.Add(all.ToArray()[coded.Sum(part => part.Length)..]);
        return [.. coded];
    }
}
