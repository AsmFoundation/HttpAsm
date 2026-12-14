using System.Net;
using System.Net.Http;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using HttpAsm.Net.Http;
using RequestBody = HttpAsm.Net.Http.Internal.RequestBody;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C1's write side, 2026-12-14) How HttpAsmHandler sends a request's body: the content's own memory for
/// the four types that serialize an immutable buffer of their own (ByteArrayContent, StringContent,
/// FormUrlEncodedContent, ReadOnlyMemoryContent), any other content's octets copied into an array from .NET's shared
/// pool - either lent to the library, the workers engine through httpasm_upstream_post_borrowed, the blocking engine's
/// client from the pinned memory; a content that writes other than its declared length is refused before anything is
/// sent, as SocketsHttpHandler refuses it. Every body is checked octet for octet at the upstream (its length and
/// SHA-256), through both engines.
/// </summary>
public sealed class HttpClientUploadTests
{
    /// <summary>A body of n octets that tells one place from another: octet i is i mod 251.</summary>
    /// <param name="n">Its length.</param>
    /// <returns>The octets.</returns>
    private static byte[] Pattern(int n)
    {
        var body = new byte[n];
        for (int i = 0; i < n; i++)
        {
            body[i] = (byte)(i % 251);
        }

        return body;
    }

    /// <summary>What the upstream answers for a body: its length and SHA-256, so a test compares a short line rather
    /// than a body.</summary>
    /// <param name="body">The body.</param>
    /// <returns>"length hash".</returns>
    private static string Digest(ReadOnlySpan<byte> body) => $"{body.Length} {Convert.ToHexString(SHA256.HashData(body))}";

    /// <summary>
    /// Every shape of content, through both engines, twice over (the pool hands its arrays back and out again):
    /// ByteArrayContent from empty to 3 MiB and 7 octets, StringContent, FormUrlEncodedContent and
    /// ReadOnlyMemoryContent over a slice (their own memory, kept), and StreamContent over a stream that gives at most
    /// 997 octets a read - of unknown length (copied from 16 KiB, doubling) and with its length declared (copied at
    /// that length) - by POST and by PUT. The upstream sees each body whole, and its Content-Length equal to it.
    /// </summary>
    [Fact]
    public async Task SendsEveryShapeOfContentThroughBothEngines()
    {
        Platform.RequireLinuxX64();
        using var upstream = new ScriptedUpstream(r =>
            UpstreamReply.Ok(r.Header("Content-Length") == r.Body.Length.ToString(System.Globalization.CultureInfo.InvariantCulture)
                ? Digest(r.Body)
                : $"Content-Length {r.Header("Content-Length")} for {r.Body.Length} octets"));
        foreach (HttpAsmClientEngine engine in new[] { HttpAsmClientEngine.Workers, HttpAsmClientEngine.Blocking })
        {
            using var client = new HttpClient(new HttpAsmHandler(new HttpAsmClientOptions { Engine = engine, Workers = 1 }));
            var uri = new Uri($"http://127.0.0.1:{upstream.Port}/sink");
            for (int pass = 0; pass < 2; pass++)
            {
                foreach (int n in new[] { 0, 1, 1024, 85_000, 1 << 20, (3 << 20) + 7 })
                {
                    byte[] body = Pattern(n);
                    await Expect(client.PostAsync(uri, new ByteArrayContent(body), TestContext.Current.CancellationToken), body, engine, $"ByteArrayContent {n}");
                }

                byte[] text = Encoding.UTF8.GetBytes("héllo wörld");
                await Expect(client.PostAsync(uri, new StringContent("héllo wörld", Encoding.UTF8), TestContext.Current.CancellationToken), text, engine, "StringContent");

                var form = new FormUrlEncodedContent([new("a", "1 2"), new("b", "ü")]);
                byte[] formed = await form.ReadAsByteArrayAsync(TestContext.Current.CancellationToken);
                await Expect(client.PostAsync(uri, new FormUrlEncodedContent([new("a", "1 2"), new("b", "ü")]), TestContext.Current.CancellationToken), formed, engine, "FormUrlEncodedContent");

                byte[] whole = Pattern(300_000);
                await Expect(client.PostAsync(uri, new ReadOnlyMemoryContent(whole.AsMemory(5, 200_000)), TestContext.Current.CancellationToken),
                    whole.AsSpan(5, 200_000).ToArray(), engine, "ReadOnlyMemoryContent");

                await Expect(client.PostAsync(uri, new StreamContent(new TrickleStream(whole, 997)), TestContext.Current.CancellationToken), whole, engine, "StreamContent, length unknown");

                var declared = new StreamContent(new TrickleStream(whole, 997));
                declared.Headers.ContentLength = whole.Length;
                await Expect(client.PutAsync(uri, declared, TestContext.Current.CancellationToken), whole, engine, "StreamContent, length declared, PUT");
            }
        }
    }

    /// <summary>
    /// Contents that break their declared length, through both engines - one that writes its declared 100 octets and
    /// then one more, one that writes 50 of 100, one that writes 101 of 100 in one write: each refused with an
    /// HttpRequestException before anything is sent, and the next request, a content that keeps its word, goes.
    /// </summary>
    [Fact]
    public async Task RefusesAContentThatBreaksItsDeclaredLength()
    {
        Platform.RequireLinuxX64();
        using var upstream = new ScriptedUpstream(r => UpstreamReply.Ok(Digest(r.Body)));
        foreach (HttpAsmClientEngine engine in new[] { HttpAsmClientEngine.Workers, HttpAsmClientEngine.Blocking })
        {
            using var client = new HttpClient(new HttpAsmHandler(new HttpAsmClientOptions { Engine = engine, Workers = 1 }));
            var uri = new Uri($"http://127.0.0.1:{upstream.Port}/sink");
            byte[] hundred = Pattern(100);
            await Assert.ThrowsAsync<HttpRequestException>(() =>
                client.PostAsync(uri, new ScriptContent(100, hundred, [1]), TestContext.Current.CancellationToken));
            await Assert.ThrowsAsync<HttpRequestException>(() =>
                client.PostAsync(uri, new ScriptContent(100, hundred.AsSpan(0, 50).ToArray()), TestContext.Current.CancellationToken));
            await Assert.ThrowsAsync<HttpRequestException>(() =>
                client.PostAsync(uri, new ScriptContent(100, Pattern(101)), TestContext.Current.CancellationToken));
            await Expect(client.PostAsync(uri, new ScriptContent(100, hundred), TestContext.Current.CancellationToken), hundred, engine, "a content that keeps its word");
        }
    }

    /// <summary>
    /// The body the engines lend is the content's own memory for exactly the four types that serialize an immutable
    /// buffer of their own - the same array, at the same offset and length, nothing copied - and a copy for anything
    /// else: a ByteArrayContent subclass (which may override its serialization), a StreamContent (even over a
    /// MemoryStream, which writes its buffer in one go). The octets are the content's either way.
    /// </summary>
    [Fact]
    public async Task KeepsTheContentsOwnMemoryOnlyForTheTypesThatOwnIt()
    {
        byte[] data = Pattern(100_000);
        CancellationToken token = TestContext.Current.CancellationToken;
        using (RequestBody body = await RequestBody.ReadAsync(new ByteArrayContent(data, 7, 50_000), token))
        {
            Assert.True(MemoryMarshal.TryGetArray(body.Memory, out ArraySegment<byte> kept));
            Assert.Same(data, kept.Array);
            Assert.Equal((7, 50_000), (kept.Offset, kept.Count));
        }

        using (RequestBody body = await RequestBody.ReadAsync(new ReadOnlyMemoryContent(data.AsMemory(3, 1000)), token))
        {
            Assert.True(MemoryMarshal.TryGetArray(body.Memory, out ArraySegment<byte> kept));
            Assert.Same(data, kept.Array);
            Assert.Equal((3, 1000), (kept.Offset, kept.Count));
        }

        foreach (HttpContent other in new HttpContent[] { new DerivedContent(data), new StreamContent(new MemoryStream(data)) })
        {
            using RequestBody body = await RequestBody.ReadAsync(other, token);
            Assert.True(MemoryMarshal.TryGetArray(body.Memory, out ArraySegment<byte> copied));
            Assert.NotSame(data, copied.Array);
            Assert.True(body.Memory.Span.SequenceEqual(data), $"{other.GetType().Name}: the copy differs");
        }
    }

    /// <summary>A ByteArrayContent subclass: not one of the four exact types, so its body is copied.</summary>
    /// <param name="data">Its octets.</param>
    private sealed class DerivedContent(byte[] data) : ByteArrayContent(data);

    /// <summary>Awaits a request and checks its answer is the body's digest.</summary>
    /// <param name="sending">The request on its way.</param>
    /// <param name="body">The body sent.</param>
    /// <param name="engine">The engine (for the message).</param>
    /// <param name="what">The content's shape (for the message).</param>
    /// <returns>A task that completes once checked.</returns>
    private static async Task Expect(Task<HttpResponseMessage> sending, byte[] body, HttpAsmClientEngine engine, string what)
    {
        using HttpResponseMessage response = await sending;
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        string answer = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        Assert.True(answer == Digest(body), $"{engine}, {what}: the upstream saw {answer}, not {Digest(body)}");
    }

    /// <summary>A content of a declared length that writes the pieces it is given, each in a write of its own - one
    /// that keeps its word, or one that breaks it.</summary>
    private sealed class ScriptContent : HttpContent
    {
        /// <summary>The length it declares (Content-Length).</summary>
        private readonly long declared;

        /// <summary>The pieces it writes, in order.</summary>
        private readonly byte[][] pieces;

        /// <summary>A content declaring <paramref name="declared"/> octets that writes <paramref name="pieces"/>.</summary>
        /// <param name="declared">The declared length.</param>
        /// <param name="pieces">What it writes, a write each.</param>
        public ScriptContent(long declared, params byte[][] pieces)
        {
            this.declared = declared;
            this.pieces = pieces;
        }

        /// <summary>Writes every piece, one write each.</summary>
        /// <param name="stream">The handler's stream.</param>
        /// <param name="context">Unused.</param>
        /// <returns>A task that completes once every piece is written.</returns>
        protected override async Task SerializeToStreamAsync(Stream stream, TransportContext? context)
        {
            foreach (byte[] piece in pieces)
            {
                await stream.WriteAsync(piece);
            }
        }

        /// <summary>The declared length.</summary>
        /// <param name="length">Set to it.</param>
        /// <returns>True: the length is known.</returns>
        protected override bool TryComputeLength(out long length)
        {
            length = declared;
            return true;
        }
    }

    /// <summary>A read-only, unseekable stream over an array that gives at most a few octets a read: a content of
    /// unknown length, written in many pieces.</summary>
    /// <param name="data">The octets.</param>
    /// <param name="most">The most one read gives.</param>
    private sealed class TrickleStream(byte[] data, int most) : Stream
    {
        /// <summary>Octets given so far.</summary>
        private int at;

        /// <summary>True.</summary>
        public override bool CanRead => true;

        /// <summary>False: its length is unknown to the content.</summary>
        public override bool CanSeek => false;

        /// <summary>False.</summary>
        public override bool CanWrite => false;

        /// <summary>Not supported.</summary>
        /// <exception cref="NotSupportedException">Always.</exception>
        public override long Length => throw new NotSupportedException();

        /// <summary>Not supported.</summary>
        /// <exception cref="NotSupportedException">Always.</exception>
        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        /// <summary>Gives the next octets, at most <paramref name="most"/>.</summary>
        /// <param name="buffer">Where they go.</param>
        /// <param name="offset">The first index.</param>
        /// <param name="count">The room.</param>
        /// <returns>The octets given (0 at the end).</returns>
        public override int Read(byte[] buffer, int offset, int count)
        {
            int n = Math.Min(Math.Min(count, most), data.Length - at);
            data.AsSpan(at, n).CopyTo(buffer.AsSpan(offset));
            at += n;
            return n;
        }

        /// <summary>Nothing to flush.</summary>
        public override void Flush()
        {
        }

        /// <summary>Not supported.</summary>
        /// <param name="offset">Unused.</param>
        /// <param name="origin">Unused.</param>
        /// <returns>Never.</returns>
        /// <exception cref="NotSupportedException">Always.</exception>
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        /// <summary>Not supported.</summary>
        /// <param name="value">Unused.</param>
        /// <exception cref="NotSupportedException">Always.</exception>
        public override void SetLength(long value) => throw new NotSupportedException();

        /// <summary>Not supported.</summary>
        /// <param name="buffer">Unused.</param>
        /// <param name="offset">Unused.</param>
        /// <param name="count">Unused.</param>
        /// <exception cref="NotSupportedException">Always.</exception>
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
