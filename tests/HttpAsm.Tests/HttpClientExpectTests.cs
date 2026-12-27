using System.Diagnostics;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using HttpAsm.Net.Http;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C2: the owner's pick of 2026-12-18, "The rest of C2": Expect: 100-continue - "the head first, the body
/// after the server's 100 or a timeout, as .NET's handler") A request with <c>Headers.ExpectContinue</c> through
/// HttpAsmHandler's workers engine: its head first, its body only after the server's 100 or
/// <see cref="HttpAsmClientOptions.Expect100ContinueTimeout"/>; a content that is not one of the kept types is not even
/// serialized before the word, and a server that answers first (a 413) never gets the body - nor is the content
/// serialized - and the connection closes after the answer. The blocking engine sends no expectation: its bodies go
/// with their heads. Every body is checked octet for octet at the origin.
/// </summary>
public sealed class HttpClientExpectTests
{
    /// <summary>
    /// The body follows the server's 100, never sooner: the origin gets the head - with Expect: 100-continue - and then
    /// nothing for 300 ms (the window is 30 s), and a content that is not a kept type has not begun to serialize when
    /// the origin sends its 100; then the body comes whole - a ByteArrayContent lent whole, a content of declared length
    /// and one without (chunked) streamed.
    /// </summary>
    /// <param name="kind">"bytes" (a ByteArrayContent), "declared" or "chunked" (a content that writes itself).</param>
    [Theory]
    [InlineData("bytes")]
    [InlineData("declared")]
    [InlineData("chunked")]
    public async Task SendsTheBodyOnlyAfterTheServersContinue(string kind)
    {
        Platform.RequireLinuxX64();
        byte[] body = Pattern(300_000);
        var watched = kind == "bytes" ? null : new WatchedContent(body, declared: kind == "declared");
        int early = -1;
        int startedEarly = -1;
        using var origin = new RawUpstream((socket, _) =>
        {
            var (head, rest) = RawUpstream.ReadHead(socket);
            Volatile.Write(ref early, rest.Count + Quiet(socket, 300));
            Volatile.Write(ref startedEarly, watched is { Started: true } ? 1 : 0);
            socket.Send("HTTP/1.1 100 Continue\r\n\r\n"u8);
            AnswerBody(socket, head, rest);
            RawUpstream.WaitForClose(socket);
        });
        using var client = new HttpClient(new HttpAsmHandler(new HttpAsmClientOptions
        {
            Workers = 1,
            Expect100ContinueTimeout = TimeSpan.FromSeconds(30),
        }));
        using var request = new HttpRequestMessage(HttpMethod.Post, $"http://127.0.0.1:{origin.Port}/up")
        {
            Content = watched is null ? new ByteArrayContent(body) : watched,
        };
        request.Headers.ExpectContinue = true;

        using var response = await client.SendAsync(request, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal($"100-continue|{Digest(body)}", await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
        Assert.Equal(0, Volatile.Read(ref early));
        Assert.Equal(0, Volatile.Read(ref startedEarly));
    }

    /// <summary>
    /// A server that answers before its 100 - a 413 at once - gets no body, and the content is never serialized: the
    /// answer comes back as the response, the origin reads nothing more until the connection closes (it does, after
    /// the answer), and a content that writes itself never began.
    /// </summary>
    /// <param name="kind">"bytes" (a ByteArrayContent) or "declared" (a content that writes itself).</param>
    [Theory]
    [InlineData("bytes")]
    [InlineData("declared")]
    public async Task NeverSendsOrSerializesARefusedBody(string kind)
    {
        Platform.RequireLinuxX64();
        byte[] body = Pattern(100_000);
        var watched = kind == "bytes" ? null : new WatchedContent(body, declared: true);
        int after = -1;
        var closed = new ManualResetEventSlim();
        using var origin = new RawUpstream((socket, _) =>
        {
            var (_, rest) = RawUpstream.ReadHead(socket);
            socket.Send("HTTP/1.1 413 Content Too Large\r\nContent-Length: 4\r\n\r\nnope"u8);
            Volatile.Write(ref after, rest.Count + ReadUntilClose(socket));
            closed.Set();
        });
        using var client = new HttpClient(new HttpAsmHandler(new HttpAsmClientOptions
        {
            Workers = 1,
            Expect100ContinueTimeout = TimeSpan.FromSeconds(30),
        }));
        using var request = new HttpRequestMessage(HttpMethod.Post, $"http://127.0.0.1:{origin.Port}/up")
        {
            Content = watched is null ? new ByteArrayContent(body) : watched,
        };
        request.Headers.ExpectContinue = true;

        using var response = await client.SendAsync(request, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.RequestEntityTooLarge, response.StatusCode);
        Assert.Equal("nope", await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
        Assert.True(closed.Wait(20_000, TestContext.Current.CancellationToken), "the connection stayed open after a refused body");
        Assert.Equal(0, Volatile.Read(ref after));
        Pause.AtLeast(200);                                                 // (a serialization would have begun by now)
        Assert.False(watched is { Started: true }, "a refused content was serialized");
    }

    /// <summary>
    /// A server that never sends a 100 gets the body once the handler's window passed - 250 ms - not sooner: measured from
    /// the send to the body's first octet, for an origin on a busy machine sees the head late; and a content that writes
    /// itself begins only then.
    /// </summary>
    [Fact]
    public async Task SendsTheBodyWhenTheWindowPasses()
    {
        Platform.RequireLinuxX64();
        byte[] body = Pattern(50_000);
        var watched = new WatchedContent(body, declared: true);
        long came = -1;
        var clock = Stopwatch.StartNew();
        using var origin = new RawUpstream((socket, _) =>
        {
            var (head, rest) = RawUpstream.ReadHead(socket);
            if (rest.Count == 0)
            {
                byte[] first = new byte[65536];
                int n = socket.Receive(first);
                rest.AddRange(first.AsSpan(0, n).ToArray());
            }

            Volatile.Write(ref came, clock.ElapsedMilliseconds);
            AnswerBody(socket, head, rest);
            RawUpstream.WaitForClose(socket);
        });
        using var client = new HttpClient(new HttpAsmHandler(new HttpAsmClientOptions
        {
            Workers = 1,
            Expect100ContinueTimeout = TimeSpan.FromMilliseconds(250),
        }));
        using var request = new HttpRequestMessage(HttpMethod.Post, $"http://127.0.0.1:{origin.Port}/up") { Content = watched };
        request.Headers.ExpectContinue = true;
        long sent = clock.ElapsedMilliseconds;

        using var response = await client.SendAsync(request, TestContext.Current.CancellationToken);

        Assert.Equal($"100-continue|{Digest(body)}", await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
        long after = Volatile.Read(ref came) - sent;
        Assert.True(after >= 200 && after < 10_000, $"the body came {after} ms after the send, the window 250 ms");
    }

    /// <summary>
    /// (C5) A content that says it is empty has nothing to wait with: its request goes at once and without an expectation, which RFC 9110 10.1.1 does not have where no content follows, and the content is serialized all the same, for it may do more than
    /// write. Until 2026-12-25 such a request waited for the word of a server that had not been asked for one, until its program gave it up: an empty file as a StreamContent, or a content of the program's own. (An empty StringContent went whole,
    /// as every content that is at hand.)
    /// </summary>
    /// <param name="version">The version: 11, 20 or 30.</param>
    /// <param name="own">A content of the program's own that writes itself; else an empty stream.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(11, false)]
    [InlineData(11, true)]
    [InlineData(20, false)]
    [InlineData(20, true)]
    [InlineData(30, false)]
    [InlineData(30, true)]
    public async Task WaitsForNoWordWithAnEmptyContent(int version, bool own)
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki();
        string? expectation = "nobody asked", length = null;
        using var one = version != 11 ? null : new RawUpstream((socket, _) =>
        {
            var (head, _) = RawUpstream.ReadHead(socket);
            string? Field(string name) => head.Split("\r\n").FirstOrDefault(line => line.StartsWith(name + ":", StringComparison.OrdinalIgnoreCase))?[(name.Length + 1)..].Trim();
            (length, expectation) = (Field("Content-Length"), Field("Expect"));
            socket.Send("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"u8);
            RawUpstream.WaitForClose(socket);
        });
        var script = new StreamScript(version, new StreamSettings(), request =>
        {
            (length, expectation) = (request.Field("content-length"), request.Field("expect"));
            return new StreamPlan(200) { Content = "ok"u8.ToArray() };
        });
        using var two = version == 11 ? null : new ScriptedStreamOrigin(script, version == 30 ? HttpClientHttp3Tests.CredentialOf(pki) : null);
        using var client = new HttpClient(new HttpAsmHandler(new HttpAsmClientOptions
        {
            Workers = 1, Expect100ContinueTimeout = TimeSpan.FromSeconds(30), Tls = new HttpAsmTlsOptions { TrustedRoots = [pki.Root] },
        }));
        var watched = new WatchedContent([], declared: true);
        using var request = new HttpRequestMessage(HttpMethod.Post, $"{(version == 30 ? "https://localhost" : "http://127.0.0.1")}:{one?.Port ?? two!.Port}/up")
        {
            Version = new Version(version / 10, version % 10), VersionPolicy = HttpVersionPolicy.RequestVersionExact, Content = own ? watched : new StreamContent(new MemoryStream()),
        };
        request.Headers.ExpectContinue = true;

        using HttpResponseMessage response = await client.SendAsync(request, TestContext.Current.CancellationToken).WaitAsync(TimeSpan.FromSeconds(15), TestContext.Current.CancellationToken);

        Assert.Equal("ok", await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
        Assert.Equal(("0", null), (length, expectation));
        Assert.Equal(own, watched.Started);
    }

    /// <summary>The blocking engine sends no expectation: the head carries no Expect field and the body comes with it,
    /// before any word from the server.</summary>
    [Fact]
    public async Task TheBlockingEngineSendsNoExpectation()
    {
        Platform.RequireLinuxX64();
        byte[] body = Pattern(20_000);
        using var origin = new RawUpstream((socket, _) =>
        {
            var (head, rest) = RawUpstream.ReadHead(socket);
            AnswerBody(socket, head, rest);
            RawUpstream.WaitForClose(socket);
        });
        using var client = new HttpClient(new HttpAsmHandler(new HttpAsmClientOptions
        {
            Engine = HttpAsmClientEngine.Blocking,
            Workers = 1,
            Expect100ContinueTimeout = TimeSpan.FromSeconds(30),
        }));
        using var request = new HttpRequestMessage(HttpMethod.Post, $"http://127.0.0.1:{origin.Port}/up") { Content = new ByteArrayContent(body) };
        request.Headers.ExpectContinue = true;
        var clock = Stopwatch.StartNew();

        using var response = await client.SendAsync(request, TestContext.Current.CancellationToken);

        Assert.Equal($"|{Digest(body)}", await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
        Assert.True(clock.ElapsedMilliseconds < 10_000, "the blocking engine waited for a word");
    }

    /// <summary>A body of n octets: octet i is i mod 251.</summary>
    /// <param name="n">Its length.</param>
    /// <returns>The octets.</returns>
    private static byte[] Pattern(int n)
    {
        byte[] body = new byte[n];
        for (int i = 0; i < n; i++)
        {
            body[i] = (byte)(i % 251);
        }

        return body;
    }

    /// <summary>A body's SHA-256, upper-case hex.</summary>
    /// <param name="body">The body.</param>
    /// <returns>The hex digest.</returns>
    private static string Digest(byte[] body) => Convert.ToHexString(SHA256.HashData(body));

    /// <summary>The octets that arrive within a while (0 when the client sends nothing).</summary>
    /// <param name="socket">The connection.</param>
    /// <param name="ms">How long to watch.</param>
    /// <returns>The octets read.</returns>
    private static int Quiet(Socket socket, int ms)
    {
        int count = 0;
        byte[] buffer = new byte[65536];
        var clock = Stopwatch.StartNew();
        while (clock.ElapsedMilliseconds < ms)
        {
            int left = (int)(ms - clock.ElapsedMilliseconds);
            if (left <= 0 || !socket.Poll(left * 1000, SelectMode.SelectRead))
            {
                break;
            }

            int n = socket.Receive(buffer);
            if (n == 0)
            {
                break;
            }

            count += n;
        }

        return count;
    }

    /// <summary>Reads until the client closes, counting the octets.</summary>
    /// <param name="socket">The connection.</param>
    /// <returns>The octets that came before the end.</returns>
    private static int ReadUntilClose(Socket socket)
    {
        int count = 0;
        byte[] buffer = new byte[65536];
        try
        {
            int n;
            while ((n = socket.Receive(buffer)) > 0)
            {
                count += n;
            }
        }
        catch (SocketException)
        {
            // A reset is a close too.
        }

        return count;
    }

    /// <summary>Reads a request's body - its Content-Length's octets, or chunked - and answers 200 with
    /// "Expect's value|the body's SHA-256".</summary>
    /// <param name="socket">The connection.</param>
    /// <param name="head">The request's head.</param>
    /// <param name="rest">The octets read past the head.</param>
    /// <exception cref="IOException">The connection ended inside the body.</exception>
    private static void AnswerBody(Socket socket, string head, List<byte> rest)
    {
        string digest;
        if (Header(head, "Transfer-Encoding") == "chunked")
        {
            byte[] chunked = StreamOrigin.ReadChunked(socket, rest, new byte[65536], []) ?? throw new IOException("the connection ended inside the body");
            digest = Digest(chunked);
        }
        else
        {
            digest = RawUpstream.Digest(socket, rest, RawUpstream.ContentLength(head));
        }

        string text = $"{Header(head, "Expect")}|{digest}";
        socket.Send(Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Length: {text.Length}\r\n\r\n{text}"));
    }

    /// <summary>A head field's value (the first of that name), or null.</summary>
    /// <param name="head">The head.</param>
    /// <param name="name">The field's name.</param>
    /// <returns>Its value, trimmed, or null.</returns>
    private static string? Header(string head, string name)
    {
        foreach (string line in head.Split("\r\n").Skip(1))
        {
            int colon = line.IndexOf(':', StringComparison.Ordinal);
            if (colon > 0 && string.Equals(line[..colon].Trim(), name, StringComparison.OrdinalIgnoreCase))
            {
                return line[(colon + 1)..].Trim();
            }
        }

        return null;
    }

    /// <summary>A content that writes its body in 64 KiB writes and says whether its serialization began - not one of
    /// the kept types, so it streams; its length declared or unknown (chunked).</summary>
    /// <param name="body">The body.</param>
    /// <param name="declared">Whether its length is declared.</param>
    private sealed class WatchedContent(byte[] body, bool declared) : HttpContent
    {
        /// <summary>1 once the serialization began.</summary>
        private int started;

        /// <summary>Whether the serialization began.</summary>
        public bool Started => Volatile.Read(ref started) != 0;

        /// <summary>Marks the start, then writes the body in 64 KiB writes.</summary>
        /// <param name="stream">The handler's stream.</param>
        /// <param name="context">Unused.</param>
        /// <returns>A task that completes once the body is written.</returns>
        protected override async Task SerializeToStreamAsync(Stream stream, TransportContext? context)
        {
            Volatile.Write(ref started, 1);
            for (int at = 0; at < body.Length; at += 65536)
            {
                await stream.WriteAsync(body.AsMemory(at, Math.Min(65536, body.Length - at)));
            }
        }

        /// <summary>The body's length, when declared.</summary>
        /// <param name="length">The length, or 0.</param>
        /// <returns>Whether it is declared.</returns>
        protected override bool TryComputeLength(out long length)
        {
            length = declared ? body.Length : 0;
            return declared;
        }
    }
}
