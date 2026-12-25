using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C4a) HTTP/3 in the upstream client (src/HttpAsm/uh3.asm over uh2.asm's engine): posts to members marked
/// HTTPASM_UPSTREAM_MEMBER_H3, on a server that never listens, answered over QUIC on real UDP sockets - by the library's own
/// HTTP/3 server here, by a scripted origin (<see cref="RawH3Origin"/>) where the server must do what ours never does.
/// Every case runs on both backends (tests/run-linux.sh: epoll, then io_uring, which only polls such a connection).
/// Heap=checked: CI runs the class again under glibc's checked allocator (tests/run-linux.sh's run_heap) - a stream's block
/// outlives its request until the server acknowledged it, which is where a use after free would hide.
/// </summary>
[Trait("Heap", "checked")]
public sealed unsafe partial class UpstreamH3Tests
{
    /// <summary>-ECONNREFUSED.</summary>
    private const int Econnrefused = -111;

    /// <summary>-ECONNRESET.</summary>
    private const int Econnreset = -104;

    /// <summary>-ETIMEDOUT.</summary>
    private const int Etimedout = -110;

    /// <summary>-ECANCELED.</summary>
    private const int Ecanceled = -125;

    /// <summary>-EAGAIN: the server said that it did not process the request.</summary>
    private const int Eagain = -11;

    /// <summary>-EMSGSIZE.</summary>
    private const int Emsgsize = -90;

    /// <summary>-EPROTO.</summary>
    private const int Eproto = -71;

    /// <summary>-EINVAL.</summary>
    private const int Einval = -22;

    /// <summary>
    /// A GET and a POST over HTTP/3 to the library's own server, whole answers through done(): the answer's version is 30,
    /// the handler saw HTTP/3 (version 30, :scheme https, the authority), a copied body and a lent one arrive whole, and
    /// both requests went on one connection.
    /// </summary>
    [Fact]
    [Requirement("RFC9114-3.1-3")]
    public void AnswersWholeOverHttp3()
    {
        Platform.RequireLinuxX64();
        using var quic = new QuicServerConfig(protocols: H3ClientTests.H3);
        using var server = new TestServer(H3ClientTests.Echo, workers: 1, edit: quic.Options());
        using var client = new H3UpstreamConfig();
        nint upstream = client.Upstream(server.Port);
        try
        {
            using var engine = new H2Engine();
            H2Call get = engine.Send(upstream, "GET", "/?n=20", authority: "origin.test");
            get.Wait();
            Assert.Equal((0, 200, 30), (get.Error, get.Status, get.Version));
            Assert.Equal(HttpsServerTests.Pattern(20), get.Body);
            Assert.Equal("30", get.Field("x-version"));
            Assert.Equal("https", get.Field("x-scheme"));
            Assert.Equal("origin.test", get.Field("x-authority"));
            byte[] body = UpstreamH2Tests.Pattern(100_000);
            foreach (bool lent in (bool[])[false, true])
            {
                H2Call post = engine.Send(upstream, "POST", "/echo", body, borrowed: lent);
                post.Wait();
                Assert.Equal((0, 200), (post.Error, post.Status));
                Assert.Equal(UpstreamH2Tests.Digest(body), UpstreamH2Tests.Digest(post.Body));
            }
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>A hundred requests in flight at once on one connection, of bodies from none to 200 KB both ways, each
    /// answered with its own.</summary>
    [Fact]
    public void MultiplexesRequestsOnOneConnection()
    {
        Platform.RequireLinuxX64();
        using var quic = new QuicServerConfig(protocols: H3ClientTests.H3);
        using var server = new TestServer(H3ClientTests.Echo, workers: 2, edit: quic.Options());
        using var client = new H3UpstreamConfig();
        nint upstream = client.Upstream(server.Port);
        try
        {
            using var engine = new H2Engine();
            List<(H2Call Call, byte[] Body)> calls = [];
            for (int i = 0; i < 100; i++)
            {
                byte[] body = UpstreamH2Tests.Pattern(i * i * 20);
                calls.Add((engine.Send(upstream, "POST", "/" + i, body, borrowed: i % 2 == 1), body));
            }

            foreach ((H2Call call, byte[] body) in calls)
            {
                call.Wait();
                Assert.Equal((0, 200), (call.Error, call.Status));
                Assert.Equal(UpstreamH2Tests.Digest(body), UpstreamH2Tests.Digest(call.Body));
            }
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>A streamed answer of 8 MiB, pushed (paused every so often and resumed) and pulled (plain and fill reads):
    /// every octet in order, status 1 at the end - past the stream's 1 MiB window many times, so the window moved with the
    /// reader.</summary>
    /// <param name="pull">Pulled reads, or pushed chunks.</param>
    /// <param name="fill">(pulled) Fill reads.</param>
    [Theory]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    [Requirement("RFC9114-4.1-14#1")]
    public void StreamsAnAnswerLargerThanItsWindow(bool pull, bool fill)
    {
        Platform.RequireLinuxX64();
        const int length = 8 << 20;
        using var quic = new QuicServerConfig(protocols: H3ClientTests.H3);
        using var server = new TestServer(H3ClientTests.Echo, workers: 1, edit: quic.Options());
        using var client = new H3UpstreamConfig();
        nint upstream = client.Upstream(server.Port);
        try
        {
            using var engine = new StreamEngine(1);
            int paused = 0;
            StreamCall call = engine.Post(upstream, "/?n=" + length.ToString(CultureInfo.InvariantCulture), pull,
                push: (_, i) => i % 100 == 99 ? Interlocked.Increment(ref paused) : 0);
            call.WaitHead();
            Assert.Equal((0, 200), (call.HeadError, call.Status));
            if (pull)
            {
                Assert.Equal(1, fill ? Fill(call, 300_000) : call.ReadToEnd(100_000));
            }
            else
            {
                int resumed = 0;
                while (call.Final is null)
                {
                    if (Volatile.Read(ref paused) > resumed)
                    {
                        Assert.Equal(0, call.Resume());
                        resumed++;
                    }

                    Thread.Sleep(1);
                }

                Assert.Equal(1, call.Final);
            }

            Assert.Equal(UpstreamH2Tests.Digest(HttpsServerTests.Pattern(length)), UpstreamH2Tests.Digest(call.Body));
            Assert.Empty(call.Failures);
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>Fill reads to the body's end.</summary>
    /// <param name="call">The call.</param>
    /// <param name="capacity">Each read's buffer.</param>
    /// <returns>The last read's status.</returns>
    private static int Fill(StreamCall call, int capacity)
    {
        while (true)
        {
            (int length, int status) = call.Read(capacity, fill: true);
            if (status != 0)
            {
                return status;
            }

            Assert.Equal(capacity, length);
        }
    }
}

/// <summary>
/// (M5's client, C4a) What an upstream of HTTP/3 members needs from its caller: a QUIC client's TLS configuration offering
/// "h3" (no trust store: any certificate), the QUIC configuration of httpasm_quic_config_h3_client over it, changed as a
/// test asks and initialized again, and the connection's TLS options (the server name "localhost"). Native memory the
/// upstreams point into: dispose it after them.
/// </summary>
internal sealed unsafe class H3UpstreamConfig : IDisposable
{
    /// <summary>The TLS configuration.</summary>
    private readonly HttpsClientConfig tls;

    /// <summary>The server's name.</summary>
    private readonly byte* name;

    /// <summary>Makes the configurations.</summary>
    /// <param name="configure">Changes the QUIC configuration, which is then initialized again (null: the library's own
    /// choices as they are).</param>
    /// <param name="protocols">The protocols offered (null: "h3").</param>
    /// <param name="tls">Changes the TLS configuration before it is initialized - a trust store, say (null: as it is).</param>
    /// <exception cref="InvalidOperationException">The library refused one of them.</exception>
    public H3UpstreamConfig(QuicConfigSetter? configure = null, IReadOnlyList<string>? protocols = null, ClientConfigSetter? tls = null)
    {
        this.tls = H3ClientTests.ClientConfig(protocols, tls);
        Config = (QuicConfig*)NativeMemory.AllocZeroed((nuint)sizeof(QuicConfig));
        int made = Native.QuicConfigH3Client(Config, (TlsClientConfig*)this.tls.Pointer);
        if (made == 0 && configure is not null)
        {
            configure(Config);
            made = Native.QuicConfigInit(Config);
        }

        if (made != 0)
        {
            throw new InvalidOperationException($"the client's QUIC configuration: {made}");
        }

        ReadOnlySpan<byte> host = "localhost"u8;
        name = (byte*)NativeMemory.Alloc((nuint)host.Length);
        host.CopyTo(new Span<byte>(name, host.Length));
        Options = (TlsClientOptions*)NativeMemory.AllocZeroed((nuint)sizeof(TlsClientOptions));
        Options->ServerName = name;
        Options->ServerNameLength = (nuint)host.Length;
    }

    /// <summary>The QUIC configuration (httpasm_upstream_options.quic).</summary>
    public QuicConfig* Config { get; }

    /// <summary>The connections' TLS options (httpasm_upstream_options.tls_options).</summary>
    public TlsClientOptions* Options { get; }

    /// <summary>An upstream of one HTTP/3 member on 127.0.0.1, failing fast.</summary>
    /// <param name="port">The member's UDP port.</param>
    /// <param name="change">Changes the options (null: as they are).</param>
    /// <returns>The upstream (the caller destroys it).</returns>
    /// <exception cref="InvalidOperationException">Create refused the options.</exception>
    public nint Upstream(int port, Func<UpstreamOptions, UpstreamOptions>? change = null)
    {
        var member = new UpstreamMember { Address = HttpAsmAddress.Loopback(port), Flags = UpstreamAbi.MemberH3 };
        var options = new UpstreamOptions
        {
            Members = &member, MemberCount = 1, Flags = UpstreamAbi.FailFast, Quic = Config, TlsOptions = Options,
        };
        if (change is not null)
        {
            options = change(options);
        }

        int error = 0;
        nint upstream = Native.UpstreamCreate(&options, &error);
        return upstream != 0 ? upstream : throw new InvalidOperationException($"httpasm_upstream_create: {error}");
    }

    /// <summary>Frees the configurations. Footgun: every upstream made with them, and every server that used one, must be
    /// gone first.</summary>
    public void Dispose()
    {
        NativeMemory.Free(Options);
        NativeMemory.Free(name);
        NativeMemory.Free(Config);
        tls.Dispose();
    }
}
