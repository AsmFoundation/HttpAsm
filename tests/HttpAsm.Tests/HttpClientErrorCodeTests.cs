using System.Buffers.Binary;
using System.Globalization;
using System.Net;
using System.Net.Http;
using System.Net.Quic;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Text;
using Grpc.Core;
using Grpc.Net.Client;
using HttpAsm.Net.Http;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) The error code that ended a request over HTTP/2 or HTTP/3, as a program meets it: in <see cref="HttpProtocolException.ErrorCode"/>, inside the exception of a request that failed or thrown by the read of a content that
/// broke off. Programs go by it - gRPC's clients make a call's status of it, a retry policy asks again after some of them -, so each case runs over .NET's handler too, and ours has to say the same, .NET's own sentence included, for that is
/// what people look for in a log. And what a read hears that the program itself ended.
/// </summary>
/// <remarks>
/// <para>.NET's HTTP/3 needs msquic, which few machines have: where .NET finds none, ours alone is held to the codes there. tests/interop/run.sh runs this class where there is one, beside <see cref="HttpClientGrpcTests"/>.</para>
/// <para>Which rule has which code is the library's own tests' to say (<see cref="UpstreamH2Tests"/>, <see cref="UpstreamH3Tests"/>, <see cref="UpstreamErrorCodeTests"/>).</para>
/// </remarks>
public sealed class HttpClientErrorCodeTests
{
    /// <summary>The cancellation of the test itself.</summary>
    private static CancellationToken Ends => TestContext.Current.CancellationToken;

    /// <summary>Whether a scripted HTTP/3 server has to listen on ::1 for a handler to find it at "localhost", the name in its certificate. .NET's QUIC dials the first address that a name has and no other, and that is ::1 on a machine whose
    /// hosts file has both; ours is answered at 127.0.0.1 there.</summary>
    /// <param name="which">Whose handler asks it.</param>
    /// <returns>The constructor's ipv6.</returns>
    private static bool OnIPv6(SideBySideHandler which) => which == SideBySideHandler.DotNet && Dns.GetHostAddresses("localhost")[0].AddressFamily == AddressFamily.InterNetworkV6;

    /// <summary>What a program hears of a failure.</summary>
    /// <param name="Type">The type of the exception that tells what happened: the inner one of a failed request, or the one that a read threw.</param>
    /// <param name="Error">The kind of failure.</param>
    /// <param name="Code">The error code; null where that exception has none.</param>
    /// <param name="Says">Its message.</param>
    private sealed record Heard(string Type, HttpRequestError Error, long? Code, string Says)
    {
        /// <summary>Reads it from what was thrown.</summary>
        /// <param name="failure">The exception.</param>
        /// <param name="who">Whose handler threw it, for a failure's text.</param>
        /// <returns>What a program finds in it.</returns>
        public static Heard From(Exception failure, string who)
        {
            Exception? cause = failure is HttpRequestException ? failure.InnerException : failure;
            Assert.True(cause is IOException, $"{who}: {failure}");
            HttpRequestError error = (cause as HttpIOException)?.HttpRequestError ?? HttpRequestError.Unknown;
            Assert.True(failure is not HttpRequestException request || request.HttpRequestError == error, $"{who} says it is one thing, and another inside: {failure}");
            return new Heard(cause.GetType().Name, error, (cause as HttpProtocolException)?.ErrorCode, cause.Message);
        }
    }

    /// <summary>Where in its answer a request is as it ends, and how the program reads that answer.</summary>
    public enum At
    {
        /// <summary>Before the head: the request fails.</summary>
        Waiting,

        /// <summary>Behind the head and five octets, which the program has read: its next read fails.</summary>
        Reading,

        /// <summary>The same place, but the program has the answer read whole: the request fails.</summary>
        Whole,
    }

    /// <summary>
    /// A server ends a stream, or the whole connection under it, and a program hears why in the same words over either handler: the server's code for the stream, that of its GOAWAY once the connection is over, or the one that the server is
    /// given which broke a rule; and that nobody said anything, where nobody did. No matter how far the answer had come. A code that RFC 9113 does not have (32) is told as it is.
    /// </summary>
    /// <remarks>One sentence is ours: a server that wants a request over HTTP/1.1 and says so before it answered (13, HTTP_1_1_REQUIRED) is told with what the program would have to change.</remarks>
    /// <param name="how">What the server does.</param>
    /// <param name="code">The code that a program hears; null: none.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("RST_STREAM 0", 0L)]
    [InlineData("RST_STREAM 1", 1L)]
    [InlineData("RST_STREAM 2", 2L)]
    [InlineData("RST_STREAM 3", 3L)]
    [InlineData("RST_STREAM 5", 5L)]
    [InlineData("RST_STREAM 8", 8L)]
    [InlineData("RST_STREAM 11", 0xbL)]
    [InlineData("RST_STREAM 12", 0xcL)]
    [InlineData("RST_STREAM 13", 0xdL)]
    [InlineData("RST_STREAM 32", 0x20L)]
    [InlineData("GOAWAY 0", 0L)]
    [InlineData("GOAWAY 2", 2L)]
    [InlineData("GOAWAY 11", 0xbL)]
    [InlineData("closes", null)]
    [InlineData("DATA on stream 0", 1L)]
    [InlineData("a PING of seven octets", 6L)]
    [InlineData("more than the window allows", 3L)]
    public async Task TellsWhatEndedARequestOverHttp2(string how, long? code)
    {
        Platform.RequireLinuxX64();
        foreach (At at in how == "more than the window allows" ? [At.Reading] : Enum.GetValues<At>())       // (whoever reads on opens the window on)
        {
            Heard theirs = await OverHttp2Async(SideBySideHandler.DotNet, how, at), ours = await OverHttp2Async(SideBySideHandler.Workers, how, at);
            (string, HttpRequestError, long?) expected = code is null ? (nameof(HttpIOException), HttpRequestError.ResponseEnded, null) : (nameof(HttpProtocolException), HttpRequestError.HttpProtocolError, code);
            Assert.Equal((at, expected), (at, (theirs.Type, theirs.Error, theirs.Code)));
            Assert.Equal((at, expected), (at, (ours.Type, ours.Error, ours.Code)));
            Assert.True(code is null || (code == 0xd && at == At.Waiting) || ours.Says.EndsWith(theirs.Says, StringComparison.Ordinal), $"{at}: .NET's handler says \"{theirs.Says}\", ours \"{ours.Says}\"");
        }
    }

    /// <summary>Two broken rules that .NET's handler meets as an exception of its own code's, an overflow and its HPACK reader's: the request was aborted, says it, and has no code. Ours has the one that the server is given.</summary>
    /// <param name="how">What the server does.</param>
    /// <param name="code">The code that a program hears from ours.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("a window past its maximum", 3L)]
    [InlineData("fields that do not decode", 9L)]
    public async Task TellsACodeWhereDotNetsHandlerHasNone(string how, long code)
    {
        Platform.RequireLinuxX64();
        foreach (At at in Enum.GetValues<At>())
        {
            Heard theirs = await OverHttp2Async(SideBySideHandler.DotNet, how, at), ours = await OverHttp2Async(SideBySideHandler.Workers, how, at);
            Assert.Equal((at, HttpRequestError.Unknown, null), (at, theirs.Error, theirs.Code));
            Assert.Equal((at, HttpRequestError.HttpProtocolError, (long?)code), (at, ours.Error, ours.Code));
        }
    }

    /// <summary>One request over HTTP/2, in the clear, that its server ends.</summary>
    /// <param name="which">Whose handler.</param>
    /// <param name="how">What the server does.</param>
    /// <param name="at">When it does it.</param>
    /// <returns>What the program hears.</returns>
    private static async Task<Heard> OverHttp2Async(SideBySideHandler which, string how, At at)
    {
        using var read = new ManualResetEventSlim();
        using var refused = new ManualResetEventSlim();
        bool floods = how == "more than the window allows";
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            int stream = peer.Next().Stream;
            if (at != At.Waiting)
            {
                peer.SendHeaders(stream, false, (":status", "200"), ("content-length", floods ? "100000000" : "100"));
                peer.SendData(stream, "begun"u8, false);
                Assert.True(at == At.Whole || read.Wait(20_000), "the program never read what had come");
            }

            string[] words = how.Split(' ');
            switch (words[0])
            {
                case "RST_STREAM":
                    peer.SendU32(H2Peer.RstStream, stream, uint.Parse(words[1], CultureInfo.InvariantCulture));
                    break;
                case "GOAWAY":
                    peer.SendGoAway(stream, uint.Parse(words[1], CultureInfo.InvariantCulture));
                    peer.ShutdownSend();
                    break;
                case "closes":
                    peer.ShutdownSend();
                    break;
                default:
                    switch (how)
                    {
                        case "DATA on stream 0":
                            peer.SendFrame(H2Peer.Data, 0, 0, "x"u8);
                            break;
                        case "a PING of seven octets":
                            peer.SendFrame(H2Peer.Ping, 0, 0, "1234567"u8);
                            break;
                        case "more than the window allows":
                            peer.Sync();                                    // (what the client granted so far is known)
                            for (long left = peer.Room(stream) + 5 + 1; left > 0; left -= 16_384)     // (.NET's handler counts what nobody read yet: the five octets that were read are room to it)
                            {
                                peer.SendData(stream, new byte[Math.Min(left, 16_384)], false);
                            }

                            try
                            {
                                while (peer.ReadFrame() is { } frame && frame.Type is not (H2Peer.RstStream or H2Peer.GoAway))
                                {
                                }
                            }
                            catch (Exception e) when (e is SocketException or IOException)
                            {
                                // (.NET's handler says nothing: it closes the connection, with octets in it that it never read)
                            }

                            refused.Set();
                            break;
                        case "a window past its maximum":
                            peer.SendU32(H2Peer.WindowUpdate, 0, 0x7FFFFFFF);
                            break;
                        default:
                            peer.SendFrame(H2Peer.Headers, H2Peer.EndHeaders | H2Peer.EndStream, stream, [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F]);
                            break;
                    }

                    break;
            }

            peer.WaitForClose();
        });
        using HttpClient client = SideBySide.Client(which);
        void Begun()
        {
            read.Set();
            Assert.True(!floods || refused.Wait(20_000), $"{which} took more than it had granted");
        }

        Heard heard = await AskAsync(client, new Uri($"http://127.0.0.1:{origin.Port}/"), HttpVersion.Version20, at, Begun, which.ToString());
        origin.AssertNoFailures();
        return heard;
    }

    /// <summary>One request that fails, or whose answer does.</summary>
    /// <param name="client">The client.</param>
    /// <param name="uri">What is asked for.</param>
    /// <param name="version">The version, which it has to be.</param>
    /// <param name="at">Where the answer ends, and how it is read.</param>
    /// <param name="begun">Runs once the program has read the five octets that came, and before it reads on to where the answer ends.</param>
    /// <param name="who">Whose handler it is, for a failure's text.</param>
    /// <returns>What the program hears.</returns>
    /// <remarks>A read that fails throws an <see cref="IOException"/>, but for one case: where .NET's handler closed the connection itself, for a rule of HTTP/3's that the server broke, its read throws the
    /// <see cref="HttpRequestException"/> of a request that failed, with the same exception inside. A loop that reads has no catch for it, so ours keeps to the rule.</remarks>
    private static async Task<Heard> AskAsync(HttpClient client, Uri uri, Version version, At at, Action begun, string who)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, uri) { Version = version, VersionPolicy = HttpVersionPolicy.RequestVersionExact };
        if (at != At.Reading)
        {
            return Heard.From(await Assert.ThrowsAsync<HttpRequestException>(() => client.SendAsync(request, Ends)), who);
        }

        using HttpResponseMessage response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, Ends);
        await using Stream stream = await response.Content.ReadAsStreamAsync(Ends);
        await stream.ReadExactlyAsync(new byte[5], Ends);
        begun();
        Exception failure = await Assert.ThrowsAnyAsync<Exception>(async () =>
        {
            while (await stream.ReadAsync(new byte[10_000], Ends) > 0)
            {
            }
        });
        Assert.True(failure is IOException || (failure is HttpRequestException && who == nameof(SideBySideHandler.DotNet) && version == HttpVersion.Version30), $"{who}: {failure}");
        return Heard.From(failure, who);
    }

    /// <summary>A server that wants no connection says so in the place of its preface, or is none that speaks HTTP/2: a GOAWAY's code is told, and any other beginning is PROTOCOL_ERROR.</summary>
    /// <remarks>.NET's handler reads from a new connection before its pool has it. Where the server's word has ended the connection by then, its pool knows only that it can do nothing with it, and the request fails without a cause
    /// (<c>HttpConnectionPool.ReturnHttp2Connection</c>): twice in 330 runs, on CI's machines. It is asked again then.</remarks>
    /// <param name="says">What it says.</param>
    /// <param name="code">The code that a program hears.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("GOAWAY 0", 0L)]
    [InlineData("GOAWAY 2", 2L)]
    [InlineData("GOAWAY 13", 0xdL)]
    [InlineData("PING", 1L)]
    [InlineData("HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n", 1L)]
    public async Task TellsWhatAServerSaysInThePlaceOfItsPreface(string says, long code)
    {
        Platform.RequireLinuxX64();
        (SideBySideHandler, HttpRequestError, long?) heard = default;
        for (int attempt = 1; attempt <= 20 && heard.Item3 is null; attempt++)
        {
            heard = await ToldAsync(SideBySideHandler.DotNet);
        }

        Assert.Equal((SideBySideHandler.DotNet, HttpRequestError.HttpProtocolError, code), heard);
        Assert.Equal((SideBySideHandler.Workers, HttpRequestError.HttpProtocolError, code), await ToldAsync(SideBySideHandler.Workers));

        // One request over a handler of its own, and what the program hears; no code where the exception has no cause.
        async Task<(SideBySideHandler, HttpRequestError, long?)> ToldAsync(SideBySideHandler which)
        {
            using var origin = new RawH2Origin((peer, _) =>
            {
                peer.ReadPreface();
                if (says.StartsWith("GOAWAY", StringComparison.Ordinal))
                {
                    peer.SendGoAway(0, uint.Parse(says.AsSpan(7), CultureInfo.InvariantCulture));
                }
                else if (says == "PING")
                {
                    peer.SendFrame(H2Peer.Ping, 0, 0, "12345678"u8);
                }
                else
                {
                    peer.SendRaw(Encoding.ASCII.GetBytes(says));
                }

                peer.WaitForClose();
            });
            using HttpClient client = SideBySide.Client(which);
            using var request = new HttpRequestMessage(HttpMethod.Get, $"http://127.0.0.1:{origin.Port}/") { Version = HttpVersion.Version20, VersionPolicy = HttpVersionPolicy.RequestVersionExact };
            HttpRequestException failure = await Assert.ThrowsAsync<HttpRequestException>(() => client.SendAsync(request, Ends));
            origin.AssertNoFailures();
            if (which == SideBySideHandler.DotNet && failure.InnerException is null)
            {
                return (which, failure.HttpRequestError, null);
            }

            Heard told = Heard.From(failure, which.ToString());
            return (which, told.Error, told.Code);
        }
    }

    /// <summary>
    /// The same over HTTP/3, whose codes are other numbers. One that the library's error has no room for is told as the largest that has (0x7FFF): RFC 9114 has none that large, and a server that invents one gets no answer by it.
    /// DATA before the head ends the connection (RFC 9114 4.1: "MUST be treated as a connection error of type H3_FRAME_UNEXPECTED"); for .NET's handler it is an answer that is none, and has no code.
    /// </summary>
    /// <param name="how">What the server does.</param>
    /// <param name="code">The code that a program hears.</param>
    /// <param name="after">False: only before the answer's head, where this breaks a rule.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("resets 256", 0x100L, true)]
    [InlineData("resets 258", 0x102L, true)]
    [InlineData("resets 268", 0x10cL, true)]
    [InlineData("resets 4611686018427387903", 0x7FFFL, true)]
    [InlineData("closes 256", 0x100L, true)]
    [InlineData("closes 263", 0x107L, true)]
    [InlineData("DATA before the head", 0x105L, false)]
    [InlineData("a second SETTINGS", 0x105L, true)]
    [InlineData("the end of its control stream", 0x104L, true)]
    public async Task TellsWhatEndedARequestOverHttp3(string how, long code, bool after)
    {
        Platform.RequireLinuxX64();
        foreach (At at in after ? Enum.GetValues<At>() : [At.Waiting])
        {
            Heard ours = await OverHttp3Async(SideBySideHandler.Workers, how, at);
            Assert.Equal((at, nameof(HttpProtocolException), HttpRequestError.HttpProtocolError, code), (at, ours.Type, ours.Error, ours.Code));
            if (QuicConnection.IsSupported && code != 0x7FFF)
            {
                Heard theirs = await OverHttp3Async(SideBySideHandler.DotNet, how, at);
                if (how == "DATA before the head")
                {
                    Assert.Equal((at, nameof(HttpIOException), HttpRequestError.InvalidResponse, null), (at, theirs.Type, theirs.Error, theirs.Code));
                    continue;
                }

                Assert.Equal((at, ours.Type, ours.Error, ours.Code), (at, theirs.Type, theirs.Error, theirs.Code));
                Assert.True(ours.Says.EndsWith(theirs.Says, StringComparison.Ordinal), $"{at}: .NET's handler says \"{theirs.Says}\", ours \"{ours.Says}\"");
            }
        }
    }

    /// <summary>One request over HTTP/3 that its server ends.</summary>
    /// <param name="which">Whose handler.</param>
    /// <param name="how">What the server does.</param>
    /// <param name="at">When it does it.</param>
    /// <returns>What the program hears.</returns>
    private static async Task<Heard> OverHttp3Async(SideBySideHandler which, string how, At at)
    {
        using var pki = new TlsTestPki();
        void End(H3Peer peer, ulong stream)
        {
            string[] words = how.Split(' ');
            switch (words[0])
            {
                case "resets":
                    peer.Connection.ResetStream(stream, ulong.Parse(words[1], CultureInfo.InvariantCulture));
                    break;
                case "closes":
                    peer.Connection.Close(ulong.Parse(words[1], CultureInfo.InvariantCulture), application: true);
                    break;
                case "DATA":
                    peer.Write(stream, H3Peer.Data(1), fin: false);
                    break;
                case "a":
                    peer.Write(peer.Control!.Value, H3Wire.Settings(), fin: false);
                    break;
                default:
                    peer.Write(peer.Control!.Value, [], fin: true);
                    break;
            }
        }

        using var origin = new RawH3Origin((peer, request) =>
        {
            if (at != At.Waiting)
            {
                peer.Write(request.Stream, [.. peer.Head(request.Stream, (":status", "200"), ("content-length", "100")), .. H3Peer.Data("begun"u8.ToArray())], fin: false);
                peer.Flush();
            }

            if (at != At.Reading)
            {
                End(peer, request.Stream);
            }
        }, settings: RawH3Origin.NoSettings, ipv6: OnIPv6(which), credential: HttpClientHttp3Tests.CredentialOf(pki));
        using HttpClient client = SideBySide.Client(which, root: pki.Root);
        Heard heard = await AskAsync(client, new Uri($"https://localhost:{origin.Port}/"), HttpVersion.Version30, at, () => origin.Do(peer => End(peer, 0)), which.ToString());
        origin.AssertNoFailure();
        return heard;
    }

    /// <summary>A server that wants a request over a lower version of HTTP than its policy allows: that is about the version, which <see cref="HttpRequestError"/> says, and the code inside is the server's.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task TellsThatAServerWantsALowerVersion()
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki();
        foreach (SideBySideHandler which in QuicConnection.IsSupported ? new[] { SideBySideHandler.DotNet, SideBySideHandler.Workers } : [SideBySideHandler.Workers])
        {
            using var origin = new RawH3Origin((peer, request) => peer.Connection.ResetStream(request.Stream, 0x110), settings: RawH3Origin.NoSettings, ipv6: OnIPv6(which), credential: HttpClientHttp3Tests.CredentialOf(pki));
            using HttpClient client = SideBySide.Client(which, root: pki.Root);
            using var request = new HttpRequestMessage(HttpMethod.Get, $"https://localhost:{origin.Port}/") { Version = HttpVersion.Version30, VersionPolicy = HttpVersionPolicy.RequestVersionExact };
            var failure = await Assert.ThrowsAsync<HttpRequestException>(() => client.SendAsync(request, Ends));
            Assert.True(failure.HttpRequestError == HttpRequestError.VersionNegotiationError, $"{which}: {failure}");
            Assert.True(which == SideBySideHandler.DotNet || failure.InnerException is HttpProtocolException { ErrorCode: 0x110 }, $"{which}: {failure}");
            origin.AssertNoFailure();
        }
    }

    /// <summary>
    /// Over TLS a request that has to go over HTTP/2 offers the server nothing else. One that knows no ALPN leaves the choice open, which is HTTP/1.1: <see cref="HttpRequestError.VersionNegotiationError"/>. One that knows it and
    /// speaks HTTP/1.1 alone ends the handshake (RFC 7301, 3.2), and that is TLS's failure.
    /// </summary>
    /// <param name="alpn">The server knows ALPN.</param>
    /// <param name="error">The kind of failure.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(false, HttpRequestError.VersionNegotiationError)]
    [InlineData(true, HttpRequestError.SecureConnectionError)]
    public async Task TellsThatAServerSpeaksNoHttp2(bool alpn, HttpRequestError error)
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki();
        using var origin = new TlsOrigin(pki.Server, connection => TlsOrigin.ReadHead(connection.Stream), alpn: alpn ? [SslApplicationProtocol.Http11] : null);
        foreach (SideBySideHandler which in new[] { SideBySideHandler.DotNet, SideBySideHandler.Workers })
        {
            using HttpClient client = SideBySide.Client(which, root: pki.Root);
            foreach (HttpVersionPolicy policy in new[] { HttpVersionPolicy.RequestVersionExact, HttpVersionPolicy.RequestVersionOrHigher })
            {
                using var request = new HttpRequestMessage(HttpMethod.Get, $"https://localhost:{origin.Port}/") { Version = HttpVersion.Version20, VersionPolicy = policy };
                var failure = await Assert.ThrowsAsync<HttpRequestException>(() => client.SendAsync(request, Ends));
                Assert.True(failure.HttpRequestError == error, $"{which}, {policy}: {failure}");
                Assert.True(error == HttpRequestError.SecureConnectionError ? failure.InnerException is AuthenticationException : failure.InnerException is null, $"{which}, {policy}: {failure}");
            }
        }
    }

    /// <summary>
    /// A stream that ends while the request's own content is still on its way tells its code to the request all the same: not that the content could not be sent, which is what follows from it. (.NET's handler tells it so or as a
    /// cancellation that nobody asked for, whichever it meets first, so it is not asked here.)
    /// </summary>
    /// <param name="http3">Over HTTP/3.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task TellsTheCodeToARequestWhoseContentIsUnderWay(bool http3)
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki();
        using RawH2Origin? h2 = http3 ? null : new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            peer.AutoGrant = false;
            for (int came = 0; came < 65_535;)                              // (all that the windows allow: the rest waits)
            {
                H2Frame frame = peer.NextFrame();
                came += frame.Type == H2Peer.Data ? frame.Payload.Length : 0;
            }

            peer.SendU32(H2Peer.RstStream, 1, 0xb);
            peer.WaitForClose();
        });
        using RawH3Origin? h3 = http3 ? new RawH3Origin((peer, request) => peer.Connection.ResetStream(request.Stream, 0x107), settings: RawH3Origin.NoSettings, early: true, credential: HttpClientHttp3Tests.CredentialOf(pki)) : null;
        using HttpClient client = SideBySide.Client(SideBySideHandler.Workers, root: http3 ? pki.Root : null);
        using var request = new HttpRequestMessage(HttpMethod.Post, http3 ? $"https://localhost:{h3!.Port}/" : $"http://127.0.0.1:{h2!.Port}/")
        {
            Version = http3 ? HttpVersion.Version30 : HttpVersion.Version20,
            VersionPolicy = HttpVersionPolicy.RequestVersionExact,
            Content = new ByteArrayContent(new byte[20 << 20]),
        };
        Heard heard = Heard.From(await Assert.ThrowsAsync<HttpRequestException>(() => client.SendAsync(request, Ends)), "ours");
        Assert.Equal((nameof(HttpProtocolException), HttpRequestError.HttpProtocolError, http3 ? 0x107L : 0xbL), (heard.Type, heard.Error, heard.Code));
        h2?.AssertNoFailures();
        h3?.AssertNoFailure();
    }

    /// <summary>
    /// Two things end a request over .NET's handler and not over ours, for nothing is wrong with it: a frame of a type that the client does not know, which RFC 9113 (4.1, 5.5) has it pass over, as extensions of HTTP/2 rely on; and a refusal
    /// (REFUSED_STREAM) while it waits for a 100, after which it may go again like any other. .NET's handler is asked too, so that the guide's table stays true.
    /// </summary>
    /// <param name="what">What the server does.</param>
    /// <param name="theirs">What .NET's handler makes of it.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("a frame of an unknown type", nameof(HttpRequestException))]
    [InlineData("a refusal of what waits for a 100", nameof(TaskCanceledException))]
    public async Task GoesOnWhereDotNetsHandlerGivesUp(string what, string theirs)
    {
        Platform.RequireLinuxX64();
        bool expects = what.EndsWith("100", StringComparison.Ordinal);
        foreach (SideBySideHandler which in new[] { SideBySideHandler.DotNet, SideBySideHandler.Workers })
        {
            using var origin = new RawH2Origin((peer, _) =>
            {
                peer.Handshake();
                int stream = peer.ExpectFrame(H2Peer.Headers).Stream;
                if (expects)
                {
                    peer.SendU32(H2Peer.RstStream, stream, H2Peer.RefusedStream);
                    stream = peer.ExpectFrame(H2Peer.Headers).Stream;
                    peer.SendHeaders(stream, false, (":status", "100"));
                    while ((peer.ExpectFrame(H2Peer.Data).Flags & H2Peer.EndStream) == 0)
                    {
                    }
                }
                else
                {
                    peer.SendFrame(0x7F, 0, 0, "whatever this is"u8);
                }

                peer.Respond(stream, 200, "ok"u8.ToArray());
                peer.WaitForClose();
            });
            using HttpClient client = SideBySide.Client(which);
            using var request = new HttpRequestMessage(expects ? HttpMethod.Post : HttpMethod.Get, $"http://127.0.0.1:{origin.Port}/")
            {
                Version = HttpVersion.Version20,
                VersionPolicy = HttpVersionPolicy.RequestVersionExact,
                Content = expects ? new StringContent("the content") : null,
            };
            request.Headers.ExpectContinue = expects ? true : null;
            if (which == SideBySideHandler.DotNet)
            {
                Exception failure = await Assert.ThrowsAnyAsync<Exception>(() => client.SendAsync(request, Ends));
                Assert.Equal(theirs, failure.GetType().Name);
                Assert.True(expects || failure.InnerException is HttpProtocolException { ErrorCode: H2Peer.ProtocolError }, failure.ToString());
            }
            else
            {
                using HttpResponseMessage response = await client.SendAsync(request, Ends);
                Assert.Equal("ok", await response.Content.ReadAsStringAsync(Ends));
                Assert.Equal(1, origin.Connections);
                origin.AssertNoFailures();
            }
        }
    }

    /// <summary>
    /// An origin whose HTTP/3 failed once, for it was starting again, say, is asked again by the next request that wants 3.0 alone. .NET's handler does not ask it for ten minutes (AltSvcBlocklistTimeoutInMilliseconds), in which it fails every such
    /// request with the first one's exception.
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task AsksAgainWhereAHandshakeFailed()
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki();
        foreach (SideBySideHandler which in QuicConnection.IsSupported ? new[] { SideBySideHandler.DotNet, SideBySideHandler.Workers } : [SideBySideHandler.Workers])
        {
            using var origin = new RawH3Origin((peer, request) => peer.Answer(request.Stream, "ok"u8.ToArray()), RawH3Origin.NoSettings, ipv6: OnIPv6(which), credential: HttpClientHttp3Tests.CredentialOf(pki)) { RefusesWith = 0x2 };
            using HttpClient client = SideBySide.Client(which, root: pki.Root);
            client.DefaultRequestVersion = HttpVersion.Version30;
            client.DefaultVersionPolicy = HttpVersionPolicy.RequestVersionExact;
            var uri = new Uri($"https://localhost:{origin.Port}/");
            var first = await Assert.ThrowsAsync<HttpRequestException>(() => client.GetStringAsync(uri, Ends));
            origin.RefusesWith = null;
            if (which == SideBySideHandler.DotNet)
            {
                var second = await Assert.ThrowsAsync<HttpRequestException>(() => client.GetStringAsync(uri, Ends));
                Assert.Same(first, second.InnerException);
            }
            else
            {
                Assert.Equal("ok", await client.GetStringAsync(uri, Ends));
            }

            origin.AssertNoFailure();
        }
    }

    /// <summary>
    /// What a read hears that the program itself ended, by the read's token or by a disposal on another thread, over HTTP/1.1, HTTP/2 and HTTP/3: a cancel is a <see cref="TaskCanceledException"/>, also where the token has the response
    /// disposed as it is cancelled; a disposal is an <see cref="IOException"/>, for which there is a catch around the loops that read. What is read after it is refused as a disposed thing's use.
    /// </summary>
    /// <param name="major">The version.</param>
    /// <param name="how">What ends the read.</param>
    /// <returns>The test.</returns>
    /// <remarks>.NET's handler does the same, but that a cancel over HTTP/3 alone is an <see cref="OperationCanceledException"/> itself, and that over HTTP/1.1 its next read finds the end of a disposed content rather than an error.</remarks>
    [Theory]
    [InlineData(1, "a token")]
    [InlineData(1, "a disposal")]
    [InlineData(1, "a token that disposes")]
    [InlineData(2, "a token")]
    [InlineData(2, "a disposal")]
    [InlineData(2, "a token that disposes")]
    [InlineData(3, "a token")]
    [InlineData(3, "a disposal")]
    [InlineData(3, "a token that disposes")]
    public async Task TellsAReadWhoEndedIt(int major, string how)
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki();
        using RawUpstream? h1 = major == 1 ? new RawUpstream((socket, _) =>
        {
            RawUpstream.ReadHead(socket);
            socket.Send("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nbegun"u8);
            RawUpstream.WaitForClose(socket);
        }) : null;
        using RawH2Origin? h2 = major == 2 ? new RawH2Origin((peer, connection) =>
        {
            peer.Handshake();
            int stream = peer.Next().Stream;
            peer.SendHeaders(stream, false, (":status", "200"), ("content-length", "100"));
            peer.SendData(stream, "begun"u8, false);
            if (connection == 2)                                            // (ours: .NET's handler ends a stream whose read is cancelled only as its response is disposed, and may say nothing before it closes)
            {
                Assert.Equal(H2Peer.Cancel, BinaryPrimitives.ReadUInt32BigEndian(peer.ExpectFrame(H2Peer.RstStream).Payload));
            }

            peer.WaitForClose();
        }) : null;
        foreach (SideBySideHandler which in major < 3 || QuicConnection.IsSupported ? new[] { SideBySideHandler.DotNet, SideBySideHandler.Workers } : [SideBySideHandler.Workers])
        {
            using RawH3Origin? h3 = major == 3 ? new RawH3Origin((peer, request) =>
                peer.Write(request.Stream, [.. peer.Head(request.Stream, (":status", "200"), ("content-length", "100")), .. H3Peer.Data("begun"u8.ToArray())], fin: false),
                settings: RawH3Origin.NoSettings, ipv6: OnIPv6(which), credential: HttpClientHttp3Tests.CredentialOf(pki)) : null;
            using HttpClient client = SideBySide.Client(which, root: major == 3 ? pki.Root : null);
            using var request = new HttpRequestMessage(HttpMethod.Get, major == 3 ? $"https://localhost:{h3!.Port}/" : $"http://127.0.0.1:{h1?.Port ?? h2!.Port}/")
            {
                Version = new Version(major, major == 1 ? 1 : 0),
                VersionPolicy = HttpVersionPolicy.RequestVersionExact,
            };
            using HttpResponseMessage response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, Ends);
            Stream stream = await response.Content.ReadAsStreamAsync(Ends);
            await stream.ReadExactlyAsync(new byte[5], Ends);
            using var token = new CancellationTokenSource();
            using CancellationTokenRegistration disposes = how == "a token that disposes" ? token.Token.Register(response.Dispose) : default;
            Task<int> read = stream.ReadAsync(new byte[100], token.Token).AsTask();
            await Task.Delay(50, Ends);
            Assert.False(read.IsCompleted);
            if (how == "a disposal")
            {
                response.Dispose();
                Exception ended = await Assert.ThrowsAnyAsync<IOException>(() => read.WaitAsync(TimeSpan.FromSeconds(10), Ends));
                Assert.True(ended is not HttpProtocolException, $"{which}: {ended}");
                if (which != SideBySideHandler.DotNet)
                {
                    await Assert.ThrowsAsync<ObjectDisposedException>(() => stream.ReadAsync(new byte[100], Ends).AsTask());
                }
            }
            else
            {
                await token.CancelAsync();
                var ended = await Assert.ThrowsAnyAsync<OperationCanceledException>(() => read.WaitAsync(TimeSpan.FromSeconds(10), Ends));
                Assert.True((which == SideBySideHandler.DotNet && major == 3) || ended is TaskCanceledException, $"{which}: {ended}");
                Assert.Equal((which, token.Token), (which, ended.CancellationToken));
            }

            h3?.AssertNoFailure();
        }

        h2?.AssertNoFailures();
    }

    /// <summary>Over HTTP/2 a read that is cancelled ends nothing but itself with .NET's handler: the next one reads on. With ours it ends the content, as it does with either handler over the other two versions, so no program that is to run
    /// over all of them can count on more.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task EndsTheContentWithACancelledRead()
    {
        Platform.RequireLinuxX64();
        foreach (SideBySideHandler which in new[] { SideBySideHandler.DotNet, SideBySideHandler.Workers })
        {
            using var cancelled = new ManualResetEventSlim();
            using var origin = new RawH2Origin((peer, _) =>
            {
                peer.Handshake();
                int stream = peer.Next().Stream;
                peer.SendHeaders(stream, false, (":status", "200"));
                peer.SendData(stream, "begun"u8, false);
                Assert.True(cancelled.Wait(20_000), "the program never cancelled its read");
                peer.SendData(stream, ", and more"u8, true);
                peer.WaitForClose();
            });
            using HttpClient client = SideBySide.Client(which);
            using var request = new HttpRequestMessage(HttpMethod.Get, $"http://127.0.0.1:{origin.Port}/") { Version = HttpVersion.Version20, VersionPolicy = HttpVersionPolicy.RequestVersionExact };
            using HttpResponseMessage response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, Ends);
            Stream stream = await response.Content.ReadAsStreamAsync(Ends);
            await stream.ReadExactlyAsync(new byte[5], Ends);
            using var soon = new CancellationTokenSource(50);
            await Assert.ThrowsAsync<TaskCanceledException>(() => stream.ReadAsync(new byte[100], soon.Token).AsTask());
            cancelled.Set();
            if (which == SideBySideHandler.DotNet)
            {
                Assert.Equal(", and more", await new StreamReader(stream).ReadToEndAsync(Ends));
            }
            else
            {
                var ended = await Assert.ThrowsAsync<HttpIOException>(() => stream.ReadAsync(new byte[100], Ends).AsTask());
                Assert.Contains("cancelled", ended.Message, StringComparison.Ordinal);
            }

            origin.AssertNoFailures();
        }
    }

    /// <summary>
    /// Whoever asks for the last of these codes: grpc-dotnet's client, which makes a call's status of a stream's code as gRPC's own table has it (CANCEL is Cancelled, ENHANCE_YOUR_CALM ResourceExhausted). A client whose handler told no code would
    /// call all of them Unavailable or Internal, and a service's retry policy would go by that.
    /// </summary>
    /// <param name="code">The code that the server resets the call with.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(0x0u)]
    [InlineData(0x1u)]
    [InlineData(0x2u)]
    [InlineData(0x3u)]
    [InlineData(0x8u)]
    [InlineData(0xbu)]
    [InlineData(0xcu)]
    public async Task GivesACallTheStatusOfItsCode(uint code)
    {
        Platform.RequireLinuxX64();
        var statuses = new List<StatusCode>();
        foreach (SideBySideHandler which in new[] { SideBySideHandler.DotNet, SideBySideHandler.Workers })
        {
            using var origin = new RawH2Origin((peer, _) =>
            {
                peer.Handshake();
                while (peer.ReadRequest() is { } call)
                {
                    peer.SendU32(H2Peer.RstStream, call.Stream, code);
                }
            });
            using GrpcChannel channel = GrpcChannel.ForAddress($"http://127.0.0.1:{origin.Port}", new GrpcChannelOptions
            {
                HttpHandler = which == SideBySideHandler.DotNet ? new SocketsHttpHandler() : new HttpAsmHandler(new HttpAsmClientOptions { Workers = 1 }),
                DisposeHttpClient = true,
            });
            using AsyncUnaryCall<byte[]> asked = channel.CreateCallInvoker().AsyncUnaryCall(HttpClientGrpcTests.Calls.Say, null, new CallOptions(null, DateTime.UtcNow.AddSeconds(30), Ends), [1]);
            statuses.Add((await Assert.ThrowsAsync<RpcException>(() => asked.ResponseAsync)).StatusCode);
            origin.AssertNoFailures();
        }

        Assert.Equal((code, statuses[0]), (code, statuses[1]));
        Assert.Equal(code switch { 0x8 => StatusCode.Cancelled, 0xb => StatusCode.ResourceExhausted, 0xc => StatusCode.PermissionDenied, _ => StatusCode.Internal }, statuses[1]);
    }
}
