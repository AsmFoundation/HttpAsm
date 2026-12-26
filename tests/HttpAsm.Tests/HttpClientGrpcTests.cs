using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Http;
using System.Net.Quic;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Grpc.Core;
using Grpc.Net.Client;
using HttpAsm.Net.Http;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) gRPC over the handler: grpc-dotnet's own client on <see cref="HttpAsmHandler"/>, against grpc-dotnet's server on Kestrel. Nothing in it is ours but what lies under the channel, and a call asks more of that than most
/// requests do: HTTP/2 or nothing, a content that goes on while its answer comes, messages that wait for none behind them, an outcome that is told in a trailer, a cancel that the server has to hear of.
/// </summary>
/// <remarks>
/// <para>Every case runs over .NET's handler too, by the same assertions: what a case asks of ours is what a program is used to.</para>
/// <para>
/// HTTP/3 needs libmsquic, Microsoft's QUIC, for Kestrel's side alone. Where .NET finds none those cases are skipped; tests/interop/run.sh runs this class where there is one (its peer dotnet_grpc), and there none may be.
/// </para>
/// </remarks>
[Collection(nameof(OneWorkerCollection))]          // (the handler's upstreams for streams are ONE_WORKER ones by default)
public sealed class HttpClientGrpcTests
{
    /// <summary>The cancellation of the test itself.</summary>
    private static CancellationToken Ends => TestContext.Current.CancellationToken;

    /// <summary>Every way a call may go and whose handler carries it: "h2c" is HTTP/2 in the clear by prior knowledge, "h2" over TLS, "h3" HTTP/3.</summary>
    public static TheoryData<string, bool> Ways => new()
    {
        { "h2c", false }, { "h2c", true }, { "h2", false }, { "h2", true }, { "h3", false }, { "h3", true },
    };

    /// <summary>One call and its answer: the message, what the server says before it and behind it, and the program's own metadata, which arrived; in text and in octets (a name in "-bin").</summary>
    /// <param name="way">How it goes.</param>
    /// <param name="ours">Our handler, or .NET's.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Ways))]
    public async Task CallsAndIsAnswered(string way, bool ours)
    {
        await using Channel channel = await Channel.OpenAsync(way, ours);
        using AsyncUnaryCall<byte[]> call = channel.Invoker.AsyncUnaryCall(Calls.Say, null,
            Options(new Metadata { { "x-asked", "a, b" }, { "x-octets-bin", [0, 1, 0xFF] } }), "hello"u8.ToArray());
        Metadata before = await call.ResponseHeadersAsync;
        Assert.Equal("hello", Encoding.UTF8.GetString(await call.ResponseAsync));
        Assert.Equal((StatusCode.OK, ""), (call.GetStatus().StatusCode, call.GetStatus().Detail));
        Assert.Equal(("before: a, b", way == "h3" ? "HTTP/3" : "HTTP/2"), (before.GetValue("x-before"), before.GetValue("x-protocol")));
        Metadata behind = call.GetTrailers();
        Assert.Equal("behind: a, b", behind.GetValue("x-behind"));
        Assert.Equal([0, 1, 0xFF], behind.GetValueBytes("x-octets-bin")!);
    }

    /// <summary>
    /// What grpc-dotnet does over .NET's own handler alone, by its type: a channel's State and ConnectAsync, and what stands on them, balancing between the addresses of a name ("dns:///"). Over any other handler, so over ours, it says that it
    /// cannot; nothing that a handler does would change that.
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task LeavesTheChannelsStateToDotNetsHandler()
    {
        Platform.RequireLinuxX64();
        using var their = new SocketsHttpHandler();
        using GrpcChannel theirs = GrpcChannel.ForAddress("http://localhost:1", new GrpcChannelOptions { HttpHandler = their });
        Assert.Equal(ConnectivityState.Idle, theirs.State);

        using var handler = new HttpAsmHandler();
        using GrpcChannel ours = GrpcChannel.ForAddress("http://localhost:1", new GrpcChannelOptions { HttpHandler = handler });
        Assert.Throws<InvalidOperationException>(() => ours.State);
        await Assert.ThrowsAsync<InvalidOperationException>(() => ours.ConnectAsync(Ends));
        Assert.Throws<InvalidOperationException>(() => GrpcChannel.ForAddress("dns:///localhost:1", new GrpcChannelOptions { HttpHandler = handler, Credentials = ChannelCredentials.Insecure }));
    }

    /// <summary>A message of 4 MiB each way, the most that both sides of grpc-dotnet take unasked: past every window that a stream begins with, and past what a frame or a read holds.</summary>
    /// <param name="way">How it goes.</param>
    /// <param name="ours">Our handler, or .NET's.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Ways))]
    public async Task CarriesLargeMessages(string way, bool ours)
    {
        await using Channel channel = await Channel.OpenAsync(way, ours);
        byte[] message = UpstreamH2Tests.Pattern(4 << 20);
        using AsyncUnaryCall<byte[]> call = channel.Invoker.AsyncUnaryCall(Calls.Say, null, Options(), message);
        byte[] back = await call.ResponseAsync;
        Assert.True(message.AsSpan().SequenceEqual(back), $"{back.Length} octets came back, or others");
        Assert.Equal(StatusCode.OK, call.GetStatus().StatusCode);
    }

    /// <summary>An answer of a thousand messages, in their order, and its outcome behind them.</summary>
    /// <param name="way">How it goes.</param>
    /// <param name="ours">Our handler, or .NET's.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Ways))]
    public async Task HearsAStreamOfMessages(string way, bool ours)
    {
        await using Channel channel = await Channel.OpenAsync(way, ours);
        using AsyncServerStreamingCall<byte[]> call = channel.Invoker.AsyncServerStreamingCall(Calls.Count, null, Options(), "1000"u8.ToArray());
        int next = 0;
        await foreach (byte[] message in call.ResponseStream.ReadAllAsync(Ends))
        {
            Assert.Equal($"message {next++}", Encoding.UTF8.GetString(message));
        }

        Assert.Equal(1000, next);
        Assert.Equal((StatusCode.OK, "1000"), (call.GetStatus().StatusCode, call.GetTrailers().GetValue("x-count")));
    }

    /// <summary>A request of a thousand messages, answered by one once the last was heard.</summary>
    /// <param name="way">How it goes.</param>
    /// <param name="ours">Our handler, or .NET's.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Ways))]
    public async Task SaysAStreamOfMessages(string way, bool ours)
    {
        await using Channel channel = await Channel.OpenAsync(way, ours);
        using AsyncClientStreamingCall<byte[], byte[]> call = channel.Invoker.AsyncClientStreamingCall(Calls.Sum, null, Options());
        for (int i = 0; i < 1000; i++)
        {
            await call.RequestStream.WriteAsync(new byte[i], Ends);
        }

        await call.RequestStream.CompleteAsync();
        Assert.Equal("1000 messages of 499500 octets", Encoding.UTF8.GetString(await call.ResponseAsync));
        Assert.Equal(StatusCode.OK, call.GetStatus().StatusCode);
    }

    /// <summary>A conversation: a hundred times a message goes and its answer is awaited before the next one, so none may wait in the handler for others behind it.</summary>
    /// <param name="way">How it goes.</param>
    /// <param name="ours">Our handler, or .NET's.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Ways))]
    public async Task TalksInTurns(string way, bool ours)
    {
        await using Channel channel = await Channel.OpenAsync(way, ours);
        using AsyncDuplexStreamingCall<byte[], byte[]> call = channel.Invoker.AsyncDuplexStreamingCall(Calls.Talk, null, Options());
        for (int i = 0; i < 100; i++)
        {
            await call.RequestStream.WriteAsync(Encoding.UTF8.GetBytes($"say {i}"), Ends);
            Assert.True(await call.ResponseStream.MoveNext(Ends), $"the conversation ended at {i}");
            Assert.Equal($"say {i}", Encoding.UTF8.GetString(call.ResponseStream.Current));
        }

        await call.RequestStream.CompleteAsync();
        Assert.False(await call.ResponseStream.MoveNext(Ends));
        Assert.Equal(StatusCode.OK, call.GetStatus().StatusCode);
    }

    /// <summary>Both sides at once: a thousand messages of 4 KiB go while as many come, neither waiting for the other.</summary>
    /// <param name="way">How it goes.</param>
    /// <param name="ours">Our handler, or .NET's.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Ways))]
    public async Task TalksBothWaysAtOnce(string way, bool ours)
    {
        await using Channel channel = await Channel.OpenAsync(way, ours);
        using AsyncDuplexStreamingCall<byte[], byte[]> call = channel.Invoker.AsyncDuplexStreamingCall(Calls.Talk, null, Options());
        Task says = Task.Run(async () =>
        {
            for (int i = 0; i < 1000; i++)
            {
                byte[] message = new byte[4096];
                BitConverter.TryWriteBytes(message, i);
                await call.RequestStream.WriteAsync(message, Ends);
            }

            await call.RequestStream.CompleteAsync();
        }, Ends);
        int next = 0;
        await foreach (byte[] message in call.ResponseStream.ReadAllAsync(Ends))
        {
            Assert.Equal((4096, next++), (message.Length, BitConverter.ToInt32(message)));
        }

        await says;
        Assert.Equal(1000, next);
        Assert.Equal(StatusCode.OK, call.GetStatus().StatusCode);
    }

    /// <summary>
    /// A call that fails says so in the same place, wherever that is: with no message before it the server's answer is a head and its end (gRPC's "Trailers-Only"), and behind one it is the trailers; a detail that is more than ASCII
    /// comes in percent-encoding, and metadata of the server's own beside it.
    /// </summary>
    /// <param name="way">How it goes.</param>
    /// <param name="ours">Our handler, or .NET's.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Ways))]
    public async Task HearsWhyACallFailed(string way, bool ours)
    {
        await using Channel channel = await Channel.OpenAsync(way, ours);
        using AsyncServerStreamingCall<byte[]> atOnce = channel.Invoker.AsyncServerStreamingCall(Calls.Fail, null, Options(), "0"u8.ToArray());
        RpcException refused = await Assert.ThrowsAsync<RpcException>(() => atOnce.ResponseStream.MoveNext(Ends));
        Assert.Equal((StatusCode.NotFound, "no caf\u00e9 of that name", "1"), (refused.StatusCode, refused.Status.Detail, refused.Trailers.GetValue("x-reason")));

        using AsyncServerStreamingCall<byte[]> late = channel.Invoker.AsyncServerStreamingCall(Calls.Fail, null, Options(), "2"u8.ToArray());
        Assert.True(await late.ResponseStream.MoveNext(Ends));
        Assert.True(await late.ResponseStream.MoveNext(Ends));
        RpcException failed = await Assert.ThrowsAsync<RpcException>(() => late.ResponseStream.MoveNext(Ends));
        Assert.Equal((StatusCode.NotFound, "no caf\u00e9 of that name", "1"), (failed.StatusCode, failed.Status.Detail, failed.Trailers.GetValue("x-reason")));

        // (and the channel is as good as before)
        Assert.Equal("on"u8.ToArray(), await channel.Invoker.AsyncUnaryCall(Calls.Say, null, Options(), "on"u8.ToArray()).ResponseAsync);
    }

    /// <summary>A server that has heard enough: it fails a call whose client still talks. The client hears why, and a message that it says after that fails like the call.</summary>
    /// <param name="way">How it goes.</param>
    /// <param name="ours">Our handler, or .NET's.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Ways))]
    public async Task HearsWhyWhileItTalks(string way, bool ours)
    {
        await using Channel channel = await Channel.OpenAsync(way, ours);
        using AsyncDuplexStreamingCall<byte[], byte[]> call = channel.Invoker.AsyncDuplexStreamingCall(Calls.Talk, null, Options());
        await call.RequestStream.WriteAsync("one"u8.ToArray(), Ends);
        Assert.True(await call.ResponseStream.MoveNext(Ends));
        await call.RequestStream.WriteAsync("enough"u8.ToArray(), Ends);
        RpcException failed = await Assert.ThrowsAsync<RpcException>(() => call.ResponseStream.MoveNext(Ends));
        Assert.Equal((StatusCode.ResourceExhausted, "I heard enough"), (failed.StatusCode, failed.Status.Detail));
        for (int i = 0; ; i++)
        {
            Assert.True(i < 1000, "a thousand messages went into a call that is over");
            try
            {
                await call.RequestStream.WriteAsync(new byte[1000], Ends);
            }
            catch (Exception e) when (e is RpcException or InvalidOperationException)
            {
                break;                                                      // (which of the two is grpc-dotnet's to say: whether it had noticed)
            }
        }
    }

    /// <summary>
    /// A program that talks while its call ends, by its own cancel or by the server's word: the message that this overtakes fails as the call does. grpc-dotnet makes that of the exception of a cancel, and of no other: whatever else a content's stream throws goes past it to the
    /// program. Ours threw another until 2026-12-25, and one call in so many ended with it.
    /// </summary>
    /// <param name="way">How it goes.</param>
    /// <param name="ours">Our handler, or .NET's.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Ways))]
    public async Task FailsAMessageAsItsCallFails(string way, bool ours)
    {
        await using Channel channel = await Channel.OpenAsync(way, ours);
        for (int round = 0; round < 60; round++)
        {
            using var stop = new CancellationTokenSource();
            using AsyncDuplexStreamingCall<byte[], byte[]> call = channel.Invoker.AsyncDuplexStreamingCall(Calls.Talk, null, EndedBy(stop.Token));
            await call.RequestStream.WriteAsync("one"u8.ToArray(), Ends);
            Assert.True(await call.ResponseStream.MoveNext(Ends));
            bool byTheServer = round % 2 == 0;
            Task<Exception> talks = Task.Run(async () =>
            {
                // (by the clock and not by their number: a message costs a microsecond or two, and the server's word its way through three threads of a busy machine; a hundred thousand were not enough on 2026-12-26)
                var clock = Stopwatch.StartNew();
                for (int i = 0; ; i++)
                {
                    if (clock.Elapsed > TimeSpan.FromSeconds(15))
                    {
                        return new InvalidOperationException($"fifteen seconds of messages, {i} of them, went into a call that is over");
                    }

                    try
                    {
                        await call.RequestStream.WriteAsync(byTheServer && i == 3 ? "enough"u8.ToArray() : [1], Ends);
                    }
                    catch (Exception e)
                    {
                        return e;
                    }
                }
            }, Ends);
            if (!byTheServer)
            {
                await Task.Delay(round % 7, Ends);
                await stop.CancelAsync();
            }

            Exception told = await talks.WaitAsync(TimeSpan.FromSeconds(20), Ends);
            // (over HTTP/3 .NET's own handler lets its QuicStream's exceptions out at times, "Stream aborted by peer (256)" or the ObjectDisposedException of the stream itself, and its program gets that)
            Assert.True(told is RpcException || (!ours && way == "h3" && told is QuicException or ObjectDisposedException), $"round {round}: {told}");
        }
    }

    /// <summary>A deadline that passes while the server is busy: the program hears DeadlineExceeded then, and the server that nobody waits any more.</summary>
    /// <param name="way">How it goes.</param>
    /// <param name="ours">Our handler, or .NET's.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Ways))]
    public async Task GivesUpAtItsDeadline(string way, bool ours)
    {
        await using Channel channel = await Channel.OpenAsync(way, ours);
        using AsyncServerStreamingCall<byte[]> call = channel.Invoker.AsyncServerStreamingCall(Calls.Wait, null, Options(deadline: TimeSpan.FromMilliseconds(700)), []);
        Assert.True(await call.ResponseStream.MoveNext(Ends));
        RpcException late = await Assert.ThrowsAsync<RpcException>(() => call.ResponseStream.MoveNext(Ends));
        Assert.Equal(StatusCode.DeadlineExceeded, late.StatusCode);
        await channel.ServerHeardItEnd.WaitAsync(TimeSpan.FromSeconds(10), Ends);
        Assert.Equal("on"u8.ToArray(), await channel.Invoker.AsyncUnaryCall(Calls.Say, null, Options(), "on"u8.ToArray()).ResponseAsync);
    }

    /// <summary>A call cancelled in its middle: the reader that waits hears Cancelled, the server that the call is over, and another call goes over the same connection.</summary>
    /// <param name="way">How it goes.</param>
    /// <param name="ours">Our handler, or .NET's.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Ways))]
    public async Task IsCancelledInTheMiddle(string way, bool ours)
    {
        await using Channel channel = await Channel.OpenAsync(way, ours);
        using var stop = new CancellationTokenSource();
        using AsyncDuplexStreamingCall<byte[], byte[]> call = channel.Invoker.AsyncDuplexStreamingCall(Calls.WaitTalking, null, EndedBy(stop.Token));
        Assert.True(await call.ResponseStream.MoveNext(Ends));
        Task<bool> waits = call.ResponseStream.MoveNext(Ends);
        Pause.AtLeast(100);
        Assert.False(waits.IsCompleted);
        stop.Cancel();
        RpcException cancelled = await Assert.ThrowsAsync<RpcException>(() => waits);
        Assert.Equal(StatusCode.Cancelled, cancelled.StatusCode);
        await channel.ServerHeardItEnd.WaitAsync(TimeSpan.FromSeconds(10), Ends);
        Assert.Equal("on"u8.ToArray(), await channel.Invoker.AsyncUnaryCall(Calls.Say, null, Options(), "on"u8.ToArray()).ResponseAsync);
    }

    /// <summary>Two hundred calls at once, each with the answer that is its own.</summary>
    /// <param name="way">How they go.</param>
    /// <param name="ours">Our handler, or .NET's.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Ways))]
    public async Task MakesManyCallsAtOnce(string way, bool ours)
    {
        await using Channel channel = await Channel.OpenAsync(way, ours);
        byte[][] answers = await Task.WhenAll(Enumerable.Range(0, 200).Select(async i =>
        {
            using AsyncUnaryCall<byte[]> call = channel.Invoker.AsyncUnaryCall(Calls.Say, null, Options(new Metadata { { "x-asked", $"{i}" } }), Encoding.UTF8.GetBytes($"call {i}"));
            byte[] answer = await call.ResponseAsync;
            Assert.Equal($"behind: {i}", call.GetTrailers().GetValue("x-behind"));
            return answer;
        }));
        Assert.Equal(Enumerable.Range(0, 200).Select(i => $"call {i}"), answers.Select(Encoding.UTF8.GetString));
    }

    /// <summary>A call's options, which ends with the test at the latest.</summary>
    /// <param name="metadata">What it says besides its messages.</param>
    /// <param name="deadline">When it has to be over; null: 30 s, so that a hang is a failure with a name.</param>
    /// <returns>They.</returns>
    private static CallOptions Options(Metadata? metadata = null, TimeSpan? deadline = null) => new(metadata, DateTime.UtcNow + (deadline ?? TimeSpan.FromSeconds(30)), Ends);

    /// <summary>The options of a call that has a cancellation of its own.</summary>
    /// <param name="cancel">It.</param>
    /// <returns>They.</returns>
    private static CallOptions EndedBy(CancellationToken cancel) => new(null, DateTime.UtcNow + TimeSpan.FromSeconds(30), cancel);

    /// <summary>A server, a channel to it over one of the handlers, and what the server saw.</summary>
    private sealed class Channel : IAsyncDisposable
    {
        /// <summary>The server.</summary>
        private readonly WebApplication app;

        /// <summary>The PKI its certificate is of.</summary>
        private readonly TlsTestPki pki;

        /// <summary>The channel.</summary>
        private readonly GrpcChannel channel;

        /// <summary>Takes what <see cref="OpenAsync"/> made.</summary>
        /// <param name="app">The server.</param>
        /// <param name="pki">Its PKI.</param>
        /// <param name="channel">The channel.</param>
        private Channel(WebApplication app, TlsTestPki pki, GrpcChannel channel)
        {
            this.app = app;
            this.pki = pki;
            this.channel = channel;
            Invoker = channel.CreateCallInvoker();
        }

        /// <summary>Makes the calls.</summary>
        public CallInvoker Invoker { get; }

        /// <summary>Completed once the server heard that a call which waits for its end was given up.</summary>
        public Task ServerHeardItEnd => app.Services.GetRequiredService<Heard>().End.Task;

        /// <summary>Starts a server that speaks one protocol, and opens a channel to it.</summary>
        /// <param name="way">"h2c", "h2" or "h3".</param>
        /// <param name="ours">Our handler, or .NET's.</param>
        /// <returns>The channel.</returns>
        public static async Task<Channel> OpenAsync(string way, bool ours)
        {
            Platform.RequireLinuxX64();
            bool quic = way == "h3", tls = way != "h2c";
            Assert.SkipUnless(!quic || QuicListener.IsSupported, ".NET finds no libmsquic here, which Kestrel needs for HTTP/3: tests/interop/run.sh runs this where there is one");
            var pki = new TlsTestPki();
            int port = OriginPorts.Free();
            WebApplicationBuilder builder = WebApplication.CreateBuilder();
            builder.Logging.ClearProviders();
            // (localhost, by both its addresses: .NET's QUIC takes no server that is named by an address, and dials the first one that a name has. And with TCP beside QUIC: over SocketsHttpHandler grpc-dotnet dials every address by TCP before
            // it calls, whatever the version; the calls' version is exact, and the first test asks the server which it was)
            builder.WebHost.ConfigureKestrel(k => k.ListenLocalhost(port, listen =>
            {
                listen.Protocols = quic ? HttpProtocols.Http1AndHttp2AndHttp3 : HttpProtocols.Http2;
                if (tls)
                {
                    listen.UseHttps(pki.Server);
                }
            }));
            builder.Services.AddSingleton<Heard>();
            builder.Services.AddGrpc();
            WebApplication app = builder.Build();
            app.MapGrpcService<CallsService>();
            await app.StartAsync(Ends);

            HttpMessageHandler handler = ours
                ? new HttpAsmHandler(new HttpAsmClientOptions { Workers = 1, Tls = new HttpAsmTlsOptions { TrustedRoots = [pki.Root] } })
                : new SocketsHttpHandler { SslOptions = { RemoteCertificateValidationCallback = (_, _, _, _) => true } };
            GrpcChannel channel = GrpcChannel.ForAddress($"{(tls ? "https" : "http")}://localhost:{port}", new GrpcChannelOptions
            {
                HttpHandler = handler,
                DisposeHttpClient = true,
                HttpVersion = quic ? HttpVersion.Version30 : null,
                HttpVersionPolicy = quic ? HttpVersionPolicy.RequestVersionExact : null,
            });
            return new Channel(app, pki, channel);
        }

        /// <summary>Closes the channel, its handler with it, and stops the server.</summary>
        /// <returns>The work.</returns>
        public async ValueTask DisposeAsync()
        {
            channel.Dispose();
            await app.StopAsync();
            await app.DisposeAsync();
            pki.Dispose();
        }
    }

    /// <summary>What the server's calls tell the test.</summary>
    internal sealed class Heard
    {
        /// <summary>Completed by a call that waited for its end, and heard it.</summary>
        public TaskCompletionSource End { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
    }

    /// <summary>The service's methods as a client names them, made by hand: messages of plain octets need no protobuf, and the tests no compiler for it.</summary>
    internal static class Calls
    {
        /// <summary>A message is its octets.</summary>
        private static readonly Marshaller<byte[]> Octets = Marshallers.Create(static message => message, static octets => octets);

        /// <summary>Gives the message back; its metadata before and behind.</summary>
        public static readonly Method<byte[], byte[]> Say = Make(MethodType.Unary, nameof(Say));

        /// <summary>As many messages as the request says.</summary>
        public static readonly Method<byte[], byte[]> Count = Make(MethodType.ServerStreaming, nameof(Count));

        /// <summary>How many messages came, and how long they were together.</summary>
        public static readonly Method<byte[], byte[]> Sum = Make(MethodType.ClientStreaming, nameof(Sum));

        /// <summary>Each message back as it comes; "enough" fails the call.</summary>
        public static readonly Method<byte[], byte[]> Talk = Make(MethodType.DuplexStreaming, nameof(Talk));

        /// <summary>Fails behind as many messages as the request says.</summary>
        public static readonly Method<byte[], byte[]> Fail = Make(MethodType.ServerStreaming, nameof(Fail));

        /// <summary>One message, and then nothing until the call is given up.</summary>
        public static readonly Method<byte[], byte[]> Wait = Make(MethodType.ServerStreaming, nameof(Wait));

        /// <summary>The same, for a client that may still talk.</summary>
        public static readonly Method<byte[], byte[]> WaitTalking = Make(MethodType.DuplexStreaming, nameof(WaitTalking));

        /// <summary>A method of the service.</summary>
        /// <param name="type">Who streams.</param>
        /// <param name="name">Its name.</param>
        /// <returns>It.</returns>
        private static Method<byte[], byte[]> Make(MethodType type, string name) => new(type, "httpasm.test.Calls", name, Octets, Octets);
    }

    /// <summary>The service as grpc-dotnet's server finds it: a base class that says which method of it answers which call, as protobuf's compiler writes one.</summary>
    [BindServiceMethod(typeof(CallsBase), nameof(Bind))]
    internal abstract class CallsBase
    {
        /// <summary>Answers <see cref="Calls.Say"/>.</summary>
        /// <param name="request">The message.</param>
        /// <param name="context">The call.</param>
        /// <returns>The answer.</returns>
        public abstract Task<byte[]> Say(byte[] request, ServerCallContext context);

        /// <summary>Answers <see cref="Calls.Count"/>.</summary>
        /// <param name="request">The message.</param>
        /// <param name="responseStream">Where the answers go.</param>
        /// <param name="context">The call.</param>
        /// <returns>The work.</returns>
        public abstract Task Count(byte[] request, IServerStreamWriter<byte[]> responseStream, ServerCallContext context);

        /// <summary>Answers <see cref="Calls.Sum"/>.</summary>
        /// <param name="requestStream">The messages.</param>
        /// <param name="context">The call.</param>
        /// <returns>The answer.</returns>
        public abstract Task<byte[]> Sum(IAsyncStreamReader<byte[]> requestStream, ServerCallContext context);

        /// <summary>Answers <see cref="Calls.Talk"/>.</summary>
        /// <param name="requestStream">The messages.</param>
        /// <param name="responseStream">Where the answers go.</param>
        /// <param name="context">The call.</param>
        /// <returns>The work.</returns>
        public abstract Task Talk(IAsyncStreamReader<byte[]> requestStream, IServerStreamWriter<byte[]> responseStream, ServerCallContext context);

        /// <summary>Answers <see cref="Calls.Fail"/>.</summary>
        /// <param name="request">The message.</param>
        /// <param name="responseStream">Where the answers go.</param>
        /// <param name="context">The call.</param>
        /// <returns>The work.</returns>
        public abstract Task Fail(byte[] request, IServerStreamWriter<byte[]> responseStream, ServerCallContext context);

        /// <summary>Answers <see cref="Calls.Wait"/>.</summary>
        /// <param name="request">The message.</param>
        /// <param name="responseStream">Where the answers go.</param>
        /// <param name="context">The call.</param>
        /// <returns>The work.</returns>
        public abstract Task Wait(byte[] request, IServerStreamWriter<byte[]> responseStream, ServerCallContext context);

        /// <summary>Answers <see cref="Calls.WaitTalking"/>.</summary>
        /// <param name="requestStream">The messages.</param>
        /// <param name="responseStream">Where the answers go.</param>
        /// <param name="context">The call.</param>
        /// <returns>The work.</returns>
        public abstract Task WaitTalking(IAsyncStreamReader<byte[]> requestStream, IServerStreamWriter<byte[]> responseStream, ServerCallContext context);

        /// <summary>Tells the server which method answers which call. It asks without a service, for the methods' names and types alone.</summary>
        /// <param name="binder">The server's.</param>
        /// <param name="service">Null: the server makes one for each call.</param>
        public static void Bind(ServiceBinderBase binder, CallsBase? service)
        {
            binder.AddMethod(Calls.Say, service is null ? null : new UnaryServerMethod<byte[], byte[]>(service.Say));
            binder.AddMethod(Calls.Count, service is null ? null : new ServerStreamingServerMethod<byte[], byte[]>(service.Count));
            binder.AddMethod(Calls.Sum, service is null ? null : new ClientStreamingServerMethod<byte[], byte[]>(service.Sum));
            binder.AddMethod(Calls.Talk, service is null ? null : new DuplexStreamingServerMethod<byte[], byte[]>(service.Talk));
            binder.AddMethod(Calls.Fail, service is null ? null : new ServerStreamingServerMethod<byte[], byte[]>(service.Fail));
            binder.AddMethod(Calls.Wait, service is null ? null : new ServerStreamingServerMethod<byte[], byte[]>(service.Wait));
            binder.AddMethod(Calls.WaitTalking, service is null ? null : new DuplexStreamingServerMethod<byte[], byte[]>(service.WaitTalking));
        }
    }

    /// <summary>The service.</summary>
    /// <param name="heard">What its calls tell the test.</param>
    internal sealed class CallsService(Heard heard) : CallsBase
    {
        /// <inheritdoc/>
        public override async Task<byte[]> Say(byte[] request, ServerCallContext context)
        {
            string asked = context.RequestHeaders.GetValue("x-asked") ?? "nothing";
            await context.WriteResponseHeadersAsync(new Metadata { { "x-before", $"before: {asked}" }, { "x-protocol", context.GetHttpContext().Request.Protocol } });
            context.ResponseTrailers.Add("x-behind", $"behind: {asked}");
            if (context.RequestHeaders.GetValueBytes("x-octets-bin") is { } octets)
            {
                context.ResponseTrailers.Add("x-octets-bin", octets);
            }

            return request;
        }

        /// <inheritdoc/>
        public override async Task Count(byte[] request, IServerStreamWriter<byte[]> responseStream, ServerCallContext context)
        {
            int count = int.Parse(request, CultureInfo.InvariantCulture);
            for (int i = 0; i < count; i++)
            {
                await responseStream.WriteAsync(Encoding.UTF8.GetBytes($"message {i}"), context.CancellationToken);
            }

            context.ResponseTrailers.Add("x-count", $"{count}");
        }

        /// <inheritdoc/>
        public override async Task<byte[]> Sum(IAsyncStreamReader<byte[]> requestStream, ServerCallContext context)
        {
            int count = 0, octets = 0;
            await foreach (byte[] message in requestStream.ReadAllAsync(context.CancellationToken))
            {
                count++;
                octets += message.Length;
            }

            return Encoding.UTF8.GetBytes($"{count} messages of {octets} octets");
        }

        /// <inheritdoc/>
        public override async Task Talk(IAsyncStreamReader<byte[]> requestStream, IServerStreamWriter<byte[]> responseStream, ServerCallContext context)
        {
            await foreach (byte[] message in requestStream.ReadAllAsync(context.CancellationToken))
            {
                if (message.AsSpan().SequenceEqual("enough"u8))
                {
                    throw new RpcException(new Status(StatusCode.ResourceExhausted, "I heard enough"));
                }

                await responseStream.WriteAsync(message, context.CancellationToken);
            }
        }

        /// <inheritdoc/>
        public override async Task Fail(byte[] request, IServerStreamWriter<byte[]> responseStream, ServerCallContext context)
        {
            for (int i = int.Parse(request, CultureInfo.InvariantCulture); i > 0; i--)
            {
                await responseStream.WriteAsync([1], context.CancellationToken);
            }

            throw new RpcException(new Status(StatusCode.NotFound, "no caf\u00e9 of that name"), new Metadata { { "x-reason", "1" } });
        }

        /// <inheritdoc/>
        public override Task Wait(byte[] request, IServerStreamWriter<byte[]> responseStream, ServerCallContext context) => WaitForTheEndAsync(responseStream, context);

        /// <inheritdoc/>
        public override Task WaitTalking(IAsyncStreamReader<byte[]> requestStream, IServerStreamWriter<byte[]> responseStream, ServerCallContext context) =>
            WaitForTheEndAsync(responseStream, context);

        /// <summary>One message, then nothing until the call is given up, which the test is told.</summary>
        /// <param name="responseStream">Where it goes.</param>
        /// <param name="context">The call.</param>
        /// <returns>The work.</returns>
        private async Task WaitForTheEndAsync(IServerStreamWriter<byte[]> responseStream, ServerCallContext context)
        {
            await responseStream.WriteAsync([1], context.CancellationToken);
            try
            {
                await Task.Delay(Timeout.Infinite, context.CancellationToken);
            }
            catch (OperationCanceledException)
            {
                heard.End.TrySetResult();
            }
        }
    }
}
