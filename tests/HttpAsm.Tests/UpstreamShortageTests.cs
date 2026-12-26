using System.Diagnostics;
using System.Net.Http;
using System.Net.Sockets;
using HttpAsm.Net.Http;
using HttpAsm.Net.Http.Internal;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) A request for which there is no socket: this process has as many files open as it may (EMFILE), its machine as many as it can (ENFILE), or the system no buffers for another one (ENOBUFS). Nobody was asked, so nobody
/// refused, and that is what the request hears. (<see cref="KernelShortage"/> takes the sockets from one engine alone. What a request hears for which there is no memory is tests/native/relay's.)
/// </summary>
public sealed unsafe class UpstreamShortageTests
{
    /// <summary>EMFILE.</summary>
    private const int Emfile = -24;

    /// <summary>ENFILE.</summary>
    private const int Enfile = -23;

    /// <summary>ENOBUFS.</summary>
    private const int Enobufs = -105;

    /// <summary>
    /// Where a failed dial fails its request, as in HttpAsmHandler, this one does too, at once and with what was missing, whatever the request was to go over. (Until 2026-12-27 it waited for five seconds, and heard then of a refusal.)
    /// </summary>
    /// <param name="member">What the member speaks: the HTTPASM_UPSTREAM_MEMBER_* flags.</param>
    /// <param name="error">What socket() fails with.</param>
    [Theory]
    [InlineData(UpstreamAbi.MemberPlain, Emfile)]
    [InlineData(UpstreamAbi.MemberPlain, Enfile)]
    [InlineData(UpstreamAbi.MemberPlain, Enobufs)]
    [InlineData(UpstreamAbi.MemberH2c, Emfile)]
    [InlineData(UpstreamAbi.MemberTls, Emfile)]
    [InlineData(UpstreamAbi.MemberH3, Emfile)]
    [InlineData(UpstreamAbi.MemberRaced, Emfile)]
    public void FailsAtOnceWithWhatIsMissing(uint member, int error)
    {
        Platform.RequireLinuxX64();
        (int told, long took) = Ask(member, error, o => o);
        Assert.Equal(DialError.Of(error), told);
        Assert.True(took < 2_000, $"it took {took} ms");
    }

    /// <summary>
    /// Elsewhere, as in the reverse proxy, the request waits and is tried every 250 ms, for a descriptor may be there again soon. None is for all of try_duration_ms (300 here), so it hears what was missing to the last.
    /// </summary>
    /// <param name="member">What the member speaks.</param>
    [Theory]
    [InlineData(UpstreamAbi.MemberPlain)]
    [InlineData(UpstreamAbi.MemberH2c)]
    public void WaitsAndSaysThenWhatWasMissing(uint member)
    {
        Platform.RequireLinuxX64();
        (int told, long took) = Ask(member, Emfile, o => o with { Flags = 0, TryDurationMs = 300 });
        Assert.Equal(DialError.Of(Emfile), told);
        Assert.InRange(took, 250, 4_000);
    }

    /// <summary>With a proxy in the way it is not the proxy that failed: the error has no HTTPASM_ERROR_PROXY in it, by which a client would pass this one over and go to the next.</summary>
    /// <param name="flags">The upstream's flags: HTTPASM_UPSTREAM_FAIL_FAST or none.</param>
    [Theory]
    [InlineData(UpstreamAbi.FailFast)]
    [InlineData(0u)]
    public void BlamesNoProxy(uint flags)
    {
        Platform.RequireLinuxX64();
        using var upstream = new TunnelUpstream { Proxies = [1], Change = o => o with { Flags = flags, TryDurationMs = 300 } }.Open();
        using H2Engine engine = KernelShortage.Under(Emfile, () => new H2Engine());
        H2Call call = engine.Send(upstream.Pointer, "GET", "/");
        call.Wait(10_000);
        Assert.Equal(DialError.Of(Emfile), call.Error);
    }

    /// <summary>What a program catches: a failed connection, with the socket's own word inside, which .NET has for it as well, and a message that names the limit. (The blocking engine dials on a thread of .NET's pool, which is not under the
    /// filter: <see cref="NamesEachInTheHandlersWords"/>.)</summary>
    [Fact]
    public void TellsTheProgramOfItsLimit()
    {
        Platform.RequireLinuxX64();
        var clock = Stopwatch.StartNew();
        Exception failure = KernelShortage.Under(Emfile, () =>
        {
            using var client = new HttpClient(new HttpAsmHandler(new HttpAsmClientOptions { Engine = HttpAsmClientEngine.Workers }));
            return Record.Exception(() => client.Send(new HttpRequestMessage(HttpMethod.Get, "http://127.0.0.1:1/"), TestContext.Current.CancellationToken))!;
        });
        Assert.True(failure is HttpRequestException { HttpRequestError: HttpRequestError.ConnectionError, InnerException: SocketException { SocketErrorCode: SocketError.TooManyOpenSockets } }, $"{failure}");
        Assert.Contains("EMFILE", failure.Message);
        Assert.True(clock.ElapsedMilliseconds < 4_000, $"it took {clock.ElapsedMilliseconds} ms");
    }

    /// <summary>Each in the handler's words, from the errno alone, as the blocking client's connect returns it.</summary>
    /// <param name="error">The errno.</param>
    /// <param name="name">Its name, which the message has.</param>
    /// <param name="inside">.NET's name for it.</param>
    [Theory]
    [InlineData(Emfile, "EMFILE", SocketError.TooManyOpenSockets)]
    [InlineData(Enfile, "ENFILE", SocketError.TooManyOpenSockets)]
    [InlineData(Enobufs, "ENOBUFS", SocketError.NoBufferSpaceAvailable)]
    public void NamesEachInTheHandlersWords(int error, string name, SocketError inside)
    {
        Exception failure = Errors.Failure(Errors.OfDial(error), "a connect");
        Assert.True(failure is HttpRequestException { HttpRequestError: HttpRequestError.ConnectionError, InnerException: SocketException socket } && socket.SocketErrorCode == inside, $"{failure}");
        Assert.Contains(name, failure.Message);
    }

    /// <summary>One request of an engine that gets no socket.</summary>
    /// <param name="member">What the member speaks.</param>
    /// <param name="error">What socket() fails with.</param>
    /// <param name="change">Changes the upstream's options, which fail fast unless told otherwise.</param>
    /// <returns>What the request heard, and after how many milliseconds.</returns>
    private static (int Told, long Took) Ask(uint member, int error, Func<UpstreamOptions, UpstreamOptions> change)
    {
        using var quic = new H3UpstreamConfig();
        using var tls = new HttpsClientConfig(["h2", "http/1.1"]);
        bool overQuic = (member & UpstreamAbi.MemberH3) != 0, overTls = (member & UpstreamAbi.MemberTls) != 0;
        nint upstream = quic.Upstream(1, o =>
        {
            o.Members->Flags = member;
            return change(o with { Quic = overQuic ? o.Quic : null, Tls = overTls ? tls.Pointer : null, TlsOptions = overQuic || overTls ? o.TlsOptions : null });
        });
        try
        {
            using H2Engine engine = KernelShortage.Under(error, () => new H2Engine());
            var clock = Stopwatch.StartNew();
            H2Call call = engine.Send(upstream, "GET", "/");
            call.Wait(10_000);
            return (call.Error, clock.ElapsedMilliseconds);
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }
}
