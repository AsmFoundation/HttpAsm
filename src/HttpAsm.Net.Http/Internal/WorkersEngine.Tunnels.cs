using System.Buffers;
using System.Net.Http;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using HttpAsm.Net.Http.Interop;
using HttpAsm.Net.Http.Stages;

namespace HttpAsm.Net.Http.Internal;

// (C5) The engine behind a proxy: an upstream whose member is the proxy, and the questions that its tunnels ask. The library dials by itself, for
// several requests at once and for none of them in particular, so what an HTTP proxy wants to know before it opens a tunnel is asked here, by the
// upstream, and not by a request.
internal sealed partial class WorkersEngine
{
    /// <summary>The most octets that a tunnel's texts have each: the origin's host, a SOCKS user's name and password.</summary>
    internal const int TunnelTextMost = 255;

    /// <summary>What a field's value may be made of that is US-ASCII, as the library judges it (RFC 9110 5.5).</summary>
    private static readonly SearchValues<char> s_inValue = SearchValues.Create([.. Enumerable.Range(' ', '~' - ' ' + 1).Select(c => (char)c), '\t']);

    /// <summary>Cancelled once every worker has ended (<see cref="End"/>), and not when the handler is disposed, whose requests go on and may need another tunnel: a program's credentials that still think about an answer then do so for nobody. Never
    /// disposed, for they may still hold its token.</summary>
    private readonly CancellationTokenSource _unasked = new();

    /// <summary>httpasm_upstream_create for an origin behind a proxy: <paramref name="options"/> as they are for the origin itself, and the way to it.</summary>
    /// <param name="way">The way.</param>
    /// <param name="request">The request that makes the upstream: its User-Agent goes to an HTTP proxy with every CONNECT of this upstream.</param>
    /// <param name="kept">What is made for the origin: an https proxy's TLS options go there, whatever comes of the upstream.</param>
    /// <param name="options">The options, whole but for the proxy.</param>
    /// <param name="error">-errno on failure.</param>
    /// <returns>The upstream, or 0.</returns>
    /// <exception cref="HttpRequestException">(An https proxy) The system's trust anchors did not load.</exception>
    /// <exception cref="InvalidOperationException">(An https proxy) A trusted root is no anchor the library can use.</exception>
    /// <remarks>.NET's handler sends the User-Agent that it saw last, here it is the first: the library writes the CONNECT once.</remarks>
    private unsafe nint CreateBehind(ProxyWay way, HttpRequestMessage request, KeptUpstream kept, HttpAsmUpstreamOptions* options, int* error)
    {
        var server = way.Proxy;
        var proxy = new HttpAsmUpstreamProxy { Kind = way.Kind, Port = way.Port };
        if (server.Tls)
        {
            // Kept by pointer, both, as the origin's own are. The configuration is the setup's, which outlives the upstreams, and offers http/1.1, which is what a proxy is asked in.
            proxy.Tls = (nint)TlsSetup().Config;
            proxy.TlsOptions = kept.ProxyOptions = TlsClient.HostOptions(server.Host, server.HostIsAddress);
        }
        var asks = way.IsTunnel && server.Answers is not null;
        if (asks)
        {
            proxy.OnTunnel = (nint)(delegate* unmanaged[Cdecl]<nint, nint, ulong, HttpAsmClientResponse*, int>)&OnTunnel;
            proxy.TunnelContext = Self();
        }
        // The library copies what the pointers name: the room is this call's, and what was secret in it is wiped at its end.
        var room = stackalloc byte[3 * TunnelTextMost];
        var agent = way.Kind == Native.ProxyConnect ? UserAgentOf(request) : null;
        try
        {
            proxy.Host = Text(way.Host, room, out proxy.HostLength);
            proxy.User = Text(way.User, room + TunnelTextMost, out proxy.UserLength);
            proxy.Password = Text(way.Password, room + 2 * TunnelTextMost, out proxy.PasswordLength);
            nint upstream;
            fixed (byte* name = "User-Agent"u8)
            fixed (byte* value = agent)
            {
                var field = new HttpAsmField { Name = name, NameLength = (uint)"User-Agent"u8.Length, Value = value, ValueLength = (uint)(agent?.Length ?? 0) };
                if (agent is not null)
                {
                    proxy.Fields = &field;
                    proxy.FieldCount = 1;
                }
                options->Proxy = &proxy;
                upstream = Native.UpstreamCreate(options, error);
            }
            if (upstream != 0 && asks)
                _calling[upstream] = kept;
            return upstream;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(new Span<byte>(room + TunnelTextMost, 2 * TunnelTextMost));
        }

        // A text's octets written into its room: UTF-8, as .NET's handler tells a SOCKS server its user (a host is ASCII).
        static byte* Text(string? text, byte* room, out uint length)
        {
            length = text is null ? 0 : (uint)Encoding.UTF8.GetBytes(text, new Span<byte>(room, TunnelTextMost));
            return length == 0 ? null : room;
        }
    }

    /// <summary>A request's User-Agent for a CONNECT: as the request's own field goes out, without the blanks around it (RequestScratch).</summary>
    /// <param name="request">The request.</param>
    /// <returns>Its octets, without the blanks around them, as the request itself has it (<see cref="RequestScratch"/>); null for a request without one, or with one that no request may have: that request is refused for it at its post,
    /// in words of its own, and its upstream then stands without.</returns>
    private static byte[]? UserAgentOf(HttpRequestMessage request)
    {
        if (!request.Headers.NonValidated.TryGetValues("User-Agent", out var values))
            return null;
        var agent = values.ToString().AsSpan().Trim(" \t");
        // (a tab may stand inside a value, and is the one control character that may)
        return agent.Length > 0 && agent.IndexOfAnyExcept(s_inValue) < 0 ? Encoding.ASCII.GetBytes(agent.ToString()) : null;
    }

    /// <summary>This engine as a callback's context, made at its first use: weak, so that a handler its owner forgot is not kept alive by it.</summary>
    /// <returns>The context, valid until <see cref="End"/> has seen every worker end.</returns>
    private nint Self()
    {
        lock (_tlsGate)
        {
            if (!_self.IsAllocated)
                _self = GCHandle.Alloc(this, GCHandleType.Weak);
            return GCHandle.ToIntPtr(_self);
        }
    }

    /// <summary>
    /// on_tunnel (httpasm.h), on a worker: a CONNECT is about to be sent, and an upstream's proxy may have to be told who asks; or a dial that asked is
    /// over. Never throws into the worker, and never keeps it: what takes time is answered from .NET's pool.
    /// </summary>
    /// <param name="context">The engine (<see cref="Self"/>).</param>
    /// <param name="upstream">The upstream that dials.</param>
    /// <param name="tunnel">The question's number; 0: no question, the dial is over.</param>
    /// <param name="answer">The proxy's answer to the CONNECT before, or the dial's end, valid for this call; null for a dial's first CONNECT.</param>
    /// <returns>For a question 1: <see cref="Authorize"/> says it, now or later; 0: nobody does - a first CONNECT goes without, a refusal stands. For an
    /// end as <see cref="DialEnded"/>.</returns>
    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static unsafe int OnTunnel(nint context, nint upstream, ulong tunnel, HttpAsmClientResponse* answer)
    {
        try
        {
            if (GCHandle.FromIntPtr(context).Target is not WorkersEngine engine || !engine._calling.TryGetValue(upstream, out var pool) || pool.Origin.Way is not { } way)
                return 0;
            return tunnel == 0 ? DialEnded(way, answer) : answer is null ? engine.AskFirst(way, tunnel) : engine.AskAgain(way, tunnel, answer);
        }
        catch (Exception)
        {
            // Of a question: nobody answers it. Of an end: a proxy whose proof could not be judged has proved nothing.
            return tunnel == 0 ? 1 : 0;
        }
    }

    /// <summary>The end of a dial that asked: told to who answered it, which lets go of what it kept for it and judges the answer that opened the tunnel.</summary>
    /// <param name="way">The way.</param>
    /// <param name="answer">The end: the last question's number, and the 2xx with its fields or the status 0.</param>
    /// <returns>0: the tunnel is used, or there is none; 1: it is not, and its requests fail (<see cref="HttpRequestError.UserAuthenticationError"/>).</returns>
    private static unsafe int DialEnded(ProxyWay way, HttpAsmClientResponse* answer)
    {
        if (way.Proxy.Over is not { } over)
            return 0;
        ref var head = ref answer->Head;
        return over(new TunnelEnd(head.Connection, head.Status, Values(ref head, "Proxy-Authenticate"u8), Values(ref head, "Proxy-Authentication-Info"u8))) ? 0 : 1;
    }

    /// <summary>Copies a field's values out of an answer of the proxy's, for its memory is gone after the call that brought it.</summary>
    /// <param name="head">The answer's head.</param>
    /// <param name="name">The field's name, in any case.</param>
    /// <returns>Each field's octets, in their order; none without any.</returns>
    private static unsafe byte[][] Values(ref HttpAsmResponseHead head, ReadOnlySpan<byte> name)
    {
        var values = new List<byte[]>();
        for (var i = 0; i < head.FieldCount; i++)
        {
            ref var field = ref head.Fields[i];
            if (Ascii.EqualsIgnoreCase(new ReadOnlySpan<byte>(field.Name, (int)field.NameLength), name))
                values.Add(new ReadOnlySpan<byte>(field.Value, (int)field.ValueLength).ToArray());
        }
        return [.. values];
    }

    /// <summary>A dial's first CONNECT: what the proxy's credentials know already goes with it, which saves the refusal.</summary>
    /// <param name="way">The way.</param>
    /// <param name="tunnel">The question's number.</param>
    /// <returns>As <see cref="OnTunnel"/>.</returns>
    private int AskFirst(ProxyWay way, ulong tunnel)
    {
        var answer = way.Proxy.Answers!(new TunnelQuestion(way.Target, tunnel, 0, 0, [], false, []), _unasked.Token);
        if (answer.IsCompletedSuccessfully)
            return answer.Result is { } value && Authorize(tunnel, value) ? 1 : 0;
        // It is not there at once, against the rule (AnswerTunnelAsync's remarks), or it failed: the dial waits for what becomes of it.
        _ = AnswerAsync(way, tunnel, answer);
        return 1;
    }

    /// <summary>A CONNECT after a refusal: the proxy's answer copied, for it is gone after this call, and the credentials asked on .NET's pool.</summary>
    /// <param name="way">The way.</param>
    /// <param name="tunnel">The question's number.</param>
    /// <param name="refusal">The proxy's answer.</param>
    /// <returns>As <see cref="OnTunnel"/>: 0 for any status but 407, which no name and no password would change.</returns>
    private unsafe int AskAgain(ProxyWay way, ulong tunnel, HttpAsmClientResponse* refusal)
    {
        ref var head = ref refusal->Head;
        if (head.Status != 407)
        {
            // Nobody has anything to say to it, but whoever keeps something for the dial has to hear of the question all the same: the library has given it a number, and the dial's end names it by that one alone. It
            // computes nothing and asks nobody, so it may be told here, on the worker. (Until 2026-12-25 it was not, and each dial that was refused so - 502, an origin that the proxy cannot reach - stayed for good.)
            _ = way.Proxy.Answers!(new TunnelQuestion(way.Target, tunnel, head.Connection, head.Status, [], false, []), _unasked.Token).IsCompleted;
            return 0;
        }
        var room = stackalloc byte[Native.EndPointMost];
        var endPoint = new ReadOnlySpan<byte>(room, Native.UpstreamEndPoint(refusal, room)).ToArray();
        var question = new TunnelQuestion(way.Target, tunnel, head.Connection, head.Status, Values(ref head, "Proxy-Authenticate"u8), (head.Flags & Native.HeadKeepAlive) != 0, endPoint);
        // (the flow of whoever sent a request last on this thread is none of the credentials')
        ThreadPool.UnsafeQueueUserWorkItem(static s => _ = s.engine.AnswerAsync(s.way, s.question), (engine: this, way, question), preferLocal: false);
        return 1;
    }

    /// <summary>Asks a proxy's credentials for what follows a refusal, on .NET's pool: they may take their time, and may be a program's own.</summary>
    /// <param name="way">The way.</param>
    /// <param name="question">The question.</param>
    /// <returns>The work, which never fails.</returns>
    private Task AnswerAsync(ProxyWay way, TunnelQuestion question)
    {
        ValueTask<byte[]?> answer;
        try
        {
            answer = way.Proxy.Answers!(question, _unasked.Token);
        }
        catch (Exception e)
        {
            answer = ValueTask.FromException<byte[]?>(e);
        }
        return AnswerAsync(way, question.Number, answer);
    }

    /// <summary>Gives a dial the answer it waits for, once it is there: the value, or none, and then the refusal stands.</summary>
    /// <param name="way">The way.</param>
    /// <param name="tunnel">The question's number.</param>
    /// <param name="answer">The answer on its way.</param>
    /// <returns>The work, which never fails: what the credentials threw is kept for the requests to throw (<see cref="ProxyServer.Failure"/>).</returns>
    private async Task AnswerAsync(ProxyWay way, ulong tunnel, ValueTask<byte[]?> answer)
    {
        byte[]? value = null;
        try
        {
            value = await answer.ConfigureAwait(false);
            way.Proxy.Failure = null;
        }
        catch (Exception e)
        {
            // Before the dial hears that there is no answer: its requests look for the cause as they fail.
            way.Proxy.Failure = e;
        }
        // A value that the library does not take (no field may have it, or there is no memory) leaves the dial waiting to the end of its window: say none.
        if (!Authorize(tunnel, value) && value is not null)
            Authorize(tunnel, null);
    }

    /// <summary>
    /// The answer to a question (httpasm_upstream_tunnel_authorize), from any thread, and the value wiped: the library has its own copy, which it wipes
    /// as well. A dial that waits no more takes nothing.
    /// </summary>
    /// <param name="tunnel">The question's number.</param>
    /// <param name="value">Proxy-Authorization's value; null: none.</param>
    /// <returns>False when the library did not take it, and the dial goes on waiting.</returns>
    /// <remarks>It holds the engine for as long as it takes, and not before: the credentials may think about an answer for longer than anybody waits for it.</remarks>
    private unsafe bool Authorize(ulong tunnel, byte[]? value)
    {
        try
        {
            // (Mutation testing: without this the library refuses the value too, for it is given no server then. It matters in the one moment in which the engine ends.)
            if (!_pools.TryHold())
                return true;                                        // the engine has ended: nobody waits
            try
            {
                fixed (byte* octets = value)
                    return Native.UpstreamTunnelAuthorize(_server, tunnel, octets, (nuint)(value?.Length ?? 0)) is 0 or Ecanceled;
            }
            finally
            {
                _pools.LetGo();
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(value);
        }
    }
}
