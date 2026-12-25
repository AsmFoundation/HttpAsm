using System.Net;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) What httpasm_upstream_create says of a proxy (ha_tunnel_create): each kind with everything it may name, and every way of
/// naming what it may not, half of something, or something no request could carry - refused there, before anything is dialled, so a
/// tunnel that begins can only fail at the proxy's end or behind it.
/// </summary>
public sealed unsafe class TunnelCreateTests
{
    /// <summary>-EINVAL and -EOPNOTSUPP.</summary>
    private const int Einval = -22, Eopnotsupp = -95;

    /// <summary>1 MiB: the longest value.</summary>
    private const int ValueMost = 1_048_576;

    /// <summary>A proxy of a kind as it should be, for a test to spoil.</summary>
    /// <param name="kind">The kind.</param>
    /// <param name="change">What the test changes in it, after everything else; null: nothing.</param>
    /// <param name="member">What its member speaks.</param>
    /// <param name="host">The origin's host, or null.</param>
    /// <param name="port">Its port.</param>
    /// <param name="authorization">The value, or null.</param>
    /// <param name="user">The user, or null.</param>
    /// <param name="password">The password, or null.</param>
    /// <param name="fields">CONNECT's fields.</param>
    /// <param name="proxyTls">TLS to the proxy, or null.</param>
    /// <param name="proxyName">Its name, or null.</param>
    /// <param name="originTls">The origin's TLS, or null.</param>
    /// <param name="options">What the test changes in the upstream's options, or null.</param>
    /// <returns>What create says.</returns>
    private static int Create(uint kind, Func<UpstreamProxy, UpstreamProxy>? change = null, uint member = UpstreamAbi.MemberPlain, string? host = "default",
        int port = -1, string? authorization = null, string? user = null, string? password = null, (string, string)[]? fields = null,
        HttpsClientConfig? proxyTls = null, string? proxyName = null, HttpsClientConfig? originTls = null, Func<UpstreamOptions, UpstreamOptions>? options = null)
    {
        bool forward = kind == TunnelAbi.Forward;
        using var upstream = new TunnelUpstream
        {
            Kind = kind, Proxies = [9], Member = member, Host = host == "default" ? forward ? null : "192.0.2.1" : host, Port = port >= 0 ? port : forward ? 0 : 443,
            Authorization = authorization, User = user, Password = password, Fields = fields ?? [], ProxyTls = proxyTls, ProxyName = proxyName, OriginTls = originTls,
            ChangeProxy = change, Change = options,
        };
        return upstream.Refusal();
    }

    /// <summary>Every kind as it may be: alone, and with everything it can carry at its longest.</summary>
    [Fact]
    public void TakesEachKindWithAllItMayName()
    {
        Platform.RequireLinuxX64();
        using var http1 = new HttpsClientConfig(["http/1.1"]);
        using var bare = new HttpsClientConfig();
        using var both = new HttpsClientConfig(["h2", "http/1.1"]);
        string longest = new('x', ValueMost), octet = new('u', 255);
        Assert.Equal(0, Create(TunnelAbi.Forward));
        Assert.Equal(0, Create(TunnelAbi.Forward, authorization: longest, proxyTls: http1, proxyName: "proxy.test"));
        Assert.Equal(0, Create(TunnelAbi.Connect));
        foreach (uint member in new[] { UpstreamAbi.MemberPlain, UpstreamAbi.MemberH2c, UpstreamAbi.MemberTls, UpstreamAbi.MemberTls | UpstreamAbi.MemberH2c })
        {
            HttpsClientConfig? origin = (member & UpstreamAbi.MemberTls) != 0 ? both : null;
            Assert.Equal(0, Create(TunnelAbi.Connect, member: member, host: "origin.test", port: 65535, authorization: "Basic x", originTls: origin, proxyTls: bare, proxyName: "proxy.test",
                fields: [("User-Agent", "a/1"), ("X", ""), ("X", new string('y', 5_000))], change: p => p with { OnTunnel = &Never, TunnelContext = 1 }));
            Assert.Equal(0, Create(TunnelAbi.Socks5Proxy, member: member, host: new string('h', 255), port: 1, user: octet, password: octet, originTls: origin));
            Assert.Equal(0, Create(TunnelAbi.Socks4AProxy, member: member, host: "origin.test", user: octet, originTls: origin));
        }

        Assert.Equal(0, Create(TunnelAbi.Connect, host: "[2001:db8::1]"));
        Assert.Equal(0, Create(TunnelAbi.Socks5Proxy, host: "[2001:db8::1]", user: "u"));
        Assert.Equal(0, Create(TunnelAbi.Socks4Proxy, user: "u"));
        Assert.Equal(0, Create(TunnelAbi.Socks4Proxy, host: "[::ffff:192.0.2.1]"));

        // A pointer whose length is 0 names nothing.
        Assert.Equal(0, Create(TunnelAbi.Forward, p => p with { Host = (byte*)1, User = (byte*)1, Password = (byte*)1, Fields = (HttpField*)1 }));
    }

    /// <summary>on_tunnel of an upstream that is never used.</summary>
    /// <param name="context">Unread.</param>
    /// <param name="upstream">Unread.</param>
    /// <param name="tunnel">Unread.</param>
    /// <param name="refusal">Unread.</param>
    /// <returns>0.</returns>
    [System.Runtime.InteropServices.UnmanagedCallersOnly(CallConvs = [typeof(System.Runtime.CompilerServices.CallConvCdecl)])]
    private static int Never(nint context, nint upstream, ulong tunnel, ClientResponse* refusal) => 0;

    /// <summary>What a kind does not have, or has only half of.</summary>
    [Fact]
    public void RefusesWhatAKindDoesNotHave()
    {
        Platform.RequireLinuxX64();
        using var http1 = new HttpsClientConfig(["http/1.1"]);
        const uint forward = TunnelAbi.Forward, connect = TunnelAbi.Connect;
        foreach (uint kind in new uint[] { 0, 6, 7, 0x8000_0000, 0xFFFF_FFFF })
        {
            Assert.Equal(Einval, Create(connect, p => p with { Kind = kind }));
        }

        foreach (uint kind in new[] { forward, connect, TunnelAbi.Socks4Proxy, TunnelAbi.Socks4AProxy, TunnelAbi.Socks5Proxy })
        {
            Assert.Equal(0, Create(kind));
            Assert.Equal(Einval, Create(kind, p => p with { Reserved = 1 }));
            Assert.Equal(Einval, Create(kind, p => p with { Host = null, HostLength = 1 }));                // a length, and nowhere to read it
            Assert.Equal(Einval, Create(kind, p => p with { Authorization = null, AuthorizationLength = 1 }));
            Assert.Equal(Einval, Create(kind, p => p with { User = null, UserLength = 1 }));
            Assert.Equal(Einval, Create(kind, p => p with { Password = null, PasswordLength = 1 }));
            Assert.Equal(Einval, Create(kind, p => p with { Fields = null, FieldCount = 1 }));
        }

        // FORWARD: no origin - each request has its own -, no user, no fields, nobody to ask; HTTP/1.1 in the clear, to every member.
        Assert.Equal(Einval, Create(forward, host: "origin.test"));
        Assert.Equal(Einval, Create(forward, port: 80));
        Assert.Equal(Einval, Create(forward, user: "u"));
        Assert.Equal(Einval, Create(forward, fields: [("User-Agent", "x")]));
        Assert.Equal(Einval, Create(forward, p => p with { OnTunnel = &Never }));
        Assert.Equal(Einval, Create(forward, p => p with { TunnelContext = 1 }));
        Assert.Equal(Einval, Create(forward, member: UpstreamAbi.MemberH2c));
        Assert.Equal(Einval, Create(forward, member: UpstreamAbi.MemberTls, originTls: http1));

        // CONNECT: both halves of an origin, no user.
        Assert.Equal(Einval, Create(connect, host: null));
        Assert.Equal(Einval, Create(connect, port: 0));
        Assert.Equal(Einval, Create(connect, host: null, port: 0));
        Assert.Equal(Einval, Create(connect, port: 65536));
        Assert.Equal(Einval, Create(connect, port: 65536 + 80));
        Assert.Equal(Einval, Create(connect, p => p with { Port = 0xFFFF_FFFF }));
        Assert.Equal(Einval, Create(connect, user: "u"));
        Assert.Equal(Einval, Create(connect, p => p with { Password = (byte*)1, PasswordLength = 1 }));

        // SOCKS: an origin too; no value, no fields, no TLS, nobody to ask.
        foreach (uint kind in new[] { TunnelAbi.Socks4Proxy, TunnelAbi.Socks4AProxy, TunnelAbi.Socks5Proxy })
        {
            Assert.Equal(Einval, Create(kind, host: null));
            Assert.Equal(Einval, Create(kind, port: 0));
            Assert.Equal(Einval, Create(kind, port: 65536));
            Assert.Equal(Einval, Create(kind, port: 65536 + 80));                       // (80, to whoever keeps 16 bits of it)
            Assert.Equal(Einval, Create(kind, authorization: "Basic x"));
            Assert.Equal(Einval, Create(kind, fields: [("User-Agent", "x")]));
            Assert.Equal(Einval, Create(kind, proxyTls: http1));
            Assert.Equal(Einval, Create(kind, proxyName: "proxy.test"));
            Assert.Equal(Einval, Create(kind, p => p with { OnTunnel = &Never }));
            Assert.Equal(Einval, Create(kind, p => p with { TunnelContext = 1 }));
        }
    }

    /// <summary>What no request, and no SOCKS message, could say: an origin that is none, a field the writer owns or cannot write, a
    /// Proxy-Authorization among the fields, where it would not be wiped, a value with an octet no field may hold.</summary>
    [Fact]
    public void RefusesWhatNoRequestCouldSay()
    {
        Platform.RequireLinuxX64();
        const uint connect = TunnelAbi.Connect;
        foreach (string host in new[] { "a b", "user@h", "h/x", "[::1", "::1]", "[::1]:80", "a\r\nb", "h?", "h#", "%4", "a\0b", new string('h', 256) })
        {
            Assert.Equal(Einval, Create(connect, host: host));
        }

        foreach (string host in new[] { "a b", "fe80::1%eth0", "[192.0.2.1]", "a:80", "a\0b", new string('h', 256) })
        {
            Assert.Equal(Einval, Create(TunnelAbi.Socks5Proxy, host: host));
            Assert.Equal(Einval, Create(TunnelAbi.Socks4AProxy, host: host));
        }

        Assert.Equal(Einval, Create(TunnelAbi.Socks4Proxy, host: "origin.test"));
        Assert.Equal(Einval, Create(TunnelAbi.Socks4Proxy, host: "[2001:db8::1]"));
        Assert.Equal(Einval, Create(TunnelAbi.Socks4AProxy, host: "[2001:db8::1]"));
        Assert.Equal(Einval, Create(TunnelAbi.Socks4AProxy, host: "origin.test", user: "u", password: "p"));
        Assert.Equal(Einval, Create(TunnelAbi.Socks4AProxy, host: "origin.test", user: "a\0b"));
        Assert.Equal(Einval, Create(TunnelAbi.Socks5Proxy, password: "nobody's"));
        Assert.Equal(Einval, Create(TunnelAbi.Socks5Proxy, user: new string('u', 256)));
        Assert.Equal(Einval, Create(TunnelAbi.Socks5Proxy, user: "u", password: new string('p', 256)));

        foreach ((string, string) field in new[]
                 {
                     ("Host", "other"), ("Content-Length", "0"), ("Transfer-Encoding", "chunked"), ("Connection", "close"), ("Proxy-Connection", "keep-alive"), ("Bad Name", "x"),
                     ("", "x"), ("X", "a\r\nY: b"), ("X", " x"), ("Proxy-Authorization", "Basic x"), ("proxy-authorizatION", "Basic x"),
                 })
        {
            Assert.Equal(Einval, Create(connect, fields: [("User-Agent", "x"), field]));
        }

        foreach (string value in new[] { " x", "x ", "\tx", "x\t", "a\r\nX: y", "a\nb", "a\rb", "a\0b", "a\u007Fb", "\u0001", "x\u001F", new string('x', ValueMost + 1) })
        {
            Assert.Equal(Einval, Create(connect, authorization: value));
            Assert.Equal(Einval, Create(TunnelAbi.Forward, authorization: value));
        }

        Assert.Equal(0, Create(connect, authorization: "a\tb \u00FC"));
    }

    /// <summary>TLS to the proxy: a configuration init never filled, one that offers h2 - which a proxy is not spoken to in here -, options without
    /// a configuration, with a session or early data.</summary>
    [Fact]
    public void RefusesTlsNoProxyIsSpokenToOver()
    {
        Platform.RequireLinuxX64();
        using var http1 = new HttpsClientConfig(["http/1.1"]);
        using var h2 = new HttpsClientConfig(["http/1.1", "h2"]);
        TlsClientConfig unfilled = default;
        TlsClientOptions early = new() { Flags = TlsEngine.ResumeEarlyData };
        byte session = 1;
        TlsClientOptions resumed = new() { Session = &session, SessionLength = 1 };
        TlsClientConfig* none = &unfilled;
        TlsClientOptions* tooEarly = &early, again = &resumed;
        foreach (uint kind in new[] { TunnelAbi.Forward, TunnelAbi.Connect })
        {
            Assert.Equal(0, Create(kind, proxyTls: http1));
            Assert.Equal(Einval, Create(kind, p => p with { Tls = none }));
            Assert.Equal(Einval, Create(kind, proxyTls: h2));
            Assert.Equal(Einval, Create(kind, proxyName: "proxy.test"));
            Assert.Equal(Einval, Create(kind, p => p with { TlsOptions = tooEarly }, proxyTls: http1));
            Assert.Equal(Einval, Create(kind, p => p with { TlsOptions = again }, proxyTls: http1));
        }
    }

    /// <summary>HTTP/3 goes through none of these proxies, and is told so by a code of its own, whatever the kind; an upstream that asks for a
    /// proxy and a member that is wrong by itself hears of the member.</summary>
    [Fact]
    public void SaysThatHttp3PassesNone()
    {
        Platform.RequireLinuxX64();
        using var quic = new H3UpstreamConfig();
        using var tls = new HttpsClientConfig(["h2", "http/1.1"]);
        foreach (uint kind in new[] { TunnelAbi.Forward, TunnelAbi.Connect, TunnelAbi.Socks4Proxy, TunnelAbi.Socks4AProxy, TunnelAbi.Socks5Proxy })
        {
            Assert.Equal(Eopnotsupp, Create(kind, member: UpstreamAbi.MemberH3, options: o => o with { Quic = quic.Config }));
            Assert.Equal(Eopnotsupp, Create(kind, member: UpstreamAbi.MemberRaced, originTls: tls, options: o => o with { Quic = quic.Config }));
            Assert.Equal(Einval, Create(kind, member: 8));
        }
    }

    /// <summary>A head longer than the first room for it - a hundred fields, one of 5,000 octets - goes out whole, with the value behind it, however
    /// often create had to begin again.</summary>
    [Fact]
    public void WritesAHeadOfAnyLength()
    {
        Platform.RequireLinuxX64();
        (string, string)[] fields = [("X-Long", new string('y', 5_000)), .. Enumerable.Range(0, 99).Select(i => ($"X-{i}", $"value {i}"))];
        using var origin = new EchoOrigin(Spoken.Http1);
        using var proxy = ScriptedProxy.Tunnels(origin.Port);
        using var upstream = new TunnelUpstream { Proxies = [proxy.Port], Host = "origin.test", Port = 443, Fields = fields, Authorization = "Basic x" }.Open();
        using var engine = new H2Engine();
        H2Call call = engine.Send(upstream.Pointer, "GET", "/");
        call.Wait();
        Assert.Equal((0, 200), (call.Error, call.Status));
        Assert.Equal("CONNECT origin.test:443 HTTP/1.1\r\nHost: origin.test:443\r\n" + string.Concat(fields.Select(f => $"{f.Item1}: {f.Item2}\r\n")) + "Proxy-Authorization: Basic x",
            Assert.Single(proxy.Heads));
    }
}
