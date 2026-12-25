using System.Net;
using System.Reflection;
using HttpAsm.Net.Http;
using HttpAsm.Net.Http.Internal;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) The settings themselves, apart from what they do: <see cref="HttpAsmClientOptions"/>' copies, and
/// <see cref="SocketsHttpHandlerOptions"/>, which gives .NET's names to the same settings. .NET's own <see cref="SocketsHttpHandler"/> is the
/// reference for every name, type and default. These need no library and run on every platform.
/// </summary>
public sealed class HttpClientSettingsTests
{
    /// <summary>A value that no setting of its type has by default, so that a copy which forgot it shows: found by the property's type, so a
    /// setting added later is covered without a word here, or fails this method for want of a value.</summary>
    /// <param name="property">The setting.</param>
    /// <returns>The value.</returns>
    /// <exception cref="InvalidOperationException">A setting of a type nobody gave a value for.</exception>
    private static object Unusual(PropertyInfo property) => property.PropertyType switch
    {
        { } t when t == typeof(int) => 7,
        { } t when t == typeof(bool) => !(bool)property.GetValue(Activator.CreateInstance(property.DeclaringType!))!,
        { } t when t == typeof(TimeSpan) => TimeSpan.FromSeconds(77),
        { } t when t == typeof(HttpAsmClientEngine) => HttpAsmClientEngine.Blocking,
        { } t when t == typeof(HttpAsmIoBackend) => TestServer.UringRun ? HttpAsmIoBackend.Epoll : HttpAsmIoBackend.IoUring,
        { } t when t == typeof(HttpKeepAlivePingPolicy) => HttpKeepAlivePingPolicy.WithActiveRequests,
        { } t when t == typeof(DecompressionMethods) => DecompressionMethods.Brotli,
        { } t when t == typeof(HttpAsmCookies) => new HttpAsmCookies(),
        { } t when t == typeof(ICredentials) => new NetworkCredential("a user", "a password"),
        { } t when t == typeof(IWebProxy) => new WebProxy("http://proxy.example:3128"),
        { } t when t == typeof(HttpAsmTlsOptions) => new HttpAsmTlsOptions { AllowTlsResume = false },
        _ => throw new InvalidOperationException($"{property.Name}: give Unusual a value of {property.PropertyType.Name}"),
    };

    /// <summary>The settings a caller can set, of either class.</summary>
    /// <param name="type">The class.</param>
    /// <returns>Its settable public properties.</returns>
    private static IEnumerable<PropertyInfo> Settings(Type type) => type.GetProperties(BindingFlags.Public | BindingFlags.Instance).Where(p => p.CanWrite);

    /// <summary>A handler's copy holds every setting as the program made it - a setting that <c>Clone</c> forgets would be ignored without a
    /// word -, and holds it still when the program changes its own afterwards.</summary>
    [Fact]
    public void CopiesEverySetting()
    {
        var made = new HttpAsmClientOptions();
        var values = Settings(typeof(HttpAsmClientOptions)).ToDictionary(p => p, Unusual);
        foreach (var (property, value) in values)
            property.SetValue(made, value);
        var copy = made.Clone();
        foreach (var (property, value) in values)
        {
            if (property.PropertyType == typeof(HttpAsmTlsOptions))
                Assert.False(copy.Tls.AllowTlsResume);          // (its octets are read into an object of the copy's own)
            else
                Assert.True(Equals(value, property.GetValue(copy)), $"{property.Name}: {property.GetValue(copy)} for {value}");
        }
        foreach (var property in values.Keys)
            property.SetValue(made, property.GetValue(new HttpAsmClientOptions()));
        Assert.All(values.Where(v => v.Key.PropertyType != typeof(HttpAsmTlsOptions)), v => Assert.Equal(v.Value, v.Key.GetValue(copy)));
    }

    /// <summary>What nobody set stays unset in a copy: the system's proxy is not no proxy, and the default codings are not a program's own
    /// choice of all of them (their rules differ for a request that names its own Accept-Encoding).</summary>
    [Fact]
    public void TellsWhatNobodySetFromWhatSomebodyDid()
    {
        var untouched = new HttpAsmClientOptions();
        Assert.False(untouched.ProxyIsSet);
        Assert.Same(HttpClient.DefaultProxy, untouched.Proxy);
        Assert.False(untouched.DecompressionIsSet);
        Assert.Equal(DecompressionMethods.All, untouched.Decompression);
        var copy = untouched.Clone();
        Assert.False(copy.ProxyIsSet);
        Assert.False(copy.DecompressionIsSet);

        var chosen = new HttpAsmClientOptions { Proxy = null, Decompression = DecompressionMethods.All }.Clone();
        Assert.True(chosen.ProxyIsSet);
        Assert.Null(chosen.Proxy);
        Assert.True(chosen.DecompressionIsSet);
    }

    /// <summary>The defaults the owner picked on 2026-12-24: what .NET's handler does, and every coding undone besides.</summary>
    [Fact]
    public void FollowsKeepsAndDecodesByDefault()
    {
        var options = new HttpAsmClientOptions();
        using var dotnet = new SocketsHttpHandler();
        Assert.Equal(dotnet.MaxAutomaticRedirections, options.MaxRedirects);
        Assert.NotNull(options.Cookies);
        Assert.NotSame(options.Cookies, new HttpAsmClientOptions().Cookies);        // two handlers of the defaults share no cookie
        Assert.Null(options.Credentials);
        Assert.False(options.PreAuthenticate);
        Assert.Null(options.DefaultProxyCredentials);
        Assert.Throws<ArgumentOutOfRangeException>(() => options.MaxRedirects = -1);
        options.MaxRedirects = 0;
        Assert.Equal(0, options.MaxRedirects);
    }

    /// <summary>Every setting of the class with .NET's names is one of .NET's: the same name, the same type and the same default, but for the
    /// cookies, which are ours alone.</summary>
    [Fact]
    public void HasDotNetsNamesTypesAndDefaults()
    {
        var ours = new SocketsHttpHandlerOptions();
        using var dotnet = new SocketsHttpHandler();
        var seen = 0;
        foreach (var property in Settings(typeof(SocketsHttpHandlerOptions)))
        {
            var counterpart = typeof(SocketsHttpHandler).GetProperty(property.Name);
            Assert.True(counterpart is not null, $"SocketsHttpHandler has no {property.Name}");
            seen++;
            if (property.Name == nameof(SocketsHttpHandlerOptions.CookieContainer))
            {
                Assert.Equal(typeof(HttpAsmCookies), property.PropertyType);
                continue;
            }
            Assert.Equal(counterpart.PropertyType, property.PropertyType);
            Assert.Equal(counterpart.GetValue(dotnet), property.GetValue(ours));
        }
        Assert.Equal(22, seen);
    }

    /// <summary>With nothing set the two classes say the same, but for decompression, .NET's default being none.</summary>
    [Fact]
    public void ConvertsItsDefaults()
    {
        HttpAsmClientOptions converted = new SocketsHttpHandlerOptions();
        var untouched = new HttpAsmClientOptions();
        foreach (var property in Settings(typeof(HttpAsmClientOptions)))
        {
            if (property.Name is nameof(HttpAsmClientOptions.Cookies) or nameof(HttpAsmClientOptions.Tls))
                Assert.NotNull(property.GetValue(converted));
            else if (property.Name != nameof(HttpAsmClientOptions.Decompression))
                Assert.Equal(property.GetValue(untouched), property.GetValue(converted));
        }
        Assert.Equal(DecompressionMethods.None, converted.Decompression);
        Assert.True(converted.DecompressionIsSet);
        Assert.False(converted.ProxyIsSet);                     // (.NET's null: the system's)
    }

    /// <summary>Each of .NET's names reaches the setting it means, and no other: one is set at a time, and exactly the settings that differ
    /// from the defaults afterwards are told.</summary>
    /// <param name="dotnet">.NET's name.</param>
    /// <param name="ours">HttpAsm's.</param>
    [Theory]
    [InlineData("MaxAutomaticRedirections", "MaxRedirects")]
    [InlineData("AutomaticDecompression", "Decompression")]
    [InlineData("CookieContainer", "Cookies")]
    [InlineData("Credentials", "Credentials")]
    [InlineData("PreAuthenticate", "PreAuthenticate")]
    [InlineData("Proxy", "Proxy")]
    [InlineData("DefaultProxyCredentials", "DefaultProxyCredentials")]
    [InlineData("ConnectTimeout", "ConnectTimeout")]
    [InlineData("MaxConnectionsPerServer", "MaxConnectionsPerOrigin")]
    [InlineData("PooledConnectionIdleTimeout", "IdleTimeout")]
    [InlineData("PooledConnectionLifetime", "ConnectionLifetime")]
    [InlineData("MaxResponseDrainSize", "MaxResponseDrainSize")]
    [InlineData("ResponseDrainTimeout", "ResponseDrainTimeout")]
    [InlineData("Expect100ContinueTimeout", "Expect100ContinueTimeout")]
    [InlineData("EnableMultipleHttp2Connections", "EnableMultipleHttp2Connections")]
    [InlineData("EnableMultipleHttp3Connections", "EnableMultipleHttp3Connections")]
    [InlineData("KeepAlivePingDelay", "KeepAlivePingDelay")]
    [InlineData("KeepAlivePingTimeout", "KeepAlivePingTimeout")]
    [InlineData("KeepAlivePingPolicy", "KeepAlivePingPolicy")]
    public void ConvertsEachSettingToTheOneItMeans(string dotnet, string ours)
    {
        var made = new SocketsHttpHandlerOptions();
        var property = typeof(SocketsHttpHandlerOptions).GetProperty(dotnet)!;
        var value = Unusual(property);
        property.SetValue(made, value);
        Assert.Equal(value, property.GetValue(made));
        HttpAsmClientOptions converted = made, plain = new SocketsHttpHandlerOptions();
        var changed = Settings(typeof(HttpAsmClientOptions))
            .Where(p => p.Name is not (nameof(HttpAsmClientOptions.Tls) or nameof(HttpAsmClientOptions.Cookies)) && !Equals(p.GetValue(converted), p.GetValue(plain)))
            .Select(p => p.Name).ToList();
        Assert.Equal(value, typeof(HttpAsmClientOptions).GetProperty(ours)!.GetValue(converted));
        Assert.Equal(ours == nameof(HttpAsmClientOptions.Cookies) ? [] : [ours], changed);
    }

    /// <summary>.NET's three switches win over the values beside them, which come back when the switch does.</summary>
    [Fact]
    public void LetsItsSwitchesWin()
    {
        var cookies = new HttpAsmCookies();
        var proxy = new WebProxy("http://proxy.example:3128");
        var made = new SocketsHttpHandlerOptions
        {
            AllowAutoRedirect = false, MaxAutomaticRedirections = 9, UseCookies = false, CookieContainer = cookies, UseProxy = false, Proxy = proxy,
        };
        HttpAsmClientOptions off = made;
        Assert.Equal(0, off.MaxRedirects);
        Assert.Null(off.Cookies);
        Assert.True(off.ProxyIsSet);
        Assert.Null(off.Proxy);

        (made.AllowAutoRedirect, made.UseCookies, made.UseProxy) = (true, true, true);
        HttpAsmClientOptions on = made;
        Assert.Equal(9, on.MaxRedirects);
        Assert.Same(cookies, on.Cookies);
        Assert.Same(proxy, on.Proxy);
        Assert.Equal(0, off.MaxRedirects);                      // (what was converted before is its own)
    }

    /// <summary>What .NET refuses is refused here too, where it is set.</summary>
    [Fact]
    public void RefusesWhatDotNetRefuses()
    {
        var made = new SocketsHttpHandlerOptions();
        using var dotnet = new SocketsHttpHandler();
        Assert.Throws<ArgumentOutOfRangeException>(() => dotnet.MaxAutomaticRedirections = 0);
        Assert.Throws<ArgumentOutOfRangeException>(() => made.MaxAutomaticRedirections = 0);
        Assert.Throws<ArgumentNullException>(() => made.CookieContainer = null!);
        Assert.Throws<ArgumentOutOfRangeException>(() => made.ConnectTimeout = TimeSpan.Zero);
        Assert.Throws<ArgumentNullException>(() => (HttpAsmClientOptions)(SocketsHttpHandlerOptions)null!);
        using var handler = new HttpAsmHandler(made);           // (it goes wherever the options do)
        Assert.Equal(50, handler.Options.MaxRedirects);
    }

    /// <summary>A request that no stage could send fails its task, as .NET's handler fails it; the synchronous send throws the same.</summary>
    /// <param name="uri">Its URI, or null for none.</param>
    /// <param name="type">What it is refused with.</param>
    [Theory]
    [InlineData(null, typeof(InvalidOperationException))]
    [InlineData("/relative", typeof(InvalidOperationException))]
    [InlineData("ftp://example.test/", typeof(NotSupportedException))]
    public async Task RefusesARequestInItsTask(string? uri, Type type)
    {
        Platform.RequireLinuxX64();
        foreach (HttpMessageHandler handler in new HttpMessageHandler[] { new HttpAsmHandler(), new SocketsHttpHandler() })
        {
            using var invoker = new HttpMessageInvoker(handler);
            HttpRequestMessage Request() => new(HttpMethod.Get, uri is null ? null : new Uri(uri, UriKind.RelativeOrAbsolute));
            var sent = invoker.SendAsync(Request(), TestContext.Current.CancellationToken);
            Assert.True(sent.IsFaulted, handler.GetType().Name);
            var refused = await Assert.ThrowsAsync(type, () => sent);
            Assert.NotNull(refused.StackTrace);
            Assert.Throws(type, () => { invoker.Send(Request(), TestContext.Current.CancellationToken); });
        }
    }
}
