using System.Diagnostics;
using System.Net.Http;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using HttpAsm.Net.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Http;
using Microsoft.Extensions.Options;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client) <c>UseHttpAsm</c>, HttpAsm.Extensions.Http's one API (the owner's pick of 2026-12-17: a package of its
/// own): IHttpClientFactory's named and typed clients carried by <see cref="HttpAsmHandler"/> - the primary handler of
/// the name it is called on and of no other, the options as each overload sets them, one handler for the client's life
/// (the infinite handler lifetime, and the factory's default left to the other names), a later
/// <c>SetHandlerLifetime</c> honoured, the handler built only at the name's first client, an invalid option thrown
/// there, requests end to end through a named and a typed client, what the factory's disposal does to the handler, and
/// the argument checks.
/// </summary>
public sealed class HttpClientFactoryTests
{
    /// <summary>A service the service-provider overload reads its options from, as an application's configuration.</summary>
    /// <param name="Workers">The worker count to set.</param>
    private sealed record Settings(int Workers);

    /// <summary>A typed client: what <c>AddHttpClient&lt;T&gt;</c> builds with the factory's client.</summary>
    /// <param name="client">The factory's client for this type's name.</param>
    private sealed class Probe(HttpClient client)
    {
        /// <summary>GETs a path of the client's base address.</summary>
        /// <param name="path">The path.</param>
        /// <returns>The answer's body as text.</returns>
        /// <exception cref="HttpRequestException">The request failed.</exception>
        public Task<string> GetAsync(string path) => client.GetStringAsync(path, TestContext.Current.CancellationToken);
    }

    /// <summary>The primary handler at the end of a factory handler's chain (the factory's own delegating handlers -
    /// lifetime tracking, logging - in front of it).</summary>
    /// <param name="handler">The chain's first handler, as <see cref="IHttpMessageHandlerFactory.CreateHandler"/> gives it.</param>
    /// <returns>The innermost handler.</returns>
    private static HttpMessageHandler Primary(HttpMessageHandler handler)
    {
        while (handler is DelegatingHandler delegating)
            handler = delegating.InnerHandler ?? throw new InvalidOperationException("a delegating handler with no inner handler");
        return handler;
    }

    /// <summary>An origin answering every request on a connection with "ok", until the client closes it.</summary>
    /// <returns>The origin (dispose it).</returns>
    private static RawUpstream Ok() => new((socket, _) =>
    {
        // (named out variables: inside a lambda whose parameter is called _, "out _" would bind that int, not discard)
        while (RawUpstream.TryReadHead(socket, out string _head, out List<byte> _rest))
            socket.Send("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"u8.ToArray());
    });

    /// <summary>The name UseHttpAsm is called on gets an HttpAsmHandler as its primary handler; another name keeps the
    /// factory's own.</summary>
    [Fact]
    public void MakesHttpAsmHandlerThePrimaryHandlerOfItsNameAlone()
    {
        var services = new ServiceCollection();
        services.AddHttpClient("api").UseHttpAsm();
        services.AddHttpClient("other");
        using var provider = services.BuildServiceProvider();
        var factory = provider.GetRequiredService<IHttpMessageHandlerFactory>();

        Assert.IsType<HttpAsmHandler>(Primary(factory.CreateHandler("api")));
        Assert.IsNotType<HttpAsmHandler>(Primary(factory.CreateHandler("other")));
    }

    /// <summary>The options overload's delegate sets the handler's options; the parameterless one leaves the
    /// defaults.</summary>
    [Fact]
    public void BuildsTheHandlerFromTheOptionsTheDelegateSets()
    {
        var services = new ServiceCollection();
        services.AddHttpClient("set").UseHttpAsm(o =>
        {
            o.Engine = HttpAsmClientEngine.Blocking;
            o.Workers = 3;
            o.IdleTimeout = TimeSpan.FromSeconds(5);
            o.MaxConnectionsPerOrigin = 7;
        });
        services.AddHttpClient("plain").UseHttpAsm();
        using var provider = services.BuildServiceProvider();
        var factory = provider.GetRequiredService<IHttpMessageHandlerFactory>();

        var set = Assert.IsType<HttpAsmHandler>(Primary(factory.CreateHandler("set"))).Options;
        Assert.Equal((HttpAsmClientEngine.Blocking, 3, TimeSpan.FromSeconds(5), 7),
            (set.Engine, set.Workers, set.IdleTimeout, set.MaxConnectionsPerOrigin));
        var plain = Assert.IsType<HttpAsmHandler>(Primary(factory.CreateHandler("plain"))).Options;
        var defaults = new HttpAsmClientOptions();
        Assert.Equal((defaults.Engine, defaults.Workers, defaults.IdleTimeout, defaults.MaxConnectionsPerOrigin),
            (plain.Engine, plain.Workers, plain.IdleTimeout, plain.MaxConnectionsPerOrigin));
    }

    /// <summary>The service-provider overload reads the application's services when the handler is built.</summary>
    [Fact]
    public void BuildsTheHandlerFromTheApplicationsServices()
    {
        var services = new ServiceCollection();
        services.AddSingleton(new Settings(Workers: 2));
        services.AddHttpClient("api").UseHttpAsm((o, sp) => o.Workers = sp.GetRequiredService<Settings>().Workers);
        using var provider = services.BuildServiceProvider();

        var handler = Assert.IsType<HttpAsmHandler>(Primary(provider.GetRequiredService<IHttpMessageHandlerFactory>().CreateHandler("api")));
        Assert.Equal(2, handler.Options.Workers);
    }

    /// <summary>A scoped service of the application's, which knows whether somebody ended it.</summary>
    private sealed class Scoped : IDisposable
    {
        /// <summary>Whether it was disposed.</summary>
        public bool IsOver { get; private set; }

        /// <summary>Ends it.</summary>
        public void Dispose() => IsOver = true;
    }

    /// <summary>The delegate's provider is that of a scope which the factory makes for each handler, not the application's own: a scoped service can be resolved there - the application's provider, which validates its scopes here, would refuse it -, is
    /// that handler's alone, and lives on when the application's provider is disposed. (The parameter's comment says so; until 2026-12-25 it said the opposite.)</summary>
    [Fact]
    public void GivesTheDelegateAScopeOfItsHandlers()
    {
        var given = new List<Scoped>();
        var services = new ServiceCollection();
        services.AddScoped<Scoped>();
        foreach (string name in (string[])["one", "another"])
            services.AddHttpClient(name).UseHttpAsm((_, sp) => given.AddRange(sp.GetRequiredService<Scoped>(), sp.GetRequiredService<Scoped>()));
        using (ServiceProvider provider = services.BuildServiceProvider(validateScopes: true))
        {
            Assert.Throws<InvalidOperationException>(provider.GetRequiredService<Scoped>);
            var factory = provider.GetRequiredService<IHttpMessageHandlerFactory>();
            factory.CreateHandler("one");
            factory.CreateHandler("another");
        }

        Assert.Same(given[0], given[1]);
        Assert.Same(given[2], given[3]);
        Assert.NotSame(given[0], given[2]);
        Assert.All(given, service => Assert.False(service.IsOver));
    }

    /// <summary>One handler for the client's life: the name's handler lifetime is infinite (another name keeps the
    /// factory's two minutes), and every client and handler of the name shares one HttpAsmHandler.</summary>
    [Fact]
    public void KeepsOneHandlerForTheClientsLife()
    {
        var services = new ServiceCollection();
        services.AddHttpClient("api").UseHttpAsm();
        services.AddHttpClient("other");
        using var provider = services.BuildServiceProvider();
        var lifetimes = provider.GetRequiredService<IOptionsMonitor<HttpClientFactoryOptions>>();
        var factory = provider.GetRequiredService<IHttpMessageHandlerFactory>();

        Assert.Equal(Timeout.InfiniteTimeSpan, lifetimes.Get("api").HandlerLifetime);
        Assert.Equal(TimeSpan.FromMinutes(2), lifetimes.Get("other").HandlerLifetime);
        Assert.Same(Primary(factory.CreateHandler("api")), Primary(factory.CreateHandler("api")));
    }

    /// <summary>A SetHandlerLifetime after UseHttpAsm wins (the footgun the extension's remarks name: each new handler
    /// then starts new workers).</summary>
    [Fact]
    public void HonoursALaterHandlerLifetime()
    {
        var services = new ServiceCollection();
        services.AddHttpClient("api").UseHttpAsm().SetHandlerLifetime(TimeSpan.FromMinutes(5));
        using var provider = services.BuildServiceProvider();

        Assert.Equal(TimeSpan.FromMinutes(5),
            provider.GetRequiredService<IOptionsMonitor<HttpClientFactoryOptions>>().Get("api").HandlerLifetime);
    }

    /// <summary>The factory builds the handler - and runs the options delegate - at the name's first client, once, and an
    /// invalid option throws from that CreateClient.</summary>
    [Fact]
    public void BuildsTheHandlerAtTheFirstClientOnce()
    {
        var calls = 0;
        var services = new ServiceCollection();
        services.AddHttpClient("api").UseHttpAsm(_ => calls++);
        services.AddHttpClient("bad").UseHttpAsm(o => o.Tls.TrustedRoots = []);
        using var provider = services.BuildServiceProvider();
        var factory = provider.GetRequiredService<IHttpClientFactory>();
        Assert.Equal(0, calls);

        using (factory.CreateClient("api"))
            Assert.Equal(1, calls);
        using (factory.CreateClient("api"))
            Assert.Equal(1, calls);
        Assert.Throws<ArgumentException>(() => factory.CreateClient("bad"));
    }

    /// <summary>A named client's requests go through HttpAsmHandler to the origin, both on one pooled connection: one
    /// handler, kept.</summary>
    [Fact]
    public async Task SendsANamedClientsRequests()
    {
        Platform.RequireLinuxX64();
        using var origin = Ok();
        var services = new ServiceCollection();
        services.AddHttpClient("api", c => c.BaseAddress = new Uri($"http://127.0.0.1:{origin.Port}/"))
            .UseHttpAsm(o => o.Workers = 1);
        using var provider = services.BuildServiceProvider();
        var factory = provider.GetRequiredService<IHttpClientFactory>();

        using (var client = factory.CreateClient("api"))
            Assert.Equal("ok", await client.GetStringAsync("a", TestContext.Current.CancellationToken));
        using (var client = factory.CreateClient("api"))
            Assert.Equal("ok", await client.GetStringAsync("b", TestContext.Current.CancellationToken));

        Assert.Equal(1, origin.Connections);
    }

    /// <summary>A typed client gets the factory's client of its name, carried by HttpAsmHandler.</summary>
    [Fact]
    public async Task SendsATypedClientsRequests()
    {
        Platform.RequireLinuxX64();
        using var origin = Ok();
        var services = new ServiceCollection();
        services.AddHttpClient<Probe>(c => c.BaseAddress = new Uri($"http://127.0.0.1:{origin.Port}/"))
            .UseHttpAsm(o => o.Workers = 1);
        using var provider = services.BuildServiceProvider();

        Assert.Equal("ok", await provider.GetRequiredService<Probe>().GetAsync("typed"));
        var factory = provider.GetRequiredService<IHttpMessageHandlerFactory>();
        Assert.IsType<HttpAsmHandler>(Primary(factory.CreateHandler(nameof(Probe))));
    }

    /// <summary>The handler ends with the service provider: UseHttpAsm's registry (HttpAsmHandlers) disposes it when the
    /// provider is disposed - its workers stopped, its connections closed - and a client kept past that is refused with
    /// ObjectDisposedException. (The factory alone would keep it: <see cref="TheFactoryAloneDisposesNoActiveHandler"/>.)</summary>
    [Fact]
    public async Task IsDisposedWithTheServiceProvider()
    {
        Platform.RequireLinuxX64();
        using var origin = Ok();
        var services = new ServiceCollection();
        services.AddHttpClient("api", c => c.BaseAddress = new Uri($"http://127.0.0.1:{origin.Port}/"))
            .UseHttpAsm(o => o.Workers = 1);
        var provider = services.BuildServiceProvider();
        var handler = Assert.IsType<HttpAsmHandler>(Primary(provider.GetRequiredService<IHttpMessageHandlerFactory>().CreateHandler("api")));
        using var client = provider.GetRequiredService<IHttpClientFactory>().CreateClient("api");
        Assert.Equal("ok", await client.GetStringAsync("a", TestContext.Current.CancellationToken));

        provider.Dispose();

        Assert.True(handler.IsDisposed, "the handler, workers and all, outlived the provider's disposal");
        await Assert.ThrowsAsync<ObjectDisposedException>(() => client.GetStringAsync("b", TestContext.Current.CancellationToken));
    }

    /// <summary>A primary handler that records its disposal, for <see cref="TheFactoryAloneDisposesNoActiveHandler"/>.</summary>
    private sealed class Tracked : HttpMessageHandler
    {
        /// <summary>Whether <see cref="Dispose(bool)"/> ran with disposing set.</summary>
        public bool Disposed { get; private set; }

        /// <summary>Never called: the test sends nothing.</summary>
        /// <param name="request">The request.</param>
        /// <param name="cancellationToken">Unused.</param>
        /// <returns>Never returns.</returns>
        /// <exception cref="NotSupportedException">Always.</exception>
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            throw new NotSupportedException("the test sends nothing");

        /// <summary>Records the disposal.</summary>
        /// <param name="disposing">True from Dispose.</param>
        protected override void Dispose(bool disposing)
        {
            Disposed |= disposing;
            base.Dispose(disposing);
        }
    }

    /// <summary>A handler of .NET's that records its disposal and does everything else as ever.</summary>
    /// <param name="inner">The handler.</param>
    private sealed class Watched(HttpMessageHandler inner) : DelegatingHandler(inner)
    {
        /// <summary>Whether <see cref="Dispose(bool)"/> ran with disposing set.</summary>
        public bool Disposed { get; private set; }

        /// <summary>Records the disposal.</summary>
        /// <param name="disposing">True from Dispose.</param>
        protected override void Dispose(bool disposing)
        {
            Disposed |= disposing;
            base.Dispose(disposing);
        }
    }

    /// <summary>Asks a named client for a stream, in a method that keeps nothing of the client.</summary>
    /// <param name="factory">The factory.</param>
    /// <param name="name">The client's name.</param>
    /// <returns>The stream, its head read.</returns>
    [MethodImpl(MethodImplOptions.NoInlining)]
    private static async Task<Stream> OpenAsync(IHttpClientFactory factory, string name) => await factory.CreateClient(name).GetStreamAsync("", TestContext.Current.CancellationToken);

    /// <summary>
    /// (M5's client, C5) What a handler's lifetime may not do: the factory disposes a handler whose time is over once nobody holds a client of it, though a program still reads an answer that came by it. The answer goes on to its end, long after that, as it does with
    /// .NET's handler beside it; and then the engine ends. (Until 2026-12-25 the answer broke off.)
    /// </summary>
    /// <returns>The test.</returns>
    /// <remarks>It takes the factory's own times: a second is the shortest lifetime that there is, and what has expired is looked through every ten.</remarks>
    [Fact]
    public async Task ReadsOnBehindTheHandlersLifetime()
    {
        Platform.RequireLinuxX64();
        using var goOn = new ManualResetEventSlim();
        using var origin = new RawUpstream((socket, _) =>
        {
            while (RawUpstream.TryReadHead(socket, out string _head, out List<byte> _rest))
            {
                socket.Send("HTTP/1.1 200 OK\r\nContent-Length: 14\r\n\r\nthe first "u8.ToArray());
                goOn.Wait(TimeSpan.FromMinutes(1));
                socket.Send("last"u8.ToArray());
            }
        });
        var services = new ServiceCollection();
        var theirs = new Watched(new SocketsHttpHandler());
        services.ConfigureHttpClientDefaults(client => client.ConfigureHttpClient(c => c.BaseAddress = new Uri($"http://127.0.0.1:{origin.Port}/")));
        services.AddHttpClient("ours").UseHttpAsm(o => o.Workers = 1).SetHandlerLifetime(TimeSpan.FromSeconds(1));
        services.AddHttpClient("theirs").ConfigurePrimaryHttpMessageHandler(() => theirs).SetHandlerLifetime(TimeSpan.FromSeconds(1));
        using var provider = services.BuildServiceProvider();
        var factory = provider.GetRequiredService<IHttpClientFactory>();
        var ours = Assert.IsType<HttpAsmHandler>(Primary(provider.GetRequiredService<IHttpMessageHandlerFactory>().CreateHandler("ours")));
        Stream[] streams = [await OpenAsync(factory, "ours"), await OpenAsync(factory, "theirs")];
        Assert.Equal(2, origin.Connections);
        var clock = Stopwatch.StartNew();
        while (!(ours.IsDisposed && theirs.Disposed) && clock.Elapsed < TimeSpan.FromSeconds(60))
        {
            GC.Collect();                                                   // (the factory waits for it: so it learns that no client is left)
            await Task.Delay(500, TestContext.Current.CancellationToken);
        }

        Assert.Equal((true, true), (ours.IsDisposed, theirs.Disposed));
        await Task.Delay(200, TestContext.Current.CancellationToken);
        Assert.False(HttpClientDisposeTests.HasEnded(ours), "the engine ended under an answer that is still read");
        goOn.Set();
        foreach (Stream stream in streams)
        {
            using var reader = new StreamReader(stream);
            Assert.Equal("the first last", await reader.ReadToEndAsync(TestContext.Current.CancellationToken));
        }

        HttpClientDisposeTests.Until(() => HttpClientDisposeTests.HasEnded(ours), "the engine did not end behind its last answer");
    }

    /// <summary>Why UseHttpAsm registers HttpAsmHandlers: IHttpClientFactory alone disposes no handler it holds active
    /// (with an infinite lifetime, every one), even when its service provider is disposed - read on the runtime the
    /// tests run on. Should a .NET release change this, the test fails and the registry is no longer needed.</summary>
    [Fact]
    public void TheFactoryAloneDisposesNoActiveHandler()
    {
        var tracked = new Tracked();
        var services = new ServiceCollection();
        services.AddHttpClient("api").ConfigurePrimaryHttpMessageHandler(() => tracked).SetHandlerLifetime(Timeout.InfiniteTimeSpan);
        var provider = services.BuildServiceProvider();
        Assert.Same(tracked, Primary(provider.GetRequiredService<IHttpMessageHandlerFactory>().CreateHandler("api")));

        provider.Dispose();

        Assert.False(tracked.Disposed, "the factory now disposes its active handlers: HttpAsmHandlers can go");
        tracked.Dispose();
    }

    /// <summary>One registry serves every name of a provider (both names' handlers end with it), and a provider's
    /// disposal ends its own handlers alone, never another provider's.</summary>
    [Fact]
    public void DisposesEveryNameOfItsProviderAndNoOther()
    {
        static ServiceProvider Build()
        {
            var services = new ServiceCollection();
            services.AddHttpClient("a").UseHttpAsm(o => o.Workers = 1);
            services.AddHttpClient("b").UseHttpAsm(o => o.Workers = 1);
            return services.BuildServiceProvider();
        }

        using var kept = Build();
        var first = Build();
        HttpAsmHandler Handler(ServiceProvider provider, string name) =>
            Assert.IsType<HttpAsmHandler>(Primary(provider.GetRequiredService<IHttpMessageHandlerFactory>().CreateHandler(name)));
        var (firstA, firstB, keptA) = (Handler(first, "a"), Handler(first, "b"), Handler(kept, "a"));
        Assert.NotSame(firstA, firstB);

        first.Dispose();

        Assert.True(firstA.IsDisposed && firstB.IsDisposed, "a name's handler outlived its provider");
        Assert.False(keptA.IsDisposed, "another provider's disposal ended this provider's handler");
    }

    /// <summary>(M5's client, C5) Options made before are the handler's, of either class: HttpAsm's own names, or .NET's, which convert. What a
    /// program changes before the factory builds the handler counts, and what it changes afterwards does not.</summary>
    [Fact]
    public void BuildsTheHandlerFromOptionsMadeBefore()
    {
        var own = new HttpAsmClientOptions { MaxRedirects = 3 };
        var services = new ServiceCollection();
        services.AddHttpClient("own").UseHttpAsm(own);
        services.AddHttpClient("dotnet").UseHttpAsm(new SocketsHttpHandlerOptions { AllowAutoRedirect = false, UseCookies = false });
        own.MaxRedirects = 4;
        using var provider = services.BuildServiceProvider();
        var factory = provider.GetRequiredService<IHttpMessageHandlerFactory>();

        var handler = Assert.IsType<HttpAsmHandler>(Primary(factory.CreateHandler("own")));
        own.MaxRedirects = 5;
        Assert.Equal(4, handler.Options.MaxRedirects);
        Assert.Same(own.Cookies, handler.Options.Cookies);      // (one store, whoever holds the options)
        var converted = Assert.IsType<HttpAsmHandler>(Primary(factory.CreateHandler("dotnet")));
        Assert.Equal(0, converted.Options.MaxRedirects);
        Assert.Null(converted.Options.Cookies);
        Assert.Equal(System.Net.DecompressionMethods.None, converted.Options.Decompression);
    }

    /// <summary>Each overload refuses a null builder, the two with a delegate a null delegate, and the one with options null ones.</summary>
    [Fact]
    public void RefusesNullArguments()
    {
        IHttpClientBuilder none = null!;
        var builder = new ServiceCollection().AddHttpClient("api");

        Assert.Throws<ArgumentNullException>("builder", () => none.UseHttpAsm());
        Assert.Throws<ArgumentNullException>("builder", () => none.UseHttpAsm(_ => { }));
        Assert.Throws<ArgumentNullException>("builder", () => none.UseHttpAsm((_, _) => { }));
        Assert.Throws<ArgumentNullException>("builder", () => none.UseHttpAsm(new HttpAsmClientOptions()));
        Assert.Throws<ArgumentNullException>("options", () => builder.UseHttpAsm((HttpAsmClientOptions)null!));
        Assert.Throws<ArgumentNullException>("configure", () => builder.UseHttpAsm((Action<HttpAsmClientOptions>)null!));
        Assert.Throws<ArgumentNullException>("configure",
            () => builder.UseHttpAsm((Action<HttpAsmClientOptions, IServiceProvider>)null!));
    }
}
