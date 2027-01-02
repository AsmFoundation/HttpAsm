# ASP.NET Core

`HttpAsm.AspNetCore.Kestrel` is an ASP.NET Core server that takes Kestrel's place: HttpAsm's assembly workers own the
connections - parsing, framing, refusals - and the app runs unchanged.

> [!NOTE]
> **Its first phase.** The server serves HTTP/1.1 and HTTP/2, with request bodies read whole: in the clear and on one IPv4 endpoint in 0.1.0-prerelease1, and in the next version (not released yet) wherever Kestrel would listen, over HTTPS and in HTTP/3 too.
> Streaming bodies come next; then WebSockets; then Unix sockets. Linux x64 only: elsewhere it throws `PlatformNotSupportedException`.

> [!WARNING]
> **0.1.0-prerelease1 reads none of Kestrel's settings, and does not say so.** What an application sets in `ConfigureKestrel`, and the `Kestrel` section of its configuration, has no effect there. An application whose HTTPS endpoint stands in `appsettings.json` is
> served in the clear, at `http://localhost:5000`. With that version say in `UseHttpAsm` where to listen, and end HTTPS in front of the application. The next version reads those settings, serves HTTPS, and does not start where it cannot do what one of them asks for.

## Using it

```sh
dotnet add package HttpAsm.AspNetCore.Kestrel --prerelease
```

```csharp
var builder = WebApplication.CreateBuilder(args);
builder.WebHost.UseHttpAsm(options =>
{
    options.Listen(IPAddress.Loopback, 8080);
});

var app = builder.Build();
app.MapGet("/", () => "Hello from HttpAsm");
app.Run();
```

`UseHttpAsm` lives in Kestrel's namespace, so it reads as `UseKestrel` does; the last server registered wins, so it
replaces the Kestrel that `WebApplication`'s builder registers. The package brings `libhttpasm.so` with it.

## Where it listens, and Kestrel's settings

This is about the next version (not released yet). 0.1.0-prerelease1 has the few options [below](#the-options), and one endpoint.

The server listens where the application says it for Kestrel: in `ConfigureKestrel`, in the `Kestrel` section of its configuration, by `UseUrls`, `ASPNETCORE_URLS` or `ASPNETCORE_HTTP_PORTS`, and at `http://localhost:5000` where nobody says anything. Kestrel's own code decides it. So
the same places win over the same others, `localhost` is 127.0.0.1 and ::1, `*` is every address of both families, a port that is taken is an error, and endpoints open and close when the configuration changes. The tests say it in more than fifty ways to both servers and compare
where they answer, what they log and how they fail.

`HttpAsmServerOptions` is a `KestrelServerOptions`, and the only one that there is: what works in `ConfigureKestrel` works in `UseHttpAsm`, whose callbacks run last.

```csharp
builder.WebHost.ConfigureKestrel(options =>
{
    options.ListenAnyIP(8080);
    options.Limits.MaxRequestBodySize = 10_000_000;
});
builder.WebHost.UseHttpAsm();
```

**What the server cannot do yet it refuses as it starts,** all of it at once and by name. A limit that does not count, or a callback that nobody asks, would be worse:

```text
HttpAsm does not start: the application asks for what the server cannot do yet, and nothing is left out without a word.
- Limits.MaxResponseBufferSize = 1000000: it does not count yet; an answer is kept whole until the application is done with it.
- http://unix:/run/shop.sock: Unix sockets are not served yet. Listen on an address, or serve the application with Kestrel.
```

| What Kestrel has | Here |
|---|---|
| endpoints over IPv4 and IPv6, `localhost`, every address, any free port, as many as there are; in code, in the configuration, by URLs; a configuration that changes | as on Kestrel |
| `ConfigureEndpointDefaults`, `ConfigureHttpsDefaults`, and `EndpointDefaults` in the configuration | as on Kestrel, with one footgun below |
| HTTPS, with certificates from code, files and stores, by name and by a callback | as on Kestrel: [HTTPS](#https) |
| Clients' certificates, asked for in the handshake | as on Kestrel: [Clients' certificates](#clients-certificates) |
| `Limits.MaxRequestBodySize`, `AddServerHeader`, `AllowSynchronousIO` | as on Kestrel; the server's name is `HttpAsm` |
| `Limits.MaxRequestLineSize`, `MaxRequestHeadersTotalSize` and `MaxRequestHeaderCount`; `MaxRequestHeaderFieldSize` of `Limits.Http2` and `Limits.Http3` | as on Kestrel, to the octet: [What a request's head may have](#what-a-requests-head-may-have) |
| `Limits.Http2`'s `MaxStreamsPerConnection`, `InitialStreamWindowSize`, `InitialConnectionWindowSize`, `MaxFrameSize` and `HeaderTableSize`; `AllowResponseHeaderCompression` | as on Kestrel: [HTTP/2's numbers](#http2s-numbers) |
| `Limits.KeepAliveTimeout`, `RequestHeadersTimeout`, `MinRequestBodyDataRate` and `MinResponseDataRate`; `KeepAlivePingDelay` and `KeepAlivePingTimeout` of `Limits.Http2`; `HandshakeTimeout` of HTTPS | as on Kestrel: [How long clients are waited for](#how-long-clients-are-waited-for) |
| `Limits.MaxConcurrentConnections`; `Backlog` and `NoDelay` of `UseSockets` | as on Kestrel: [How many clients there may be](#how-many-clients-there-may-be) |
| `AllowHostHeaderOverride`, `AllowAlternateSchemes`, `DisableStringReuse`, `RequestHeaderEncodingSelector`, `ResponseHeaderEncodingSelector` | as on Kestrel |
| `Protocols` | as on Kestrel, one version alone too. But an endpoint without HTTPS that names both, as every endpoint does by itself, answers HTTP/2 (with prior knowledge) beside HTTP/1.1, where Kestrel's answers HTTP/1.1 alone |
| HTTP/3, and how much a client may have open (`UseQuic`) | as on Kestrel: [HTTP/3](#http3) |
| Unix sockets, sockets from systemd (`UseSystemd`, `ListenHandle`) | refused |
| connection middleware (`Use`, `UseConnectionLogging`, `UseConnectionHandler`), a transport of the application's own | refused: the workers read the connections themselves |
| the switches of the process that Kestrel reads (`AppContext`, `RuntimeHostConfigurationOption` in the project) | [refused where one asks for something else](#kestrels-switches) than the server does |
| every other limit and switch, and what else `UseSockets` and `UseQuic` can set | refused once it is changed. One that is left alone is [the server's own](../architecture/http/limits.md), near Kestrel's and not the same |

Footguns:

- **A request's body is read whole before the application runs.** So `MaxRequestBodySize` is what one request may hold of the memory, and by itself it is Kestrel's 30,000,000 octets. Set it lower where strangers can send.
- **Each endpoint has workers of its own,** one for each processor: three endpoints on a machine with 16 have 48 threads, and 48 of .NET's beside them in the default model. Set `Workers` in an application with many.
- **Defaults and endpoints in one callback:** where one callback of `ConfigureKestrel` calls `ConfigureEndpointDefaults` and then adds an endpoint, the server cannot see that endpoint being made. It does not start, and says so. Set the defaults in a callback of their own before that one, or
  hand it to `UseHttpAsm`, where the same lines work. (`ConfigureHttpsDefaults` has nothing of this.)

## What a request's head may have

This is about the next version (not released yet). 0.1.0-prerelease1 has limits that no application can change: 65,536 octets for a head, 8,192 of them for its target, 128 headers.

The limits are Kestrel's, by name, by default and by what each counts. A request past one is refused before .NET sees it:

| `Limits.` | By itself | Counts | Past it |
|---|---|---|---|
| `MaxRequestLineSize` | 8,192 octets | the request line with its end; over HTTP/2 and HTTP/3 the method, the scheme, the host and the path | 414 |
| `MaxRequestHeadersTotalSize` | 32,768 octets | all header lines with their ends, and a chunked body's trailers with them; over HTTP/2 and HTTP/3 all names and values | 431 |
| `MaxRequestHeaderCount` | 100 | the same headers; over HTTP/2 and HTTP/3 the method, the scheme, the host and the path are four of them | 431 |
| `Http2.MaxRequestHeaderFieldSize`, `Http3.MaxRequestHeaderFieldSize` | 32,768 octets | one name, or one value | 431 |

The tests send heads that have exactly so much, and heads with an octet or a header more, to both servers over every version.

Footgun: an app behind single sign-on, whose cookies fill 40 KB, was served by 0.1.0-prerelease1 and is not by the next version, as it is not on Kestrel. Raise `MaxRequestHeadersTotalSize` for it.

What differs:

- **Over HTTP/2 and HTTP/3 such a request gets an answer too,** and its connection goes on. Kestrel answers 431 where all headers together are too much, or too many. For a request line that is too long it resets the stream, and for one name or value that is, over HTTP/2, it closes the connection.
- **65,536 headers are the most** that a request may have. Where the limits let more in, the start is refused: the memory for them is set aside while a request comes.
- **One name's or value's octets are counted as the text has them.** Kestrel counts what comes over the wire, where most clients shorten a text (by Huffman's code), so a value just past the limit may pass there.

## HTTP/2's numbers

This is about the next version (not released yet). 0.1.0-prerelease1 has numbers that no application can change: 100 requests at once, of which a client sends 256 KiB each ahead, and 16 MiB on a connection.

A connection begins with what its client may do on it. The numbers are Kestrel's, by name and by default:

| `Limits.Http2.` | By itself | A client may | If it does more |
|---|---|---|---|
| `MaxStreamsPerConnection` | 100 | have so many requests open at once | the request is refused, unprocessed (`REFUSED_STREAM`): clients send it again |
| `InitialStreamWindowSize` | 786,432 octets | send so much of one request's content ahead | the request ends |
| `InitialConnectionWindowSize` | 1,048,576 octets | send so much of all contents ahead | the connection ends |
| `MaxFrameSize` | 16,384 octets | put so much into one frame | the connection ends |
| `HeaderTableSize` | 4,096 octets | refer to so much of earlier requests' headers (HPACK's table) | the connection ends |

With `AllowResponseHeaderCompression = false` every answer's headers are written out, letter by letter. Answers are longer then, and nobody can tell from their lengths whether two had the same header.

The tests read from both servers what a connection begins with, fill each number to the last octet and go one past it, and have .NET's `HttpClient` upload through windows of 64 KiB, of 2 GiB and between.

**Uploads from far away** go no faster than one window a round trip. With 768 KiB and a tenth of a second between the client and you, that is 7.5 MiB a second. Raise `InitialStreamWindowSize` for more, and `InitialConnectionWindowSize` with it.

What differs:

- **A client that sends too far ahead on one request loses that request.** On Kestrel it loses the connection, and every other request on it.
- **The windows do not limit what the server holds.** It reads a content whole before the app runs, and makes room for more as it comes. So one connection can have it hold `MaxStreamsPerConnection` times `MaxRequestBodySize`: with both as they are, 3 GB. Lower the latter where strangers can send.
- **A table has 16 MiB at the most.** Where `HeaderTableSize` says more the start is refused.

## How long clients are waited for

This is about the next version (not released yet). 0.1.0-prerelease1 waits a minute for everything, and no application can change that.

A client that does nothing holds its connection, and memory with it. So each thing that it owes has its time, by Kestrel's names and with Kestrel's defaults:

| `Limits.` | By itself | It is the time for | Then |
|---|---|---|---|
| `KeepAliveTimeout` | 130 seconds | the next request. Over HTTP/2 a client's PINGs begin it anew, and it counts while no request is open | the connection closes |
| `RequestHeadersTimeout` | 30 seconds | the rest of a request's head | 408, and the connection closes; over HTTP/2 without an answer; over HTTP/3 it goes on |
| `MinRequestBodyDataRate` | 240 octets a second, and 5 seconds in which nobody asks | a request's content | 408, and the connection closes; over HTTP/2 and HTTP/3 that request alone ends |
| `MinResponseDataRate` | 240 octets a second, 5 seconds at the least | reading the answer | the connection is reset; over HTTP/2 that request, where it is the request's window that is shut; over HTTP/3 always that request alone |
| `Http2.KeepAlivePingDelay`, `Http2.KeepAlivePingTimeout` | never; 20 seconds | a sign of life. Behind so much silence a client over HTTP/2 is asked for one, and then it has so long | the connection ends |

An HTTPS endpoint's `HandshakeTimeout`, 10 seconds by itself, is the time for TLS's handshake, and for QUIC's.

`Timeout.InfiniteTimeSpan` is no limit, and neither is a rate that is `null`. (Kestrel's own documentation says so too. But in .NET 10 and 11 an infinite `KeepAliveTimeout` or `RequestHeadersTimeout` has Kestrel close each connection within a second:
[a known fault](https://github.com/dotnet/aspnetcore/issues/69692).)

With a debugger attached nobody is cut for being slow, as on Kestrel. Only a handshake has its time all the same. The debugger has to be there when the server starts: one that is attached later finds the limits in force, where Kestrel looks for one each time.

The tests have clients that each owe one thing - a handshake, the first request or the next, the rest of a head or of a content, to read an answer, to open its window - come to both servers, in the clear, over TLS and over HTTP/3. With a limit for that one thing alone each has to be cut, not before its time, and told the same; with limits for
all the others it has to be waited for.

What differs:

- **The times are exact to a fifth of a second.** Kestrel looks at its connections once a second and adds a second to each limit, so a client has up to two seconds more there. On both nobody is cut too early.
- **While the server is held up, no time passes for its clients,** whatever they owe. Kestrel does so for the two rates alone: after a long standstill it closes idle connections and those with half a head, though the rest may lie unread in their sockets.
- **Over HTTP/2 and HTTP/3 a request loses itself and not its neighbours.** Where a client does not read one answer, Kestrel ends the connection, with all its requests. Here that one is reset; where it is the whole connection's window that is shut, those that wait for it are.
- **A client whose content is too slow over HTTP/2 or HTTP/3 is told 408,** and over HTTP/3 one whose head gets no further too. Kestrel resets that request without an answer; up to ASP.NET Core 10.0.15, and in 11.0.0, it ended the connection. And each request is judged by itself here, where Kestrel leaves a slow one alone as long as all together are fast enough.
- **Who stops in the middle of a large answer is cut sooner.** By `MinResponseDataRate` a client has the time that the next 64 KiB take, which is four and a half minutes at 240 octets a second. Kestrel gives it the time for all that the application wrote at once: eleven and a half hours for 10 MB.
- **`HandshakeTimeout` counts over HTTP/3 as well.** Kestrel's QUIC gives a handshake ten seconds there, whatever the application says.

Footguns, on both:

- **With a `KeepAlivePingDelay` below `KeepAliveTimeout`** no idle connection over HTTP/2 whose client is there ever closes, for its answers to the server's PINGs begin the time anew.
- **With an infinite `KeepAliveTimeout`** nobody finds out that an idle client is gone. Its connection stays for good, and over HTTP/3 its place among those that a worker may hold.

## How many clients there may be

This is about the next version (not released yet). 0.1.0-prerelease1 has no such limit, and says nothing to an application that sets one.

`Limits.MaxConcurrentConnections` is how many connections there may be at once, and none by itself. It counts as on Kestrel: for each endpoint, and there for TCP and for HTTP/3 each. One client more is sent away as it comes, before TLS, and before anybody has read a word of it. There is a place again once a client is gone
and the application is done with what that had asked for.

The log says so under the name that Kestrel has for it, as the same event (24, `ConnectionRejected`), with the endpoint and the number of clients:

```text
warn: Microsoft.AspNetCore.Server.Kestrel.Connections[24]
      Connections to http://[::]:8080 rejected because the maximum number of concurrent connections has been reached: 214.
```

Two settings of `UseSockets` count as well. What else it can set is refused once it is changed:

| Option | By itself | |
|---|---|---|
| `Backlog` | 4,096 for each worker; Kestrel has 512 for all | how many connections may wait in the kernel until somebody accepts them, and `net.core.somaxconn` at the most. Each worker has a queue of its own, and each so many places |
| `NoDelay` | `true` | with `false` the last packet of an answer may wait until the client has acknowledged those before it: fewer packets, and often 40 milliseconds more |

What differs:

- **The log has one line a second at the most,** with a number. Kestrel has a line for each client, so whoever connects often enough fills its log.
- **"localhost" is one endpoint,** and has as many places for 127.0.0.1 and ::1 together as Kestrel has for each.
- **Over HTTP/3 one client too many is refused in its handshake.** Kestrel lets it finish that, and closes the connection then.
- **Behind an answer that ends its connection** (`Connection: close`, HTTP/1.0) the server waits for the client's end, two seconds at the most, so that nothing of the answer is lost; Kestrel closes at once. The place is free by then on both. As many connections as there are places may wait so, 64 at the least, and each is a
  descriptor of the process.
- **A `Backlog` of 512 is 4,096 here.** It is Kestrel's default, and nobody can tell an application that wants just that from one that says nothing. Say 511 or 513.

Footguns, on both:

- **It limits connections, and not requests.** A client over HTTP/2 has a hundred open on one. [`Admission`](#refusing-load) limits requests.
- **Idle clients count.** Each has its place for as long as `KeepAliveTimeout` says, 130 seconds by itself. Where the number is small give them less, or a few browsers keep everybody else out. Behind a load balancer it is the balancer's connections that count, and its health checks are among them.

## Kestrel's switches

Some of Kestrel's ways have no option. An application changes them for the whole process, in its project (`RuntimeHostConfigurationOption`), in its `runtimeconfig.json` or by `AppContext.SetSwitch`. The next version (not released yet) looks at them as it starts, and refuses by name what it would not do. All names begin with
`Microsoft.AspNetCore.Server.Kestrel.`:

| Switch | Refused | What the server does |
|---|---|---|
| `EnableInsecureChunkedRequestParsing` | `true` | chunks are read to the letter of RFC 9112, always |
| `DisableHttp1LineFeedTerminators` | `false` | a request's lines have to end with CR LF, as with `true` |
| `AllowKeepAliveAfterCLTE` | `true` | a request with both a `Content-Length` and a `Transfer-Encoding` is refused |
| `AllowFragmentInRequestTarget` | `true` | a request with a `#` in its target is refused |
| `FinOnError` | `true` | a connection that is given up in the middle of an answer is reset, so that its client does not take what it has for all of it |
| `Http2.MaxEnhanceYourCalmCount` | any number but 20 | how often a client may reset its requests is [the server's own](../architecture/http/limits.md#http2) count |
| `Experimental.WebTransportAndH3Datagrams` | `true` | there is none of it |

`DisableCertificateFileWatching` is obeyed, for [the configuration's certificates](#https) are Kestrel's to load here as well.

## HTTPS

This is about the next version (not released yet). 0.1.0-prerelease1 has no HTTPS, and serves in the clear whoever asks it for some.

What an application says to Kestrel it says here: `UseHttps` with a certificate, a file or a store's; `ConfigureHttpsDefaults`; an `https` URL; the certificates and endpoints of its configuration, with names below `Sni`; a `ServerCertificateSelector`. Where it names no certificate, .NET's development certificate is taken, or the
start fails as it does there. The TLS is [HttpAsm's own](../architecture/tls/index.md), in assembly, and the workers make the handshakes.

```json
{
  "Kestrel": {
    "Endpoints": {
      "Web": {
        "Url": "https://*:443",
        "Sni": {
          "shop.example.org": { "Certificate": { "Path": "shop.pfx", "Password": "..." } },
          "*.example.org": { "Certificate": { "Path": "wildcard.crt", "KeyPath": "wildcard.key" }, "Protocols": "Http1" }
        }
      }
    }
  }
}
```

The tests ask both servers for it in eighty-two ways, and .NET's own client has to see the same of each: the certificate with those behind it, the version of TLS, the protocol, the answer, or the same end. When the configuration names another certificate, that endpoint opens anew, as on Kestrel; what a callback names may
change any time.

Footgun, on Kestrel and here: an application whose configuration names a certificate's file may stand still for good as it starts, once in some thousand starts. Kestrel reads the configuration for both, and as it begins to watch such a file two of its threads may wait for each other
([a known fault](https://github.com/dotnet/aspnetcore/issues/70027), seen up to ASP.NET Core 10.0.16). Where a renewed file need not be taken up by itself, a switch in the application's project keeps Kestrel from watching:

```xml
<ItemGroup>
  <RuntimeHostConfigurationOption Include="Microsoft.AspNetCore.Server.Kestrel.DisableCertificateFileWatching" Value="true" />
</ItemGroup>
```

What differs:

- **TLS 1.3 and TLS 1.2, and nothing older.** `SslProtocols` that name 1.1 or 1.0 are refused. TLS 1.2 is spoken [as today's documents want it](../architecture/tls/tls12.md#what-is-spoken): with ECDHE, an AEAD cipher and the extended master secret. A client that has no TLS 1.3 and lacks one of them (OpenSSL has the last since 1.1.0, of August 2016) gets `handshake_failure`, where Kestrel goes by the system's OpenSSL.
- **The private key has to come along.** The workers sign with it, from memory: RSA, or ECDSA on P-256, P-384 and P-521. A key that stays in a hardware module, or in a store that does not give it out, stops the start.
- **A `ServerCertificateSelector` runs on a worker,** whichever execution model the application has, and all connections of that worker wait for it. Have files and secrets loaded before. It gets the client's name, as on Kestrel, and null in the place of the connection.
- **What it names is prepared once and kept** until the server ends, by the certificate and not by the object. Footgun: an application that makes a new certificate for every client fills the memory so. One of those and what stands between it and its root may have 16 KiB together, four or five times what is usual.
- **No OCSP answer is stapled.** Kestrel asks a certificate's issuer for one where the certificate says whom to ask.
- **A name that nobody has** ends the handshake with TLS' own word for it, `unrecognized_name`; on Kestrel the connection closes.
- **Tickets are the server's own:** a client that comes back within two hours goes on with its session, whichever worker it comes to. Another process, or the same after a restart, does not know them, and makes a whole handshake.
- **`ITlsHandshakeFeature.HostName` is always the name that the client asked for.** Kestrel tells it where a callback or `Sni` chooses the certificate, and "" elsewhere. This feature, `ITlsConnectionFeature` and `ITlsApplicationProtocolFeature` may be kept beyond the request. `ISslStreamFeature` is not there, for there is no `SslStream`.

### Clients' certificates

An endpoint asks its clients for one as on Kestrel, by `ClientCertificateMode`: in `UseHttps`, in `ConfigureHttpsDefaults`, or in the configuration, for an endpoint and for a name below `Sni`.

```csharp
builder.WebHost.ConfigureKestrel(options => options.ConfigureHttpsDefaults(https =>
{
    https.ClientCertificateMode = ClientCertificateMode.RequireCertificate;
    https.ClientCertificateValidation = (certificate, chain, errors) =>
    {
        // Clients of ours have certificates of our own root, which the machine does not know.
        chain!.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.Add(ourRoot);
        return chain.Build(certificate);
    };
}));
```

Without a callback a client comes in whose certificate the machine trusts, and whose time and purpose are in order. With one the callback decides alone, and `AllowAnyClientCertificate` takes everybody's. It runs on the thread pool in each execution model: it may ask a database, and nobody but its client waits for it. A request has the
certificate in `HttpContext.Connection.ClientCertificate`, all requests of a connection the same object. The tests have eleven kinds of clients come to both servers in 23 such settings, over TLS 1.3 and 1.2, and compare who comes in, what the callback is asked, to the last flag of its chain, and what a request is told.

What differs:

- **A client that is refused is told why:** `unknown_ca`, `certificate_expired`, `certificate_revoked` or `bad_certificate`, by the first thing that is wrong with its chain, and `certificate_unknown` where nothing is and the callback says no. On Linux Kestrel closes the connection without a word.
- **Each connection is judged by all that the client sent.** So such a client makes a whole handshake each time; one that shows no certificate, where it may, goes on with its session. Kestrel resumes the sessions of the others as well, and they hold a client's own certificate alone. The callback above lets a client in there that sends the
  issuer between its certificate and the root, and refuses it on its next connection.
- **What an application sets in `Connection.ClientCertificate`** counts for that request, as `UseCertificateForwarding` means it. On Kestrel the connection's later requests find it as well, and behind a proxy those may be another client's.
- **`DelayCertificate` is refused:** a client is asked in its handshake, or not at all.

Not served yet, and refused by name: `OnAuthenticate`, `TlsClientHelloBytesCallback`, settings that are an object of the application's own (`UseHttps(HttpsConnectionAdapterOptions)`; set them in a
callback, `UseHttps(https => ...)`), callbacks that answer each handshake (`TlsHandshakeCallbackOptions`, `ServerOptionsSelectionCallback`), and connection middleware on either side of HTTPS.

## HTTP/3

This is about the next version (not released yet). 0.1.0-prerelease1 has no HTTP/3.

An endpoint with HTTPS serves it where its `Protocols` name it, as on Kestrel: beside the other versions or alone, in code or in the configuration.

```csharp
builder.WebHost.ConfigureKestrel(options => options.ListenAnyIP(443, listen =>
{
    listen.UseHttps("shop.pfx", password);
    listen.Protocols = HttpProtocols.Http1AndHttp2AndHttp3;
}));
builder.WebHost.UseHttpAsm();
```

QUIC is [HttpAsm's own](../architecture/quic/index.md), as TLS is: there is no `libmsquic` to install. What holds for the other versions holds for this one: the certificates, names and callbacks, clients' certificates, the limits, [how long clients are waited for](#how-long-clients-are-waited-for), the execution models. The tests ask both servers for it in 36 ways, and compare
who is served, by which certificate, and what the servers log.

- **Let UDP through.** HTTP/3 has the endpoint's port over UDP. Open it in the firewall, and publish it from a container beside TCP's (`-p 443:443 -p 443:443/udp`). Where it is shut nobody hears of it: clients go on in HTTP/2.
- **Browsers come over TCP first,** and the answer tells them of HTTP/3 (`Alt-Svc`). So an endpoint that has HTTP/3 alone is met by clients that were set to it. And no browser goes over to it for .NET's development certificate: Chromium wants one below a root that it ships with. Try it with `curl --http3-only -k`, or with
  `HttpClient`.
- **Not at a port that the kernel chooses** (0), unless HTTP/3 is alone there: TCP's and UDP's would be two. The endpoint serves the other versions then, and the log says so, as on Kestrel.

How much a client may have open at once is said in `UseQuic`:

| Option | By itself | |
|---|---|---|
| `MaxBidirectionalStreamCount` | 100 | requests, from 1 to 65,000. A connection keeps memory for each, used or not: one that may have 10,000 holds 1.5 MB while it is idle |
| `MaxUnidirectionalStreamCount` | 10 | streams that go one way, up to 500. HTTP/3 begins with three, so a client may always have those |

What else `UseQuic` can set is refused once it is changed.

What differs:

- **Names may have it.** An endpoint with names below `Sni` serves nobody over HTTP/3 on Kestrel. Here each name does whose `Protocols` have it. Clients of a name without it are not told of it either, and a name that has nothing else is served over QUIC alone.
- **`ServerCertificateChain` comes along,** as over TCP. Kestrel hands its QUIC the certificate alone, and a client that does not know the next one refuses that.
- **Clients are told of HTTP/3 once,** with the first answer of each TCP connection. Kestrel says it with every answer, over HTTP/3 too. On both an `Alt-Svc` of the application's own stands in its place, and `DisableAltSvcHeader` leaves it out.
- **Where many come at once they prove their addresses.** Once 256 handshakes are in progress on a worker, new clients go one round trip further (a Retry, RFC 9000 8.1.2). So whoever sends first packets in the names of others gets 22 MB of its memory, and no more.
- **What TLS agreed on is told as over TCP.** Kestrel has no `ITlsHandshakeFeature` and no `ITlsApplicationProtocolFeature` over HTTP/3.
- **`IHttpRequestBodyDetectionFeature.CanHaveBody` is false** where a request ends with its headers. Kestrel says true for every one over HTTP/3.
- **What is no text gets 400,** as over HTTP/2: a header's value that is no UTF-8, a zero in the path. Kestrel resets that request's stream. The connection goes on, on both.

## Where the app's code runs

| `ExecutionModel` | The app runs | Footgun |
|---|---|---|
| `SinglethreadDecoupled` (the default) | the workers never call .NET: each publishes its requests into its own ring, and one .NET thread per worker - its taker - runs each request until its first `await`; the rest resumes on the thread pool | synchronous work before the first `await` holds that worker's taker, its requests wait in the ring, and once the ring is full they are refused |
| `Inlined` | on the worker that read the request, until the first `await`; then the thread pool, as under Kestrel | synchronous work before the first `await` holds every other connection of that worker |
| `Singlethread` | the handler and every `await` after it on the worker | not available yet |

**`OffloadToThreadPool`** makes `SinglethreadDecoupled` run every request on the thread pool, as Kestrel does - for an
app that blocks before its first `await`: a blocked request then holds a pool thread, and the pool grows.

Measured on one core of a Xeon E5-2690 v2 (2026-12-28), Kestrel's CPU per request against each model's - above 1, HttpAsm's server is
the cheaper; below 1, Kestrel is:

| Scenario | `SinglethreadDecoupled` | with `OffloadToThreadPool` | `Inlined` |
|---|---:|---:|---:|
| HTTP/1.1 | 1.93× | 1.73× | 1.27× |
| HTTP/1.1, a JSON answer | 1.98× | 1.77× | 1.15× |
| HTTP/2 | 2.38× | 1.66× | 2.28× |
| HTTP/1.1, pipelined | 1.58× | 1.05× | 1.43× |

So each model costs less than Kestrel in all of them. How much less depends on the machine: on one core of a Core i9-13900K the default model
takes 2.95 times less than Kestrel over HTTP/1.1, 2.72 for a JSON answer, 3.54 over HTTP/2 and 1.36 pipelined (2026-12-29). Pipelined requests with
`OffloadToThreadPool` take 1.6 times as much as Kestrel there. See [The ASP.NET Core server](../benchmarks/aspnetcore.md).

In the next version (not released yet) `Inlined` costs little more than the default model, and 1.9 to 2.9 times less than Kestrel. What holds its worker up stays the same. Over HTTPS the default model takes 3.6 times less CPU than Kestrel with HTTP/1.1 and 4.3 times less with HTTP/2, over HTTP/3 13 times less, and 3.7 times less for a client that comes for one request
([the figures](../benchmarks/aspnetcore.md#over-https-and-http3-the-next-version)).

## What an app finds

The app runs unchanged. The tests run the same apps on this server and on Kestrel, send both the same octets, and compare what the app saw, what its client got
and what the app found behind its answer, over HTTP/1.1, HTTP/2 and HTTP/3. These things differ:

- **An answer leaves whole,** once the app is done with it, and has a `Content-Length` where Kestrel sends chunks. Flushing fixes the status and the headers, as there, but
  sends nothing yet: an answer without an end, server-sent events for one, has to wait for the next phase. It lies in the server's memory until then, and from there it is sent: the next version does
  not copy a larger one any more ([what that saves](../benchmarks/aspnetcore.md#larger-answers-the-next-version); not released yet).
- **An app that fails half-way answers 500,** for nothing of its answer has left. It is the same for one that is cancelled, and for one that writes less than it announced. Kestrel has sent
  the beginning by then, and cuts the connection.
- **`RequestAborted` never fires** yet, and `HttpContext.Abort` does nothing.
- **Requests that an HTTP/1.1 client pipelines overlap** in the decoupled model, up to 32 of them, as long as all have a method that only reads (GET, HEAD, OPTIONS, TRACE) and none has a
  content; Kestrel runs them one after the other. Their answers leave in the requests' order either way.
- **A target with a character that no URI may hold gets 400** in 0.1.0-prerelease1, and the app never hears of it: `|`, `{`, `}`, `^`, `` ` ``, `\`, `"`, `<` or `>` as they are, and a `%` without two hexadecimal digits behind it. Kestrel lets them through, and browsers send some of them as a script wrote
  them: `fetch("/search?tags=a|b")` is answered there and refused here. The next version does as Kestrel (not released yet). Until then encode what you put into a URL (`encodeURIComponent`, `Uri.EscapeDataString`), as the standard has it. A tab or another control character stays refused, though Kestrel lets a tab through.
- **Header names have the letters that the client sent** (`user-agent`), where Kestrel writes the names that it knows its own way (`User-Agent`). Asking for one goes without case on both. A `RequestHeaderEncodingSelector` is asked by the names that Kestrel asks it by.
- **A request header's value has a character for each octet** (Latin-1) in 0.1.0-prerelease1. Kestrel reads it as UTF-8, and answers 400 where it is none. The next version does as Kestrel (not released yet). Until then, for a client that sends letters beyond ASCII in
  UTF-8, `Encoding.UTF8.GetString(Encoding.Latin1.GetBytes(value))` has the text; take that line out with the next version, for it spoils a text that is right.
- **Escapes in a path:** those that are UTF-8 are decoded, and `%2F` stays, as on Kestrel. Where a path's octets are no UTF-8 (`%FF`), each is a character of its own in 0.1.0-prerelease1; Kestrel leaves those escapes as the client wrote them. `%00` is a character of
  the path there, and 400 on Kestrel. The next version does as Kestrel in both (not released yet).
- **A line that ends with LF alone gets 400,** and so does a request that has both a `Content-Length` and a `Transfer-Encoding`. Kestrel takes the first, and the second too, behind whose answer it closes the connection. Where a proxy in front reads such a request in another way than the server behind it, somebody can
  hide a second request in it (request smuggling).
- **A target that is a whole URI and a Host line that names another host:** the answer is 400 in the next version (not released yet), as on Kestrel, or the app is told the URI's with `AllowHostHeaderOverride`. In 0.1.0-prerelease1 the URI's counts in any case (RFC 9112 3.2.2). Two things Kestrel refuses and this
  server does not: a Host line with capital letters beside the same host in the URI, and CONNECT with a Host line that leaves out the port.
- **A `:scheme` that is not the connection's,** over HTTP/2 or HTTP/3, gets 400 in the next version (not released yet), where Kestrel resets the stream. With `AllowAlternateSchemes` the app is told it, on both. 0.1.0-prerelease1 serves the request and tells the app the connection's own.
- **A `RequestHeaderEncodingSelector` that throws** costs its request a 500. So does an answer's value that its encoding cannot write, or writes with a line's end or a zero in it, as UTF-16 does: that would end the header. On Kestrel the connection ends in the first two cases, and in the third the octets are sent.
- **The connection is the server's.** What an app says of it is left out: `Connection`, `Keep-Alive`, `Proxy-Connection`, `Transfer-Encoding`, `TE`. So `Connection: close` closes nothing yet.
- **A status below 200 or beyond 599** is sent as 500: there is no such answer (RFC 9110 15).
- **`Connection.LocalIpAddress` is null in 0.1.0-prerelease1** where the server listens on every address. The next version names the address that the client reached, as Kestrel does (not released yet). Behind the answer, or once the client is gone, it still does if the app had asked before.
- **An IPv4 client of a server that listens on every address of both families** is `::ffff:203.0.113.7`, mapped to IPv6, as on Kestrel (not released yet), and `203.0.113.7` over HTTP/3, as there too. 0.1.0-prerelease1 listens over IPv4 alone, and there it is `203.0.113.7`. Mind it in a list of addresses:
  `RemoteIpAddress.MapToIPv4()` where `IsIPv4MappedToIPv6` says so makes them one.
- **`Connection.Id` is the client's address and port.** No other open connection has the same, but a later one may.

These are not there yet, and an app that asks for them is told so in ASP.NET Core's own way:

- **Trailers,** a request's and an answer's: `SupportsTrailers()` says no. gRPC services need them.
- **WebSockets** and other upgrades: `IsWebSocketRequest` is false.
- **A size of its own for one endpoint's requests** (`[RequestSizeLimit]`): the server's `MaxRequestBodySize` is for all. It counts the body alone. Of a chunked one Kestrel counts what stands between the chunks as well.

And these are as on Kestrel, and easily got wrong on either:

- **A request's content is read once, forwards, and ends with the answer.** `EnableBuffering` keeps a copy that can be read again until the request is over, also by an `OnCompleted` callback that is
  registered behind it. A task that nobody awaited and that goes on reading gets an `ObjectDisposedException`, and so does one that goes on writing.
- **`HttpContext` ends with its request,** and with it all that hangs on it: the request, the response, the features, the connection, the answer's stream and writer, the headers of both sides. A task that nobody awaited, and that goes on with one of them, gets an `ObjectDisposedException` or finds nothing in it; on Kestrel it reaches the
  same connection's next requests. Take along the values that you need, never the context. (It is a class of the server's own, not `DefaultHttpContext`: a cast to that one fails.) **Not so in 0.1.0-prerelease1** (the next version is not released yet): there the server uses all of it again for the thread's next request, which may be any client's, and such a task
  writes into that one's answer and reads its headers. In a container with one processor that is nearly every time: in a shop with one forgotten `await`, 350 of 400 answers to another client began with the task's line; on sixteen processors 13 of 400.
- **An answer to HEAD** says how long GET's would be, where the app says so in `ContentLength` or writes the content all the same. What it writes is not sent.
- **Behind a proxy `Connection.RemoteIpAddress` is the proxy's,** until `UseForwardedHeaders` puts the client's in its place. Say in `KnownProxies` or `KnownIPNetworks` who your proxies are: it takes the word of those, by itself of this machine alone, and from
  anybody else an `X-Forwarded-For` is what somebody claims.

## The options

HttpAsm's own, beside [Kestrel's](#where-it-listens-and-kestrels-settings):

| Option | Default | |
|---|---|---|
| `ExecutionModel` | `SinglethreadDecoupled` | [where the app's code runs](#where-the-apps-code-runs) |
| `Workers` | one per CPU the process may run on | for each endpoint; as Kestrel sizes its I/O queues |
| `OffloadToThreadPool` | false | every request on the thread pool, as Kestrel has them |
| `RingSlots` | 4,096 a worker | how many requests a worker holds for its taker: a power of two from 16 to 65,536 |
| `Admission.MaxRequestsInFlight` | no limit | over all endpoints |
| `Admission.RejectionStatusCode` | 503 | 429 for a client asking too much; any error from 400 to 599 |
| `Admission.RetryAfter` | 1 second | up to 65,535 |

And in 0.1.0-prerelease1, where Kestrel's have no effect:

| Option | Default | |
|---|---|---|
| `Listen(address, port)` | the application's URL, or 127.0.0.1:5000 | one IPv4 endpoint, and a second one is refused; port 0 lets the kernel choose. Kestrel's own call in the next version |
| `AddServerHeader` | true: `Server: HttpAsm` | the same in the next version |
| `AllowSynchronousIO` | false | the same in the next version |
| `MaxRequestBodySize` | 1 MiB (413 past it) | `Limits.MaxRequestBodySize` in the next version, with Kestrel's default, 30,000,000 |

## Refusing load

The server refuses what it cannot take in assembly, before .NET sees the request: past `MaxRequestsInFlight`, or when a
worker's ring is full, HTTP/1.1 is answered 503 (or 429) with Retry-After, and a request over HTTP/2 or HTTP/3 has its stream reset with
REFUSED_STREAM or H3_REQUEST_REJECTED - which tells the client it may send the request again, a POST included.
