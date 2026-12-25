# Proxies

How `HttpAsmHandler` goes through an HTTP or a SOCKS proxy.

```csharp
var options = new HttpAsmClientOptions
{
    Proxy = new WebProxy("socks5://proxy.example.com:1080") { Credentials = new NetworkCredential("user", "password") },
};
using var client = new HttpClient(new HttpAsmHandler(options));
```

| `Proxy` | A request goes |
|---|---|
| Never set | where the machine's settings say, as with .NET's handler: `HttpClient.DefaultProxy`, which reads the `http_proxy`, `https_proxy`, `all_proxy` and `no_proxy` variables |
| `null` | to its server directly, whatever they say |
| An `IWebProxy` of your own | where it says; it is asked for every request, `IsBypassed`, then `GetProxy` |

`SocketsHttpHandlerOptions` has .NET's two settings for it. There `UseProxy = false` goes directly, and a `Proxy` that is null means the
machine's.

Only the `Workers` engine, the default, goes through proxies. `Blocking` refuses a request that has one before it
(`NotSupportedException`): it does not go around it.

## How a proxy is spoken to

The proxy's address says it:

| The proxy | An `http` request | An `https` request |
|---|---|---|
| `http://`, `https://` | The proxy reads it and sends it on | Goes through a tunnel (CONNECT), with the server's own TLS inside it |
| `socks5://` (`socks5h://`), `socks4a://` | Goes through a tunnel | The same |
| `socks4://` | Goes through a tunnel, to an IPv4 address | The same |

- **An `https://` proxy is spoken to over TLS,** and its certificate is judged as a server's is: by the system's roots or by
  `TrustedRoots`, for the name in its address.
- **The proxy looks the server's name up,** and this machine need not know it. A `socks4://` proxy can only be told an
  address, so there the name is looked up here.
- **HTTP versions.** HTTP/2 goes through a tunnel as it goes without a proxy. HTTP/3 goes through none, for it runs over UDP: a
  request that may go lower does, at once, and one that may not fails (`VersionNegotiationError`).
- **Connections.** All `http` servers behind an HTTP proxy share the connections to it, and `MaxConnectionsPerOrigin` counts
  these together. A tunnel leads to one server, and its connections are counted for that one.
- **`ConnectTimeout` covers the whole way:** the proxy, the tunnel, the server's TLS handshake.

## A proxy that asks

The credentials are the proxy's own (`IWebProxy.Credentials`), or `DefaultProxyCredentials` where it has none. Which of the two is settled
at the handler's first request. Footgun: another object put into the proxy's `Credentials` later is not seen, as with .NET's handler. A
password that has to change while the handler runs belongs in a `CredentialCache`, whose entry can be taken out and put in anew.

- **A SOCKS 5 proxy** is told the name and the password if it wants them, a SOCKS 4 one the name. They are looked up with every request.
- **An HTTP proxy that wants to know who asks (407)** is answered with Negotiate, NTLM, Digest or Basic, the strongest of those it
  offers that there are credentials for. They are looked up by the proxy's address, never by the server's. What it took once goes
  with every later request and every later tunnel, until the proxy refuses it, or the `CredentialCache` has it no more.
- **A second refusal stands:** it is the answer of a request that the proxy reads, and the end of a tunnel.
- **A request that the proxy reads is sent again with its content.** One whose content can be read only once fails there, unless the
  proxy took the credentials before, or the request has `ExpectContinue`. Set that for a content of more than 64 KiB too, where it may
  be the first thing such a proxy sees: squid stops reading a content that it refused there, and the request would wait until its
  timeout.

## When the way fails

The exception says so as .NET's handler does, and its message names the proxy:

| What happened | `HttpRequestError` |
|---|---|
| The proxy would not open the tunnel | `ProxyTunnelError`, an HTTP proxy's status in `StatusCode` |
| Its name was not found | `NameResolutionError` |
| It was not reached | `ConnectionError` |
| Its certificate was refused | `SecureConnectionError` |

Such a request can safely go again, whatever its method: no server saw it. What a proxy that reads the requests says for itself, a 502
say, is an answer like any other.

## Footguns

- **A machine's `http_proxy` holds for this handler too.** A program that says nothing of proxies sends its `http` requests to
  whoever that variable names, to read and to change. Set `Proxy = null` where nothing may stand between.
- **An `IWebProxy` that throws means no proxy,** as for .NET's handler: the request goes to the server directly. Where nothing may
  go around the proxy, catch what can fail inside it, and return the proxy's address all the same.
- **A user and a password in a proxy's address are not read** (`new WebProxy("socks5://user:password@...")`): set `Credentials`. The
  machine's variables may hold them.
- **`TrustedRoots` judges an `https://` proxy too.** A handler that trusts the servers' private root alone refuses a proxy with a
  public certificate.
- **A `Proxy-Authorization` that your program writes goes where its request goes,** as with .NET's handler: to the origin, through a tunnel or
  with no proxy at all, and to the proxy only where that one reads the request. `Credentials` tell the proxy alone.
- **One handler is one user at a proxy too.** A tunnel that was opened in one user's name carries the next request to its server, whoever
  the credentials name by then.

Where this differs from .NET's handler: [Coming from SocketsHttpHandler](httpclient-moving.md#proxies). What goes over the wire:
[Proxies and tunnels](../architecture/engine/tunnels.md).
