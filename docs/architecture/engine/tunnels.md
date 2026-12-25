# Proxies and tunnels

Between [the upstream client](upstream.md) and an origin may stand a proxy. `httpasm_upstream_options.proxy` says how it leads
there. The upstream's members are the proxies' addresses then, and their flags go on saying what is spoken with the origin. All that
a member has holds for a proxy as it is: the policy between several, the rest after a failure, the limits and lives of connections.

| `HTTPASM_UPSTREAM_PROXY_` | The way | What goes over it |
|---|---|---|
| `FORWARD` | An HTTP proxy reads each request and sends it on | HTTP/1.1, to every `http` origin there is, over the same connections |
| `CONNECT` | An HTTP proxy opens a tunnel (RFC 9110 9.3.6) | HTTP/1.1 or HTTP/2, in the clear or over TLS, to one origin |
| `SOCKS5`, `SOCKS4A` | A SOCKS server opens a tunnel, to a name that it looks up itself or to an address | the same |
| `SOCKS4` | A SOCKS server opens a tunnel, to an IPv4 address | the same |

An HTTP proxy may be spoken to over TLS itself. HTTP/3 goes through none of these: `httpasm_upstream_create` answers `-EOPNOTSUPP` for a
member that speaks it, and an alternative service that an origin names (`Alt-Svc`) leads nobody around the proxy.

## Requests to a proxy that reads them

The request-line names the whole URI, `GET http://origin.example/path HTTP/1.1`, with Host beside it (RFC 9112 3.2.2). `OPTIONS *` goes as
that URI without a path, of which the last proxy makes `*` again. `Proxy-Authorization` joins each request from the upstream's options, unless
the request has one of its own. What the proxy says for itself, a 407 (Proxy Authentication Required) too, is an answer like any other here.

## How a tunnel is made

1. **The dial connects to the proxy,** and shakes hands with it where it speaks TLS.
2. **The proxy is asked,** by a CONNECT or by SOCKS' messages, one at a time, each answered whole before the next one goes. SOCKS would allow more
   at once, but microsocks 1.0.5 loses a request that comes with the greeting.
3. **Nothing for the origin goes before the proxy said yes.** A proxy that refuses would read it as the next request of its own
   (RFC 9931 8).
4. **Then the connection is what a connect to the origin would have left:** the origin's TLS handshake, HTTP/2's preface or the request
   follow (`tunnel.asm` ends, and `upstream.asm` goes on where it goes on without a proxy).

To the rest of the client all of this is one dial. One timer runs over it, `connect_timeout_ms`, to the end of the origin's own handshake. It
has one place among its member's connections, and one cancel or stop ends it wherever it is. (Where HTTP/2's requests share it, the cancel of
the one that began it leaves it [five seconds more](upstream.md#connections).)

**Any 2xx opens the tunnel,** whatever its Content-Length and Transfer-Encoding say (RFC 9112 6.3): the octet behind its head is the tunnel's first.
.NET's own handler takes a 200 alone.

### Two TLS layers on one socket

An origin's TLS may lie inside a proxy's. A layer that has another below it seals its records into that one and reads them out of it, and only the
lowest touches the socket. So a layer is written once, and what stands above it need not know how many there are.

What the origin says and what the proxy says stay apart:

- **An answer that ends with its connection is whole when the origin said so,** by the close_notify of its own layer. However politely the proxy
  closes, the answer is cut.
- **A proxy whose TLS breaks inside an open tunnel is a broken connection.** Its TLS code would pass for the origin's.

### How far the origin is

Over HTTP/2 a stream's window follows how far the server is (see [the upstream client](upstream.md#how-far-an-answer-may-come-ahead-of-its-reader)),
which the kernel knows from the connection's round trip. Behind a proxy that round trip ends at the proxy, next door perhaps with an ocean behind
it. There the server's acknowledgment of the client's SETTINGS is timed instead.

## Who asks

A proxy may want to know who is asking. The options hold a value for `Proxy-Authorization`, or a user name and a password for SOCKS, and that is all
for a proxy that takes the same words each time. For every other scheme there is `on_tunnel`. A worker calls it before each CONNECT: first with
nothing refused, then after each answer that is no 2xx, with that answer's status and fields. It says 0, and the CONNECT goes as the options have it, or the
refusal stands; or it says 1, and `httpasm_upstream_tunnel_authorize` brings the value, from inside the call or at any time later, from any thread.

A dial that asked is told once how it ended: with the answer that opened the tunnel, before anything goes into it, or with a status of 0 when no
tunnel came of it. That answer may hold what the next CONNECT needs (Digest's next nonce) or the proxy's own proof (Negotiate's last token): a caller whom it
does not convince refuses the proxy there, and the requests hear `HTTPASM_ERROR_PROXY` + `EACCES`.

- **A refusal is the dial's matter.** No request that waits for the tunnel ever hears a proxy's words for its origin's.
- **Every question has a number of its own, and the next one names it.** NTLM's third message answers a refusal of its first, and several dials may be on their way at
  once. What a caller keeps for a dial it keeps under its last number, until the end is told.
- **The next CONNECT takes the same connection where the proxy keeps it,** which NTLM needs: up to 64 KiB of the refusal's content are read out for that.
  squid keeps it. tinyproxy closes, and then a new connection takes over the dial with its requests, its place and what is left of its time.
- **A proxy may close while the answer is on its way, or say something:** a 408 (Request Timeout) to a client that is silent for too long. Whatever it says then
  answers no CONNECT, for none has left. The CONNECT goes over a new connection, and once more where the close met it on its way.
- **A value that comes too late finds nobody** and is wiped: the dial's time is over, its request was cancelled, the server stops.
- **After sixteen CONNECTs a refusal stands,** for a callback that gives the same wrong answer for ever.
- **Interim answers (1xx) are dropped, 64 KiB of them at most** for one CONNECT, as a head may have: a proxy that says nothing else for ever is given up.

**Footgun:** `on_tunnel` may be called until the servers whose workers dial have stopped, whoever released the upstream before: its context has to last as long.

**Footgun:** a Digest value is good for one CONNECT. squid 6.13 took one twice and refused the next (`stale=true`). That is why the question
comes before the first CONNECT too: a caller who knows what the proxy wants spares it a refusal for every tunnel.

## What a request hears when the way fails

Every such error has a bit in it, `HTTPASM_ERROR_PROXY`, which says that the request may be tried another way, whatever its method: nothing of it was sent on
the way that failed. If it went before, over a connection that ended, the client had sent it again by the same right: the origin said that it had not processed it
(HTTP/2's GOAWAY and REFUSED_STREAM), or its method may be repeated.

| What happened | The error, its sign left out |
|---|---|
| The proxy could not be reached, closed, or said nothing until the time was over | `HTTPASM_ERROR_PROXY` + the errno |
| Its TLS failed: a certificate, an alert | `HTTPASM_ERROR_PROXY` + the TLS code |
| It refused the CONNECT | `HTTPASM_ERROR_PROXY_STATUS` + its status |
| It opened the tunnel, and `on_tunnel` would not have it | `HTTPASM_ERROR_PROXY` + `EACCES` |
| Its answer to CONNECT is no HTTP | `HTTPASM_ERROR_PROXY` + `HTTPASM_ERROR_RULE` + the rule |
| It speaks SOCKS and refused | `HTTPASM_ERROR_PROXY_SOCKS5` + RFC 1928's reply, `_SOCKS4` + SOCKS 4's |
| None of the methods offered will do, or not that user and password | `HTTPASM_ERROR_PROXY_SOCKS_METHOD` + the method, `_USER` + the status |
| Its answer is no SOCKS | `HTTPASM_ERROR_PROXY_SOCKS_ANSWER` |

In the open tunnel errors are the origin's, as without a proxy.

## Secrets

`Proxy-Authorization`'s value, the user name and the password are secrets. They are kept in one block, which is wiped before it is freed, as is every message
and every request that carried one, wherever it ended. Whether a value may be a field's value is found by looking at every octet of it and deciding
once. [Two checks](../../proof/constant-time.md) hold this: valgrind follows the secrets through whole dials, and `tests/native/leftovers` looks for them in
all the memory the process has once an upstream is gone.

## What it costs

Counted on 2026-12-25 in the client's own instructions a request, on a Xeon E5-2690 v2 (`benchmarks/upstream/cost.sh`):

| A request on an open connection | without a proxy | through one |
|---|---:|---:|
| HTTP/1.1, a proxy that reads the requests | 2,965 | 3,040 |
| HTTP/1.1, a tunnel | 2,965 | 2,955 |
| HTTP/1.1 over TLS, a tunnel | 6,076 | 6,079 |
| The same, and TLS to the proxy too | 6,076 | 9,304 |
| HTTP/2 over TLS, 32 at once, a tunnel | 6,399 | 6,399 |

**An open tunnel costs a request nothing:** the connection is what a connection to the origin is. TLS to the proxy costs what a TLS layer costs, for everything
is sealed and opened twice. A dial takes 4,672 instructions without a proxy, 5,966 with a CONNECT and 7,494 with SOCKS 5's three messages; over TLS, whose handshake is
three million, neither shows. What a caller feels of a tunnel is its way: one wait for the proxy with CONNECT, one with SOCKS 4, two with SOCKS 5 and three where
it asks for a user name.

**Who has no proxy** pays 7 to 39 instructions a request, at most eight in a thousand: each post and each dial looks once whether there is one, and a TLS connection
at each read and write.

## Not built

- **GSSAPI for SOCKS 5** (RFC 1961), which RFC 1928 asks of every client. A server that takes nothing else ends the dial as
  `HTTPASM_ERROR_PROXY_SOCKS_METHOD`.
- **UDP through a proxy,** and so HTTP/3: SOCKS 5's UDP ASSOCIATE is never asked for.
- **HTTP/2 to the proxy itself.** CONNECT goes over HTTP/1.1, one tunnel a connection.
- **Resuming TLS sessions,** with a proxy as with an origin over TCP.
