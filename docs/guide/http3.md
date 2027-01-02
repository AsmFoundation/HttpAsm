# HTTP/3

A server serves HTTP/3 when its options carry a QUIC configuration: a UDP socket per worker and family joins each
TCP listener, on the same port. [An HTTP/3 server and client](../examples/http3.md) is a whole program.

## What it takes

1. **A TLS configuration of QUIC's own:** `HTTPASM_TLS_QUIC` in its flags, `h3` as its protocol - the same key and
   chain as the HTTPS one.
2. **A QUIC configuration:** the server's role, that TLS configuration, the transport parameters, the versions,
   the random source, and two secret keys - the stateless reset key (32 random octets) and the address-token key
   (an AES-GCM key) - initialized by `httpasm_quic_config_init`.
3. **`options.quic`** pointing at it, beside `options.tls`.

The transport parameters must let a client open HTTP/3's three unidirectional streams - `initial_max_streams_uni`
3 or more and `initial_max_stream_data_uni` 1,024 or more, both present - or `httpasm_server_create` refuses the
configuration.

## How clients find it

The first answer of each HTTPS connection carries `Alt-Svc: h3=":PORT"; ma=86400`, and a client that reads it uses
HTTP/3 for the origin's next requests. `HTTPASM_SERVER_NO_ALT_SVC` turns it off - for a server advertised otherwise,
behind a balancer, say. A server that has HTTP/3 for some of its names and not for another gives that one's TLS configuration
`HTTPASM_TLS_NO_ALT_SVC` (not released yet), or its clients try what is not there. See [Alt-Svc](../architecture/http/alt-svc.md).

## HTTP/3 alone

Not released yet. With `HTTPASM_SERVER_HTTP3_ONLY` a server opens QUIC's UDP sockets and no TCP listener: for a program whose TCP
side is another server's on the same port, or that is to have none. It takes `quic` and no `tls`, and with port 0 the kernel
chooses among UDP's ports.

**Footgun:** browsers learn of HTTP/3 from an answer over TCP, or from DNS. A server like this is met by clients that were told
to speak HTTP/3.

## Options that matter

| Option | Default | When to change it |
|---|---|---|
| `quic_connections` | 1,024 per worker | more concurrent QUIC clients per worker; each takes some 50 KiB while it is idle, and 190 KiB at the most with the usual limits, and one that is not there nothing ([Memory and threads](../architecture/memory-and-threads.md#a-servers-buffers)); in 0.1.0-prerelease1 640 octets for each that may come, from the start on |
| `quic_retry_above` | by itself, with a token key | new clients prove their address first, by a Retry, once the handshakes in progress on a worker hold half of the places that its established connections leave of `quic_connections`; so whoever invents addresses never gets the last places, and on an ordinary day nobody pays the round trip. A number of yours: past so many handshakes. In a server that has [`max_connections`](server.md#how-many-clients-there-may-be) both hold for these places as well, of which all workers together may have no more in handshakes than are left. `HTTPASM_QUIC_RETRY_NEVER`: never. (In 0.1.0-prerelease1 nothing set is never; the next version is not released yet) |
| `HTTPASM_SERVER_QUIC_RETRY` | off | every new client proves its address: a round trip more for each that has no token of an earlier connection. (In 0.1.0-prerelease1 any octets in place of a token went past it, and past `quic_retry_above`) |
| `HTTPASM_SERVER_URING` | epoll | servers whose traffic is mostly large answers over QUIC: io_uring measured 7-12% less of the server's work for 1 MiB answers |
| `config.cc`, `config.slow_start` | CUBIC with HyStart++ | the default measured best across 216 simulated networks |
| `config.flight` | 256 packets | paths whose bandwidth times round trip passes what 256 datagrams carry (about 30 Mbit/s at 80 ms) |
| `HTTPASM_QUIC_CF_RESUME` | off | Careful Resume: returning clients start near the rate they had |
| `params.max_idle_timeout` | none: yours to set | hardly ever: who is gone is found by [the times that clients have](server.md#how-long-a-client-is-waited-for), and this one ends a connection as well whose request your program works on for longer. But in 0.1.0-prerelease1 always (30,000 ms, say): nothing else there ends the connection of a client that vanished, which keeps its place among `quic_connections` for good, in the middle of its handshake too |
| `params.initial_max_data` | none: yours to set | it bounds what a connection may hold when packets are lost: up to that and a quarter more, from the heap, for as long as a gap is open |
| `config.window_most` | 0: a stream's receive window stays as `params` gave it | clients far away that upload: the window doubles, up to this, while the client waits for it (the library's clients set 16 MiB for what they download) |
| `config.room` | the heap | that memory's source: a pool of your own, or a budget over all connections (answer NULL and the packet is dropped, for the client to send again) |

## What the server does over HTTP/3

The same handlers, deferral and rings as HTTP/1.1 and HTTP/2, with `version` 30; push with `httpasm_exchange_push`;
0-RTT for clients whose ticket allows it, bound to the server's HTTP/3 settings. The server's QPACK encoder uses
the static table alone, so its answers never block a stream.

In the next version (not released yet) also what HTTP/1.1 and HTTP/2 had before it: the program
[judges its clients' certificates](https.md#judging-clients-certificates), keeps
[something with a connection](server.md#keeping-something-with-a-connection), and learns
[both ends of it](server.md#addresses).

## The client

`httpasm_client_connect_quic` makes an HTTP/3 client: the handshake done before it returns, version 1 with version
2 offered, many requests at once with `httpasm_client_send_many`, 0-RTT with a saved session. See
[Fetching with the client](client.md).

## Footguns

- **The kernel's limit on a socket's receive buffer.** Each QUIC socket asks for 4 MiB, and the kernel grants `net.core.rmem_max` at most, 208 KiB
  on many systems as installed. What finds no room is dropped, and its sender slows down. That is enough for a client uploading alone. With
  eight at once a busy server took 474 uploads of 1 MiB a second with all it asks for, and 328 with 208 KiB:
  `sysctl -w net.core.rmem_max=4194304` where clients upload over HTTP/3.
- **Without a `token_key` the server cannot ask for proof of an address.** A first packet needs no secret: 1,024 of them from invented addresses, 1.2 MB in all, fill a worker, and it refuses every client until the time that a handshake has
  is over for them (`times.handshake_ms`, a minute by itself; in 0.1.0-prerelease1 `params.max_idle_timeout`). Give the configuration the key, and draw a new one with each start if you have nowhere to keep it: only clients that come back with an older token pay a round trip then.
- **0.1.0-prerelease1 cuts no slow client over HTTP/3.** `idle_timeout_ms` and `min_data_rate` are for HTTP/1.1 and HTTP/2 there: a client
  that sends a PING now and then keeps its connection and its streams for as long as it likes, whatever it has sent or
  read of them. `quic_connections`, `initial_max_streams_bidi`, `max_body` and the size of your answers bound what it
  holds ([Limits](../architecture/http/limits.md#connections)). The next version (not released yet) waits for it [as over the other two](server.md#how-long-a-client-is-waited-for).
- **One server per port:** another program's SO_REUSEPORT UDP socket on the port, under the same user, joins the group
  and takes a share of the datagrams. It need not name the port: a UDP socket that has the option set and asks for any
  port (a bind to 0) may be given your server's, for Linux does not pass over ports that are held so. In programs that
  run beside the server, set the option once the socket is bound.
- **A fork keeps a copy of the UDP sockets** until it execs; HttpAsm takes its sockets out of the port's group when it
  stops, on Linux 5.7 and later.
