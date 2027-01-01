# Footguns

`httpasm.h` marks every behavior that could surprise a caller with `Footgun:`, beside the call it belongs to (see the
[Reference](../reference/index.md)). These are the ones most programs meet. Those of the .NET packages stand on their pages:
[HttpClient](httpclient.md#footguns) and [ASP.NET Core](aspnetcore.md).

## The server

- **A handler must not block.** Every connection of its worker waits meanwhile. Defer the request and answer from
  another thread instead ([Answering later](../examples/defer.md)).
- **Every deferred exchange must be answered before `httpasm_server_destroy`.** An exchange never answered leaks its
  connection's memory; an answer after the destroy uses freed memory.
- **Naming one family's address listens on that family alone.** A server told 127.0.0.1 never listens on IPv6.
- **One server per port.** Another process's SO_REUSEPORT socket on the port, under the same user, joins the group and
  takes a share of the connections or datagrams. A second HttpAsm server fails to start there with QUIC, and shares the
  port over TCP alone ([Ports](server.md#ports)).
- **A short `idle_timeout_ms` cuts clients that read slowly, however steadily,** and so does a short `times.answer_grace_ms` with a
  high `times.answer_rate`. They are seen to read only when their
  kernel says that there is room again, which may take nearly all of their receive buffer
  ([what moved](../architecture/engine/timers.md#what-moved)). The default of 60 seconds leaves them time; a second or two
  may not. Over HTTP/3, where 0.1.0-prerelease1 cuts nobody, it is the client's window that opens in such lumps.
- **On Linux 6.14 to 7.2, io_uring's rings are charged to `RLIMIT_MEMLOCK`,** and a worker past it silently runs on
  epoll: check `httpasm_server_io`.
- **The thread that started a server on io_uring can meet an `EINTR` without a signal** some tens of milliseconds after the
  server stopped, in an `epoll_wait` or a `recv` with a time limit of its own ([why](../architecture/engine/backends.md#falling-back)).
- **In 0.1.0-prerelease1 a server on io_uring needs a kernel that has memory left.** Where it has none in the moment in which
  a connection closes, one client's octets can go to another one ([why](../architecture/engine/backends.md#io_urings-safety-by-construction)).
  The next version has nothing of it (not released yet). epoll, the default, never had.
- **`httpasm_exchange_refuse` is only for a request nothing acted on:** HTTP/2's REFUSED_STREAM tells the client it may
  send it again. Once the program touched it, answer 503.
- **A 2xx answer to CONNECT is refused:** the server carries no tunnels.
- **With `HTTPASM_H1_RAW_TARGETS` a target is no URI any more** (not released yet): it may hold `<`, `"` and `\`. Escape it before
  it goes into a URI or a page ([Targets that are no URIs](server.md#targets-that-are-no-uris)).
- **A body that you lent is not yours again before the server says so** (`httpasm_exchange_respond_borrowed`, not released yet): freed or changed
  earlier, another answer's octets leave in its place. And what the server calls then runs on a worker, where nothing may block
  ([Large answers](server.md#large-answers)).
- **Push before answering the exchange,** or the client may already have asked for the resource.

## TLS

- **Without a trust store, the engine proves only that the peer holds its certificate's key** - not who the peer is.
- **The configuration's callbacks run on every worker at once:** they must be thread-safe.
- **A stapled OCSP response expires:** refresh the configuration before nextUpdate.
- **The default revocation rule judges every certificate, hard:** with stapling alone, judge the end entity alone.
- **Ticket keys:** rotate no faster than the ticket lifetime, and never reuse a secret under two names.
- **`HTTPASM_TLS_TLS12_ONLY` gives up TLS 1.3's protections** for every client.
- **A client clock floored to milliseconds makes 0-RTT fail at random** if the configuration claims it is exact.
- **The key log** lets whoever reads it read and forge every logged connection.

## The client

- **Without `httpasm_client_limit`, the server sets the cost:** `timeout_ms` bounds each wait, not their sum.
- **With 0-RTT, the handshake's failures fail the next call,** not the connect.
- **Every pointer in an answer dies at the client's next call.**
- **A tunnel's value may be good once.** An upstream behind a proxy sends its options' `Proxy-Authorization` with every CONNECT, which Basic allows and
  Digest does not: a scheme that never says the same twice belongs in `on_tunnel`.
- **`on_tunnel` runs on a worker, whose other connections wait meanwhile.** Return 1 and answer from another thread when the value takes time.
- **A redirect takes a field of your own along,** to whatever origin a server names. `httpasm_redirect_keeps` knows the fields that are
  secrets by their definition, and no `X-Api-Key`: hold it back when `HTTPASM_NEXT_CROSSES` is set.
- **A cookie store knows no public suffixes** but those of one label. Without the `public_suffix` function a server at `a.co.uk` can set a
  cookie that `b.co.uk` is sent.
- **Basic hides nothing,** and a Digest session is as good as the password: wipe the text once it is sent, and the session
  (`httpasm_digest_wipe`) once no request needs it any more.

## QUIC

- **A stream never consumed to its end, or never finished, keeps its slot** - and a slot of the peer's is a stream it
  may not open.
- **An idle connection stays only by sending** (`httpasm_quic_ping`), never by calling more often.
- **QUIC's idle timeout ends requests too:** with a `params.max_idle_timeout` a connection ends over which nothing goes for so long, though the program is
  still working on its request. A server finds who vanished without one, by [`times`](server.md#how-long-a-client-is-waited-for). But not in 0.1.0-prerelease1: there 0 is none, in a handshake too, and
  each client that is gone holds one of `quic_connections` for good.
- **A datagram queued for a larger path that the connection left is dropped unsent.**
- **`httpasm_quic_open_ct` leaves the plaintext 4 octets past the packet number's start,** not where
  `httpasm_quic_open` leaves it.
- **Decide a packet is a duplicate only after it opened,** never from its number alone.

## Certificates and fetching

- **What online verification fetches is chosen by the peer's certificates;** its address policy, fetch count and body
  bounds are the defense.
- **A CRL in the online cache is consulted until its own nextUpdate,** whatever max-age says.
- **`httpasm_trust_store_load_system` reads the files on every call:** load once.
- **`httpasm_trust_store_free` frees only a store the library loaded.**

## Content codings

- **A body cut short is no error to `httpasm_decoder_decode`,** which cannot know that nothing more will come. Only
  `HTTPASM_DECODER_DONE` says that a body ended well.
- **A few octets can stand for millions.** The decoder never holds more than its block of memory; how much of a body to read is
  the caller's to bound.
- **`httpasm_decoder_move` carries a decoder to another block, never `memcpy`:** it holds addresses of its own tables.

## Memory

- **Deep frames:** RSA signing (about 48 KiB), loading a private key (90 KiB), a PKCS #12 file (125 KiB), Brotli
  certificates (60 KiB more) need that much of the calling thread's stack. The library's own threads have 1.5 MiB at least; a
  thread of your own on Alpine has 128 KiB unless you give it more.
- **Structures that hold secrets are the caller's to wipe:** a private key, an AES-GCM key, a QUIC packet key.
