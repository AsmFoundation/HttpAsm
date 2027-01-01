# The engine

The engine is the library's Linux side: the code that owns sockets, threads and clocks, and feeds the
core's codecs and engines from them. It lives in `src/HttpAsm/`, one file per part.

| File | What it does |
|---|---|
| `server.asm` | A server's life - create, start, stop, destroy - and each worker's event loop |
| `connection.asm` | One HTTP/1.1 connection: the request loop (head, body, trailers, the handler), answers into the output buffer, flushing with back-pressure, closing |
| `h2.asm` | HTTP/2 on a connection: frames parsed in place, streams, flow control, SETTINGS, answers framed |
| `buffers.asm` | A worker's buffers, lent to its connections for as long as something is in them |
| `fold.asm` | An idle HTTP/2 connection's streams and HPACK tables, packed into what is in them, and unpacked for its next frame |
| `tls.asm` | HTTPS: each connection's TLS layer between its socket and the HTTP layers, on both backends |
| `seal.asm` | What a client sends over TLS: large contents in whole records, and in one send what belongs together |
| `uring.asm` | The io_uring backend, in place of epoll when asked for and offered |
| `udp.asm` | QUIC's datapath: each worker's UDP sockets, batched receiving and sending |
| `xdp.asm` | AF_XDP's in its place, for a NIC with zero-copy where a program asks for it |
| `quic_driver.asm` | A worker's QUIC connections: routing datagrams, starting connections, the stateless replies, the timers, hand-overs between workers, sending, the stop |
| `h3.asm`, `hq.asm` | The applications over QUIC: HTTP/3, and hq-interop (HTTP/0.9 over QUIC, the interop runner's) |
| `timers.asm` | A worker's QUIC timers: a 4-ary heap |
| `exchange.asm` | The C ABI a handler uses: the request, its body and trailers, the answer now or later, refusals, push |
| `date.asm` | The Date field's value, formatted once a second |
| `client.asm`, `client_quic.asm` | The client: HTTP/1.1 in the clear or over TLS, and HTTP/3 over QUIC |
| `upstream.asm`, `uh2.asm`, `uh3.asm` | The upstream client, asynchronous on the workers: its pools and HTTP/1.1, HTTP/2, HTTP/3 |
| `race.asm`, `altsvc.asm`, `sessions.asm` | Which of HTTP/3 and TCP carries an origin's requests, where its HTTP/3 is, and what later connections resume |
| `tunnel.asm` | The upstream client's way through a proxy: requests to one that reads them, tunnels by CONNECT and SOCKS |
| `idle.asm` | Where the upstream client's connections idle, for the requests posted to it |
| `pinned.asm` | The upstream client's connections that one caller keeps for its next request, as NTLM and Negotiate need |
| `proxy.asm` | The proxy: a handler that routes requests by host to upstreams |
| `cookies.asm` | A cookie store that any number of threads may ask |
| `fetch.asm`, `online.asm` | Fetching what certificates name, and online verification with its shared cache |
| `trust.asm` | Trust stores from files and directories |
| `random.asm` | The random source: the kernel's `getrandom` |
| `cpu_abi.asm`, `abi.asm` | The CPU tiers' choice at load; the ABI's version and structure sizes |

## A request's path

On a cleartext HTTP/1.1 connection:

1. **Accept.** The kernel spreads new connections across the workers' listeners in the port's
   SO_REUSEPORT group: no accept lock, no hand-off, and a connection never changes thread.
2. **Read.** The worker reads into an input buffer that it lends to the connection, which always starts with the current
   message. It has it back once nothing is left in it (see [A server's buffers](../memory-and-threads.md#a-servers-buffers)).
3. **Parse in place.** The core's HTTP/1.1 parser fills an `httpasm_request` whose pointers point into that
   buffer; the body is read and, when chunked, decoded.
4. **Deliver.** The handler is called on the worker - or, under ring delivery, the request is published to
   the worker's ring at the end of its turn.
5. **Answer.** An answer given in the handler is written into the connection's output buffer at once; one
   given later from another thread is serialized there and posted to the worker, and all that the worker finds for a connection
   at once leave in one send.
6. **Flush.** Every request a read brought is answered before the flush, so pipelined requests cost one
   send, not one each; answers leave in request order, and the octets after an answered request move to the
   front of the input buffer. **Back-pressure:** while more than a set amount of output waits to be sent,
   the connection is not read, so a client that sends requests and never reads the answers cannot make the
   server buffer without bound.

HTTP/2 runs the same way with frames in place of lines: streams are independent, and a deferred stream holds
up nothing else. HTTPS adds the TLS layer between the socket and the buffers. QUIC replaces the listener and
the connection's socket with the worker's UDP sockets and a QUIC connection per client.

## The parts

- [Workers](workers.md): one per CPU, the loop's turn, handlers and rings, deferral, the stop.
- [epoll and io_uring](backends.md): the two backends, which is the default and why.
- [Timers and timeouts](timers.md): what a client owes and how long it has, the wheel of TCP's deadlines, QUIC's timer heap.
- [The client](client.md): HTTP/1.1, HTTPS and HTTP/3 from the calling thread.
- [The upstream client](upstream.md): HTTP/1.1, HTTP/2 and HTTP/3 on the workers, posted from any thread.
- [Proxies and tunnels](tunnels.md): that client behind an HTTP proxy or a SOCKS server.
