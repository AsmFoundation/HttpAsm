# The upstream client

The asynchronous client is the server's workers turned outward. A request comes from a handler that sends its own
exchange on, as a proxy does, or is posted from any thread; a worker sends it over connections it keeps and calls back
with the answer. `HttpAsmHandler`, the handler for .NET's `HttpClient`, runs on it (see
[HttpClient](../../guide/httpclient.md)).

| Send with | From | The answer |
|---|---|---|
| `httpasm_exchange_send` | a request's handler: the worker that read the request sends it on | `done()` on that worker, where the exchange is answered at once |
| `httpasm_upstream_post` | any thread | whole, to `done()` on the worker |
| `httpasm_upstream_post_borrowed` | any thread, the body lent rather than copied | the same |
| `httpasm_upstream_post_streamed` | any thread | the head first, then the body: pushed as it comes, or pulled into buffers the caller lends. What came behind it is told with its end |
| `httpasm_upstream_post_upload` | any thread, the content following in pieces | as a streamed post's |

A program that only sends creates a server that opens no listener (`HTTPASM_SERVER_NO_LISTEN`), whose workers run for
the posts alone.

## Its parts

| File | What it does |
|---|---|
| `upstream.asm` | Members, pools, dials, HTTP/1.1, TLS over TCP, streamed answers and uploads |
| `seal.asm` | What goes out over TLS over TCP, for the blocking client too (see [below](#what-goes-out-over-tls)) |
| `uh2.asm` | The engine for connections that carry many requests at once - the queue, the open streams, their windows, readers, retries and cancels - and HTTP/2's half of one |
| `uh3.asm` | HTTP/3's half: the UDP socket, QUIC's timers, requests as QUIC streams |
| `race.asm` | Which of HTTP/3 and TCP carries an origin's requests |
| `altsvc.asm` | Where an origin's HTTP/3 is, as its answers say |
| `sessions.asm` | The TLS sessions and address tokens kept for later HTTP/3 connections |
| `pools.asm` | A worker's pools: one for each upstream that it has a connection to, or a request for (see [below](#what-a-worker-keeps-of-an-upstream)) |
| `idle.asm` | Which worker a posted request goes to: one where a connection idles (see [below](#where-a-post-goes)) |
| `pinned.asm` | The connection that one caller keeps from an answer to the next request (see [below](#a-connection-for-one-caller)) |
| `tunnel.asm` | The way through a proxy, where the members are proxies (see [Proxies and tunnels](tunnels.md)) |
| `proxy.asm` | The proxy: a handler that routes by host to upstreams and relays |

## An upstream

An upstream is a list of members - addresses, IPv4 or IPv6 - with a policy (the first that is up, or one after
another), the bounds of its waits, and a TLS and a QUIC configuration where its members need them. Every worker shares
it, and each worker keeps connections of its own to the members: nothing in a worker's pool is shared, so nothing there
takes a lock. A member whose dial fails rests, by a stamp all workers read, and requests go to the others; with
`HTTPASM_UPSTREAM_FAIL_FAST`, a client's way, the request fails at once with the dial's own error.

What a member speaks is its flags':

| `HTTPASM_UPSTREAM_MEMBER_` | Speaks |
|---|---|
| `PLAIN` | HTTP/1.1 in the clear |
| `TLS` | over TLS, HTTP/2 where the configuration offers `h2` and the server takes it, else HTTP/1.1 |
| `H2C` | HTTP/2 in the clear by prior knowledge |
| `TLS`, `H2C` | HTTP/2 over TLS alone |
| `H3` | HTTP/3 alone |
| `TLS`, `H3` | HTTP/3, or what TLS over TCP chooses: found out by a race |
| `TLS`, `H2C`, `H3` | HTTP/3 or HTTP/2, by the same race |

## A post's path

1. **On the caller's thread** the request's head is written as HTTP/1.1 writes it, whatever will carry it, and its body
   copied or lent.
2. **Pushed** onto a worker's lock-free stack: over HTTP/1.1 one where a connection idles, or the next in turn (see
   [below](#where-a-post-goes)). The worker's eventfd is written only if it sleeps.
3. **The worker takes the stack whole.** Requests of one batch that go to the same HTTP/2 or HTTP/3 connection leave in
   one write.
4. **Placed.** HTTP/1.1 takes an idle connection, the newest first, or dials. HTTP/2 and HTTP/3 make a stream of it: the
   head is read back and encoded with HPACK or QPACK on the worker, for that state is the connection's.
5. **Answered.** The callbacks run on the worker with pointers into its buffers, valid until they return.

**An answer that came in one read is told in one callback,** a streamed post's as well: `head()` has the content and the trailer
fields behind it, and no stream follows. So servers send small answers, and every answer to a unary gRPC call. What is not surely whole streams:
content in two frames, fields that a later read brings, a request whose own content still goes. The head is never held back for something that has yet
to come.

A request goes again on another connection only when it provably never left, when the server said it did not take it
(HTTP/2's REFUSED_STREAM, HTTP/3's H3_REQUEST_REJECTED, a GOAWAY), or when it is idempotent and a connection that had
answered before closed without an octet of its answer.

It may do so for `try_duration_ms`, five seconds, and they count from its first attempt: however long it waited for a connection or a stream before that,
it was tried nowhere. A burst goes whole through a server that ends its connections after so many requests each.

A dial that fails is told apart from a connection that failed with the request on it: its errno has `HTTPASM_ERROR_CONNECT`
added, so `-(HTTPASM_ERROR_CONNECT + ECONNRESET)` is a server that closed inside the TLS handshake, and `-ECONNRESET` one that
closed before its answer was whole. Nothing of the request was sent on a connection that never was, whatever its method.

Over HTTP/2 and HTTP/3 most requests that fail end by an error code, and gRPC makes a call's status of it. So the error tells the code
and whose it was, one number added to the other:

| The error | The code is |
|---|---|
| `-(HTTPASM_ERROR_STREAM_RESET + code)` | the server's, for this request: RST_STREAM, RESET_STREAM |
| `-(HTTPASM_ERROR_CONNECTION_ENDED + code)` | the server's, for the connection: a GOAWAY that the close followed, HTTP/3's CONNECTION_CLOSE |
| `-(HTTPASM_ERROR_PROTOCOL + code)` | ours, for a rule that the server broke: what it was told as the stream or the connection was ended |

The codes that say what a caller may do have errors of their own, below: that nothing was done, and that the request is wanted over
HTTP/1.1.

**A server's limit for a request's fields is kept** (HTTP/2's SETTINGS_MAX_HEADER_LIST_SIZE, HTTP/3's SETTINGS_MAX_FIELD_SECTION_SIZE).
One past it fails alone, with `HTTPASM_ERROR_PEER_FIELD_LIMIT` and nothing sent, for a server that holds to its limit may end the
connection, and every other request on it. The first requests on a connection leave before its server has said anything: over HTTP/2
they go by what the member's last connection heard, over HTTP/3 those in early data by what came with their session.
`httpasm_upstream_field_limit` tells the number.

Three bounds hold against a server that never comes to an answer:

- **Its word that it did not take a request counts three times,** however long it takes to say so. The fourth ends the request with `-EAGAIN`: it may
  safely be sent again, whatever its method. The members that could not be reached are not counted, so a request still
  finds the one of a group that lives. An upload whose pieces went back to its caller ends so at the first such word, for
  only the caller can send its content again. A request that had gone again because its connection broke ends with `-ECONNRESET`
  instead: what that first server did with it nobody knows.
  The first repeat goes at once, the second 40 ms after the server's word, the third 160 ms. A server that is asked four times within
  a moment says the same four times, and one whose GOAWAY was lost on its way needs some 30 ms to send it again. A connection of the
  pool's that goes ends the wait, for the request goes over another then; and one that is refused by a connection which takes
  nothing more waits for nothing.
- **Its interim answers (1xx) may come to 64 KiB** before one final answer, as much as a head may. Past that the request
  fails with `HTTPASM_ERROR_HEAD_TOO_LARGE`.
- **It has to read its acknowledgments.** An HTTP/2 server that sends SETTINGS or PING on and on and reads none of the
  answers would have the client hold them without an end. Once a thousand were written and the first of them could not
  leave, the connection ends with `ENHANCE_YOUR_CALM`. A server that reads may ping as often as it likes.

## Where a post goes

Each worker has connections of its own, so the worker that a request goes to decides which connection it may have. HTTP/2 and
HTTP/3 carry all of an origin's requests on one worker where the upstream asks for that (`HTTPASM_UPSTREAM_ONE_WORKER`). HTTP/1.1
takes a connection a request and has every worker do its part, so there a post looks for a connection first:

1. **Each worker says how many connections to the upstream idle with it** that no request has gone for yet: a count in the
   upstream, one octet a worker.
2. **A post takes one off the first count that has any,** from its turn on, and goes to that worker. No other post goes for that
   connection.
3. **Where nothing idles the workers take turns,** and the one whose turn it is dials.

So a program that asks one request after the other keeps to one connection, however many workers there are, and one that asks in
bursts keeps as many as its largest burst had requests.

- **A connection is told of before its answer's end is.** A program that posts its next request from inside that callback finds it
  there already.
- **What a worker does not tell of:** a connection that closes behind its answer, one that [one caller keeps](#a-connection-for-one-caller),
  and one that requests of its own wait for, because the member has as many as `max_connections` allows.
- **A worker keeps what it said for itself,** and a request that went for a connection says so when it arrives. So nothing is told twice, and the
  worker writes a count only when it changed.
- **It is a hint and no promise.** Where the server closed the connection meanwhile the request dials, as it would have in its turn.
- **While requests are on their way over every connection there is,** every count is 0. A post finds that out with one look at each sixteen workers.
- **What a proxy sends on** stays with the worker that read the request, and needs no count.

**Footgun:** servers that share an upstream share its counts. A post to one may go for a connection of the other's, and dial beside it.

## Connections

- **HTTP/1.1:** one request at a time on each, `max_connections` a member and worker at most (64), kept idle for
  `keepalive_ms` (5 seconds) - or for a second less than its server says that it keeps one (`Keep-Alive: timeout=N`), where that is
  sooner: a request that met the server's close would be lost, and one that may not be repeated could not go again.
- **A request past that limit waits** until a connection of its worker's comes free or ends, by an answer, a failure or a cancel, and goes at once then. Where every
  member rests after a failed dial there is nothing to wait for but time: it is tried again every quarter of a second, for `try_duration_ms` (5 seconds).
- **A content has the time it needs,** a request's as well as an answer's. `response_timeout_ms` (30 seconds) bounds the wait for an answer's head, and
  how long a content may stand still. A request's content moves for as long as its server's kernel takes octets of it, though the socket on this side has
  them all, or has no room for more. The wait for the head begins when the last of them has left ([what moved](timers.md#what-moved)), and so does the wait
  for the rest of an answer that began sooner.
- **HTTP/2 and HTTP/3:** one connection to a member on each worker that sends to it. With `HTTPASM_UPSTREAM_ONE_WORKER`
  every post of the upstream goes to one worker, so there is one connection per origin, as .NET's handler keeps:
  `HttpAsmHandler`'s default, cheaper a request in every scenario measured. Requests past the server's stream limit
  wait for a stream, or open another connection (`HTTPASM_UPSTREAM_MULTIPLE_HTTP2_CONNECTIONS`, `_HTTP3_`). An HTTP/2 server
  says its limit in its first frame; until that is there a hundred streams open at most, the number that RFC 9113 asks every
  server to allow.
- **What holds a place under the limit is a connection that takes requests.** An HTTP/2 or HTTP/3 connection that is past its lifetime, or that its server sent
  away (`GOAWAY`), stays open for the answers it still carries and counts no more: the next request has another at once. It would wait for the end of an
  event stream otherwise. An HTTP/1.1 connection counts to its close, for it takes the next request behind its answer.
- **A dial that requests share outlives the one that began it by five seconds at most.** Requests that come while an HTTP/2 or HTTP/3 connection to their
  server is on its way wait for that one. When the request that began it is cancelled it goes on, for it may serve the others yet, or whoever comes next. One that hangs
  ends after five seconds all the same. That is nobody's failure: the requests that wait begin another, and none of them hears of it. .NET's handler has the
  same rule. Without it a server that takes a connection and then says nothing would hold every later request to it, wherever no window is set
  for a connect.
- **A limit that has to hold is one worker's, or the caller's.** `max_connections` counts for each worker, and a request waits for a connection of its own worker's,
  though another one's idles. So either one worker has the whole limit (`HTTPASM_UPSTREAM_ONE_WORKER`) and its one thread carries every request, or
  the caller counts, and posts no request that would wait: a post finds the connection that idles, whichever worker has it, and whoever hears an answer's end
  posts the next request there and then, from inside the callback. `HttpAsmHandler` counts so for HTTP/1.1. An upstream that races HTTP/3 and
  finds its server at HTTP/1.1 spreads its requests over the workers by itself where that gives each 64 connections or more, and stays on the one otherwise.
- **A server has the worker for a turn at a time.** The worker reads what a connection's socket holds, but sixteen times at the most (64 times over HTTP/3); the rest
  is reported again at the next wait, after the others had theirs. Read until it is empty, a server that never pauses would keep the worker for itself, with frames
  that hold nothing and cost it nine octets each: every other request of that worker would wait for it, and so would their cancels. An idle TLS connection whose server
  has that much to say is closed.
- **A stream the server stalls fails alone,** at its own response window; a connection silent through a whole window is
  taken for dead, and its waiting requests go to a new one.
- **A PING behind a content has its time anew while that moves.** Up to 1 MiB of a content waits in the output, and some megabytes in the socket: a slow line needs longer
  for them than `ping_timeout_ms`. So at the end of that time the worker asks its socket how much the server has taken. A server that took nothing since is gone, and one that has
  the PING must answer it.
- **A connection stays until the last content is with its server.** A server may answer before it has read a request's content, and what was taken of it goes on over HTTP/2
  and HTTP/3. The keep-alive begins behind that, and neither a GOAWAY nor the end of `lifetime_ms` closes the connection before. A server that takes nothing more is left after five
  seconds, or after `keepalive_ms` where that is longer. One that is gone is left at once: over HTTP/2 its connection ends with it, over HTTP/3 its port refuses two probes in a row.
  What was sent for a request that was given up, or that failed, keeps nobody.
- **An HTTP/2 connection closes in stages where the end of a content may be on its way.** Closed at once, the kernel would answer the server's next `WINDOW_UPDATE`
  with a reset and drop what it still had to send. So the FIN goes behind the content, what comes is discarded, and the connection is gone once the server has closed.
  The same goes for a server that was reading yet as its answer ended, until it answers a later request: what its kernel has acknowledged, its program need not have read.
  Whether it was, the client's kernel tells as the answer's end is read: some of a content of 64 KiB or more was on its way. What the server's kernel had whole by then passes for read.
  A kernel that does not say (gVisor's) leaves it open. There a connection closes so whenever it sent more than 12,000 octets up to its last content's end: no more than that leaves at once.
  A worker that stops gives such a server a second for the last of it.
- **A reader that waits holds back its own stream:** a streamed body's window is granted back as its reader takes octets,
  while the connection's other streams go on.
- **An answer whose end came before its reader** leaves its connection and waits on the worker with what it holds. Reads
  take that as usual, the last one with the end. Until its final status was told a drain or a cancel ends it there, and
  so does the worker's own end.
- **Trailer fields wait with the end.** They lie where they came, HTTP/1.1's in the connection's input, HTTP/2's and HTTP/3's in a block of
  the stream's, until the caller's last callback. That one may ask for them (`httpasm_upstream_trailers`), and nobody else: once it returned
  they are gone.

## What a worker keeps of an upstream

A worker has a pool for each upstream that it has a connection to or a request for, and for no other. So a program that reaches thousands of
servers in its life pays for those it talks to:

- **Found by the upstream's address,** in a table that doubles whenever the pools outnumber its slots. A request asks one slot, however many
  upstreams there are. A worker has eight slots of its own, so one that knows few upstreams allocates none.
- **Looked at when it is due.** A request that waits for a connection, a member's last connection that closed, and a pool that was just made mark it. The
  end of the worker's turn looks at the marked ones alone, and so does the wait for the next moment.
- **Gone when it is empty:** at the end of the turn in which its last connection closed, where no request waits. The next request makes it
  again, one allocation beside its dial.

An upstream itself is its caller's, until `httpasm_upstream_destroy`. Two more calls are for a program that lets go of the servers it has nothing to
ask any more:

| Call | What it does |
|---|---|
| `httpasm_upstream_in_use` | Says whether a worker has anything of an upstream, or a post is on its way to one. Once nobody can post to it any more a 0 is final: destroyed then it goes there and then, and what its options named by pointer may go behind it |
| `httpasm_upstream_retire` | Keeps no connection of an upstream from then on: those that idle close, each other one once its requests are over. Requests go on, and more may come, each over a new connection |

`HttpAsmHandler` needs both. It forgets a server that nobody asked for in a while, once its connections closed. And a handler that is disposed retires
all of its upstreams, so what idles closes at once and what is under way ends as it would have.

**Footgun:** an upstream that is destroyed while it is in use goes later, with the last worker that had something of it, and no call says when that was. What
its options named by pointer has to stay until the server is destroyed.

## A connection for one caller

A pool promises nobody the same connection twice. NTLM and Negotiate need just that (RFC 4559): they authenticate a connection, not a
request, so the client's first token, the server's and the client's second go over one, and nobody else's request may come between. A
request asks for it with `HTTPASM_REQUEST_PIN`:

1. **An answer that is such a challenge pins its connection:** a 401 or a 407 that offers one of the two schemes. Its head names the connection by
   a number. Once the answer is whole the connection waits, in the worker's care and on no list that a request is placed from.
2. **The next message names that number,** and goes over that connection or over none. It never goes elsewhere, for a second token means nothing to a
   connection that did not see the first. A connection that is gone is an error of its own, and nothing was sent.
3. **The server's last word pins too:** a token of one of the two schemes under any other status. With it the server proves who it is, as Kerberos has it, and
   nobody else's request may go over the connection before its caller has judged that. The caller gives the connection back (`httpasm_upstream_unpin`), or, when
   the proof is wrong, closes it (`httpasm_upstream_unpin_close`). It closes one too in the middle of an exchange that nobody goes on with: given back, the
   next request there would be a stranger among its messages.
4. **Any other answer pins nothing,** and the connection goes back to its pool. So it does when the caller gives it back, having no answer to a challenge.

The number is the worker's place and a count that never comes twice, so one that is over names nothing, rather than some later connection. There is no
handle to free. A caller that forgets has forgotten a number: the wait ends by itself when the server closes, when the worker stops, when the
upstream loses its last owner, and with the answers' window, after two minutes at most.

- **A pool of one connection cannot lock up.** The connection that waits counts among its member's, but the request that names it needs no room of its
  own.
- **Content held for a 100 (Continue) goes all the same** when the challenge comes first. After any other answer it stays, and the connection closes, for
  the server may still wait for it; here that would end every attempt.
- **Over TLS a token may be bound to the server's certificate** (`tls-server-end-point`, RFC 5929 4). `httpasm_upstream_end_point` tells it inside the callback
  that brought the answer: the origin's, or for a proxy's refusal the proxy's.
- **Over HTTP/2 and HTTP/3 nothing is pinned,** because there many requests share a connection. A server that wants a request over HTTP/1.1 for these schemes
  resets it (HTTP_1_1_REQUIRED, H3_VERSION_FALLBACK) or says it to the whole connection with a GOAWAY. The request ends with
  `-HTTPASM_ERROR_HTTP11_REQUIRED`: nothing of it was done, and its caller sends it there.

**Footgun:** a connection that was authenticated speaks for its user with every later request, and it goes back to a pool that all of the upstream's requests
share. So they must all be that user's. Where they are not, the last message asks for the connection to be closed (`HTTPASM_REQUEST_CLOSE`).

## What goes out over TLS

A TLS connection's engine has room for a handshake's messages, some 10 KiB. A request without a content, or with a small one, goes through that room, and
its head and its content are one send. Whatever is larger goes into a buffer beside it that holds four whole records of 16 KiB, and one send takes all
that lies there, as the server's do. Nothing is sent before that room is used or everything is sealed, so a chunk leaves with its size line, and pieces of
an upload that wait together leave together.

**A connection has that buffer while it has something to say, and no longer:** it goes back before the answer is awaited, while an upload waits for its
writer, and over HTTP/2 once no stream is open. An origin's TLS inside a proxy's has two of them. Where there is no memory for one the content goes in
smaller records, and more sends.

What it brings is measured in [the HttpClient handler's benchmarks](../../benchmarks/httpclient.md#over-tls).

## What a read of a streamed answer gets

A read crosses two threads: its answer wakes the reader, and the reader's next read wakes the worker. What that costs
does not depend on how much the read brings, so a read gets as much as it can without waiting: all that one turn of the
worker on the connection brings, up to its room. A turn ends where the socket is empty, and over TCP after sixteen
receives where it never is, so a server that sends without a pause keeps neither a reader nor the worker's other
connections waiting. What came is one answer, however many chunks, TLS records or frames it was.

- **A body of known length goes straight into the read's buffer:** received there, or opened there from its records.
- **A chunked body, and one that ends with its connection,** come through the connection's input, where the framing is
  taken out: 64 KiB at a time, many times a turn.
- **A failure waits for what came before it.** A read that holds octets when its connection breaks is answered with them,
  and the next one hears of the failure. A read that asked to be filled hears of the failure alone.
- **Between reads nothing is read,** so a reader that waits leaves its server waiting in TCP. The socket's readiness is
  asked for again only once a read finds it empty.

## How far an answer may come ahead of its reader

What a server may send on a stream before it hears from the stream's reader is all that comes in a round trip. No one width is right on every
path. From far away a narrow window starves the reader. Next to the server, what comes before anybody asked for it is held and
copied twice, and a wide window makes that most of an answer. So over HTTP/2 it depends on how far the server is:

- **Next to the server a reader's read is its window.** The server may send what the waiting read has room for, and 64 KiB past that. It all
  goes straight into the read's buffer, so a reader gains by lending a large one. One that asks for nothing holds no more than those 64
  KiB and what its last read left of its room.
- **From a millisecond away on, the window follows what the path carries.** A stream begins with 1 MiB. Its window doubles, to 16 MiB at
  most, while it is what the server waits for: when a quarter of it was taken in less than a round trip since the quarter before. Under a
  slow reader it stays. The connection remembers the widest its streams came to, and a later stream takes that over with its first credit.

How far the server is the kernel knows: the least round trip it measured on the connection, asked once, at the first credit. The smoothed one would
not do. A server's kernel holds an acknowledgment back for the answer to carry it, so next to a server whose answers take 5 ms that one
climbs to 4 ms within a dozen requests.

Over HTTP/3 a stream begins with 1 MiB wherever the server is, and grows by the same rule with QUIC's own round trip (see
[Streams](../quic/streams.md)).

**A read is answered once a turn of its connection,** with all that came for it: every frame that the socket held, every datagram of a batch. One frame
alone would be 16 KiB, one datagram 1.4, and the rest would wait for the next read, copied twice. A read that asks to be filled waits
until it is.

**Footgun:** a stream that was read fast and then is read no more may hold as much as its window came to, or as its last read had room for.

What it brings is measured in the HttpClient handler's benchmarks, [from afar](../../benchmarks/httpclient.md#on-a-long-path) and
[next to the server](../../benchmarks/httpclient.md#http2).

## HTTP/3

Each connection has a UDP socket of its own, connected, whose reads take a whole GRO batch and whose writes are trains of
equal datagrams (see [The datapath](../quic/datapath.md)). QUIC's deadlines are microseconds - the pacer's, the
acknowledgments' -, so they sit in a heap of their own beside the worker's millisecond timers.

A request's octets are lent to QUIC, which reads them where they lie until the server acknowledged them. So an upload's
piece comes back a round trip after it left, and small ones are copied instead: 8 KiB at most, up to 256 KiB of an upload at a
time. What an answer's end finds unacknowledged is copied, so that a lent body is always the caller's again by then.

### Which of HTTP/3 and TCP

A member that may speak HTTP/3 or something over TCP finds out with its first request (`race.asm`):

- **Nothing known:** both are dialled at once. TLS holds its handshake from the SYN-ACK for a quarter of the round trip that
  measured and 4 ms, since QUIC's first answer is due then too, and a round trip more once the server was heard over
  QUIC. Whichever opens first takes the requests that waited. An origin with HTTP/3 computes one handshake, and one
  without costs its first request a few milliseconds.
- **HTTP/3 worked before:** QUIC alone, joined by TCP when it takes half as long again as last time, after 250 ms at the
  latest.
- **HTTP/3 failed:** TCP carries everything for ten minutes (`quic_rest_ms`), on every worker; then HTTP/3 is tried again in
  the background, no request waiting for it. A change of network ends the rest (`httpasm_upstream_network_changed`).

A failure of HTTP/3's fails no request while TCP can carry it, and when both fail the error is TCP's, which says what is
wrong with the origin.

### Where an origin's HTTP/3 is

`Alt-Svc` in any answer, and HTTP/2's ALTSVC frame, may move an origin's HTTP/3 to another port or host (`altsvc.asm`). One
of the origin's own host is used by itself; another host's name goes to the caller (`on_alternative`), for the library
resolves no names. The new place is dialled in the background and takes the requests once it is open, each with
`Alt-Used`. TLS asks for the origin's name there and judges the certificate by it, so an alternative that cannot prove itself the
origin is never used.

### Later connections

Up to eight TLS sessions and eight address tokens a member are kept in memory (`sessions.asm`), each used once, the newest first.
A resumed handshake sends and checks no certificate; the keys are exchanged as always. With
`HTTPASM_UPSTREAM_EARLY_DATA` the waiting requests that are safe to repeat and carry no content - GET, HEAD, OPTIONS, TRACE - go
in 0-RTT where a ticket allows it. **Footgun:** early data can be replayed by whoever watches the network. What the server
does not take, and what it answers 425 (Too Early), goes again after the handshake.

## What stays of a request's credentials

Nothing. An `Authorization` or a `Proxy-Authorization` that a caller puts into a request is wiped wherever the library copied it, before that memory serves anything
else, however the request ended:

| The copy | Is wiped |
|---|---|
| The request's head, from which it is sent, and sent again | when the request ended, or once its answer began where nothing of it can go again |
| HTTP/2's HEADERS, in the connection's output | once the output left; before it moves into a larger one; with the connection, where a socket never took it |
| HTTP/3's, which QUIC reads until they are acknowledged | with the acknowledgment, or the stream's end |

Both encoders write the two fields as never indexed (RFC 7541 7.1.3, RFC 9204 7.1.3), so no table keeps them. A proxy's own credentials go the same way (see
[Proxies and tunnels](tunnels.md#secrets)). `tests/native/leftovers` searches all of the process's memory for them (see
[Memory safety](../../proof/memory.md#secrets-left-behind)).

**Footgun:** this is true of these two fields alone. Nothing in a name says which cookie is a session's, or that `X-Token` is a key: such values may stay in freed
memory.

## How its workers are scheduled

A worker of a server that listens to nothing often shares its CPU with the threads that post to it, and Linux decides what a post's wake does there:

- **Under the usual policy** (`SCHED_OTHER`) the woken worker runs at once, ahead of the thread that was about to post more. Each request then costs a
  turn, a write and two switches of its own.
- **Under `SCHED_BATCH`** it waits until the CPU is free, and finds requests and answers gathered. On one quiet CPU that is up to twice as many
  small requests a second, over every protocol. But nothing wakes it in time either where another program keeps that CPU busy: each answer, each of QUIC's timers
  waits for the other's time slice, some 3 ms.

So a worker takes `SCHED_BATCH` while 64 requests or more come in 10 ms, and measures what it costs: every 10 ms it bounds one wait to a
millisecond and looks at the clock. A wait half a millisecond too long means that another thread had the CPU, and the worker is back under the usual
policy, for a second at first and twice as long each time after, a minute at most. A program that starts the engine from a thread with a policy of its own keeps
that: a worker inherits its starter's policy, and changes none but the usual one.

## Where there is no memory

- **A connection** that cannot be made for want of memory, or of a descriptor, is no fault of the member's, which does not rest for it. The request waits
  and is tried again every 250 ms, for `try_duration_ms` (five seconds, if nobody says otherwise), as where no member can take it. Then it fails with
  what was missing: `EMFILE`, `ENFILE`, `ENOBUFS` or `ENOMEM`, with `HTTPASM_ERROR_CONNECT` added. With `HTTPASM_UPSTREAM_FAIL_FAST`, a client's way, it fails so at once.
- **An answer given in a `done()`** has nobody behind it. Where a handler gives up, the server answers 500; where a `done()` does, nobody answers, and the client waits for
  as long as it cares to, for no deadline of the server's ends that. So each worker keeps room, 1,152 octets, for one answer that has neither fields nor a content
  to send. It never gets `-ENOMEM`: it goes, or where the connection's output cannot take it either, the stream is reset or the connection closes. An answer from
  another thread has no such room, for many may wait for one worker at once.
- **The proxy** answers 503 in it when what the upstream sent finds no memory on its way to the client, and 503 too when no connection to an upstream could be made for want
  of memory or of a descriptor.

`relay`, one of [the native checks](../../proof/native.md), takes a proxy's memory away at each place between the request and its answer.

## Not built

- **An exchange that came over QUIC cannot be sent on:** `httpasm_exchange_send` answers `-EOPNOTSUPP` for it.
- **TLS over TCP resumes no session.** HTTP/3's connections do.
- **A CONNECT of the caller's own and server push are refused.** A tunnel is a dial's, not a request's: an upstream makes them through
  [its proxies](tunnels.md).
- **No resolver:** members are addresses. `HttpAsmHandler` resolves names, and dials one address of each.
