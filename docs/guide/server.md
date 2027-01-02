# Serving HTTP

A server is made from options, started, and stopped:

```c
httpasm_server_options options;
memset(&options, 0, sizeof options);        /* a zero field takes its default */
options.handler = handler;
options.port = 8080;

int error = 0;
httpasm_server *server = httpasm_server_create(&options, &error);
httpasm_server_start(server);               /* binds, starts the workers */
/* ... */
httpasm_server_stop(server);                /* stops accepting, lets exchanges finish (5 s), joins the workers */
httpasm_server_destroy(server);
```

[A first server](../examples/hello.md) is the whole program.

## The options

| Field | Default | What it sets |
|---|---|---|
| `handler`, `context` | - | the function called for each request, and its first argument; exactly one of `handler` and `ring_slots` |
| `ring_slots` | - | ring delivery instead of a handler: each worker's ring, a power of two from 16 to 65,536 |
| `port` | any free port | every family's port, TCP and UDP; `httpasm_server_port` tells which the kernel chose |
| `address4`, `address6`, `scope_id`, `flags` | both families, unspecified addresses | which families listen and on what (below) |
| `workers` | one per CPU the process may run on | the worker threads |
| `max_body` | 1 MiB | a request body past it is answered 413 |
| `idle_timeout_ms` | 60,000 | how long a client is waited for, whatever for, where `times` says nothing else |
| `min_data_rate` | 240 octets a second | a transfer that moved less in such a time is given up, where `times` has no rate for it (likewise) |
| `times` | `idle_timeout_ms` and `min_data_rate` for everything | a time for each thing that a client is waited for ([below](#how-long-a-client-is-waited-for)) |
| `max_connections` | no such limit | how many connections there may be at once, TCP's and QUIC's each ([below](#how-many-clients-there-may-be)) |
| `backlog` | 4,096 | how many may wait over TCP until a worker accepts them, for each worker and family (likewise) |
| `connection_refused`, `connection_refused_context` | nobody is told | a function that hears of each client that is sent away for want of a place (likewise) |
| `limits` | 65,536-octet heads, 8,192-octet targets, 128 fields | HTTP's head limits (431, 414), of which [a request's parts](#limits-for-the-parts-of-a-head) may have their own; and by `limits.flags` whether a target may hold what no URI may ([below](#targets-that-are-no-uris)) |
| `h2` | 100 requests at once, windows of 256 KiB and 16 MiB, frames of 16 KiB, tables of 4 KiB | what one HTTP/2 connection may take ([below](#http2s-limits)) |
| `refusal_status`, `refusal_retry_after` | 503, none | a full ring's answer over HTTP/1.1 |
| `tls` | cleartext | HTTPS (see [HTTPS](https.md)) |
| `tls_judge`, `tls_judge_context` | nobody is asked | a function that says which clients may come in, by the certificates that they show ([Judging clients' certificates](https.md#judging-clients-certificates)) |
| `event` | nobody is told | a function that hears of what the program waits for with an answer: room for more of it, or its client's end ([below](#an-answer-in-parts); not in 0.1.0-prerelease2) |
| `connection_end`, `connection_end_context` | nobody is told | a function that gets back what you kept with a connection, once it is gone ([below](#keeping-something-with-a-connection)) |
| `quic`, `quic_connections`, `quic_retry_above` | no QUIC | HTTP/3 (see [HTTP/3](http3.md)) |
| `flags` | - | `HTTPASM_SERVER_URING`, `_IPV4`, `_IPV6`, `_QUIC_RETRY`, `_NO_ALT_SVC`; `_HTTP1_ONLY`, `_HTTP2_ONLY`, `_HTTP3_ONLY` ([below](#one-version-alone)); `_NAGLE` |

An unknown flag, or an option without what it needs, fails `httpasm_server_create` with `-EINVAL` rather than
be ignored.

Over TCP an answer leaves as soon as it is written (`TCP_NODELAY`). `HTTPASM_SERVER_NAGLE` turns Nagle's algorithm on: octets that fill no packet then wait for the client's acknowledgment of what went before them. That saves packets where a client has many small answers at
once. Footgun: a client may keep its acknowledgment back for 40 milliseconds and more, and the answer takes so much longer.

## Handling requests

The handler runs on the worker that read the request, whose stack has 1.5 MiB at least, with the request whole: its head (`httpasm_exchange_request`),
its body decoded (`httpasm_exchange_body`), its trailers (`httpasm_exchange_trailers`). Every pointer stays valid
until the exchange is answered.

The `httpasm_request` view is the same on every version: the method and its id, the target and its form, the
authority, the scheme, the version (10 or 11, 20, 30; 9 for hq-interop), the fields with their known-field ids,
and flags - keep-alive,
`Expect: 100-continue`, a request that came in 0-RTT, a pushed one.

It then does one of five things:

| Call | When |
|---|---|
| `httpasm_exchange_respond(exchange, status, fields, count, body, length)` | the answer is ready: it is written into the connection's output at once |
| `httpasm_exchange_respond_borrowed(exchange, status, fields, count, body, length, done, context)` | the same for a large answer, which is sent from your own memory ([below](#large-answers)) |
| `httpasm_exchange_defer(exchange)` | the answer will come later, from any thread (see [Answering later](../examples/defer.md)) |
| the same, then `httpasm_exchange_part(exchange, &part)` | the answer leaves while it is made, part by part ([below](#an-answer-in-parts); not in 0.1.0-prerelease2) |
| `httpasm_exchange_refuse(exchange, status, retry_after)` | overload: refused unprocessed - HTTP/1.1 503 or 429, HTTP/2 REFUSED_STREAM, HTTP/3 H3_REQUEST_REJECTED |

A handler that returns without answering or deferring answers 500, and an HTTP/1.1 connection closes behind it; over
HTTP/2 and HTTP/3 its stream alone ends. **A handler must not block:** every connection of its worker waits meanwhile, and so
may answers that are given already, for a worker calls the handlers of several requests before it sends (see
[Read, serve, send](../architecture/engine/workers.md#read-serve-send)). For work that takes milliseconds: defer, and answer from another thread.

**Answers:** the library writes Date, Content-Length or chunked framing and Connection; the caller gives the status,
its own fields and the body, all copied before `respond` returns. A status or field the rules refuse fails the call
with nothing sent, so the caller may answer again. **A 2xx to CONNECT is refused:** the server does not carry
tunnels; answer CONNECT with 501 or 405.

**An answer to HEAD** sends no body, so `body` may be NULL, but its `length` is sent: give the one that GET's answer would have, or
`HTTPASM_LENGTH_UNKNOWN`, and nothing is said of it. **Footgun:** 0 is a length too, and tells a client that asks for a file's size that the file is
empty. A 204 and a 304 send neither body nor length.

## Keeping something with a connection

The requests of a connection come from one client. What it took you some work to find out about it can stay with the connection, and its next requests find it:

```c
struct client *client = httpasm_exchange_connection_state(exchange, NULL);     /* what is kept; NULL: nothing yet */
if (client == NULL) {
    struct client *mine = client_new(exchange);
    client = httpasm_exchange_connection_state(exchange, mine);                 /* what is kept now */
    if (client != mine)
        client_free(mine);                  /* another request of the connection was quicker */
}
```

The first state stays for as long as the connection lives. `options.connection_end(options.connection_end_context, state)` gives it back once the connection is gone and none of its requests is open, whatever ended it: on the connection's worker, so be quick there, or on the
thread that destroys the server. Requests of one connection over HTTP/2 or HTTP/3 may ask at the same moment, each on a thread of its own, and one of them wins.

**Footgun:** behind a proxy a connection is the proxy's, and carries the requests of many people. What you keep there must not be about one of them.

## Large answers

`httpasm_exchange_respond` copies the body: your memory is yours again when it returns, and every client that reads slowly keeps a
copy of its own until it has read it. A hundred of them hold 1.6 GiB of one file of 16 MiB. `httpasm_exchange_respond_borrowed` sends
the body from where it lies, and tells you when you have it back:

```c
int rc = httpasm_exchange_respond_borrowed(exchange, 200, fields, 1, file->octets, file->length,
                                           file_released, file);
if (rc != 0)
    file_released(file);        /* nothing was sent, so nobody else calls it */
```

The hundred clients share the one file then. For each call that returned 0 the server calls `file_released(file)` once, as soon as nothing
reads the body any more: it has left, or its client is gone, or the server ends. Over HTTP/3 it has left when the client has all of it.
A program that would rather look than be called gives `NULL` for the function, and for its argument the address of a `uint32_t`, which becomes 1.

**The call is right for every length.** A copy costs less than a loan where a body is short, so the server copies those by itself and calls the
function before the call returns: below 4 KiB as a rule; from another thread below 1 KiB, and up to 4 where the copy finds room beside its
request; and over HTTP/1.1, where the handler itself answers, below 8 KiB, or below 128 while the client's next request waits already.
[What lending saves](../benchmarks/http.md#answers-from-the-programs-memory) grows from there.

**Footguns:**

- **Until the function was called the body has to stay as it is.** What you change earlier may leave changed, in part.
- **The function runs on a worker,** whose connections all wait for it: like a handler it must not block, and it must not stop or destroy the server.
  It may answer other requests.
- **The request's own memory is not yours to lend.** Its body and its fields are gone once it is answered, so echo them with
  `httpasm_exchange_respond`.
- **A slow client keeps the body for as long as it reads.** `times.answer_rate` bounds that, or `min_data_rate` and `idle_timeout_ms`, as they do for every answer.

## An answer in parts

Events that are told as they happen, a download that is larger than the memory it may have, a report whose lines come one by one: such an answer has no end
yet when it begins. Defer the request, and give one part after the other, from any thread (not in 0.1.0-prerelease2):

```c
httpasm_answer_part part;
memset(&part, 0, sizeof part);
if (first) {
    part.flags = HTTPASM_PART_BEGIN;            /* the first part brings the head */
    part.status = 200;
    part.fields = fields;
    part.field_count = 1;
    part.length = HTTPASM_LENGTH_UNKNOWN;       /* or the octets of all parts together, where that is known */
}
part.octets = event;
part.size = event_length;
int64_t waits = httpasm_exchange_part(exchange, &part);
if (waits < 0)
    httpasm_exchange_abort(exchange, 0);        /* the client is gone, or there is no memory */
```

Each part leaves as soon as the client takes it. The last one has `HTTPASM_PART_END`, and may bring trailers, which HTTP/2 and HTTP/3 send. [An answer in parts](../examples/parts.md) is a whole program.

| Call | |
|---|---|
| `httpasm_exchange_part(exchange, &part)` | gives the next part. It returns how many octets of the answer wait for the client, or less than 0: then nothing of this part was taken |
| `httpasm_exchange_watch(exchange, events, room, context)` | has the program told once no more than `room` octets wait (`HTTPASM_EVENT_ROOM`), that the client is gone (`HTTPASM_EVENT_GONE`), or that it has ended its side of the connection (`HTTPASM_EVENT_LEFT`). `options.event` is called for it, or with [rings](#rings) it is an entry of the ring. With `events` 0 nobody is told of anything: the call only says whether the client is there |
| `httpasm_exchange_abort(exchange, error)` | ends an answer that has no rest, or that fails |

**A client has to know whether it has all of it.** By the length, where the first part said one. Without one HTTP/1.1 sends chunks, whose last one says so; HTTP/2 and HTTP/3 end the stream; and for an HTTP/1.0 client the connection's end is the answer's. Behind `httpasm_exchange_abort` the
last chunk is missing, or the stream is reset.

**Footguns:**

- **Nobody else limits what waits.** The server takes all that it is given, and has it until the client reads it. A program that is faster than its client has to stop once enough waits, and to ask for `HTTPASM_EVENT_ROOM`.
- **Every answer needs its end,** the last part or `httpasm_exchange_abort`. Without one it holds its connection, and a stop until its grace is over, and `httpasm_server_destroy` must not come before it.
- **The status is said with the first part.** What fails later can only break the answer off.
- **Who is silent for long hears of a client's end by `HTTPASM_EVENT_LEFT` alone.** One that closes its connection has only ended its side, as far as the server can see, until something that is sent to it is refused: `HTTPASM_EVENT_GONE` comes no sooner. But a client may also end its side and read on. So stop for it where the work is for this client alone, and answer it where the answer is ready anyway.
- **Each part may be a send of its own,** with a system call and a packet. Give together what is there together.
- **`options.event` runs on a worker,** whose connections all wait for it: like a handler it must not block. It may give parts, and end answers.

## Targets that are no URIs

A script writes `fetch("/search?tags=a|b")`, and the browser sends it so, though no URI may hold a `|`. Browsers
leave `|`, `{`, `}`, `^`, `` ` ``, `\` and a `%` without its two digits in a query, and some of them in a path. The
server answers such a request with 400, as RFC 9112 3.2 advises (over HTTP/3 it resets the stream), unless it is told
to take them:

```c
options.limits.flags = HTTPASM_H1_RAW_TARGETS;
```

Then a target may hold every visible ASCII character but `#`, over HTTP/1.1, HTTP/2 and HTTP/3. The handler gets it as
it came, and the request says that it has one: `HTTPASM_REQUEST_RAW_TARGET` in its flags. Control characters,
spaces, `#`, octets beyond ASCII and any of these characters in a host are refused all the same.

**Footgun:** such a target is no URI. Escape it before it becomes a part of one, or of a page: `<` and `"` are among
the characters. And `\` is no `/` here, but may be one to whatever opens a file by that path.

**Passing one on:** `httpasm_proxy_handler` sends it to the upstream as it came. A request that you send or post
yourself needs `HTTPASM_REQUEST_RAW_TARGET` in its own flags; without, it is refused, and nothing is sent.

## Limits for the parts of a head

By itself a server limits a head as a whole (`max_head`), its target and the number of its fields. Its parts can have
limits of their own, as they have on Kestrel, and the ASP.NET Core server sets them so:

```c
options.limits.max_line = 16384;        /* the request line: 414 past it */
options.limits.max_section = 32768;     /* all field lines together: 431 past it */
options.limits.max_fields = 100;        /* how many of them: 431 past it */
options.limits.max_target = 16384;      /* this and max_head stay in force beside them */
options.limits.max_head = 16384 + 32768 + 1024;
```

- `max_line` counts the request line with its CRLF. HTTP/2 and HTTP/3 have no such line: there it is the method, the
  scheme, the authority and the path together.
- `max_section` counts the field lines with their CRLFs, and not the empty line. A chunked body's trailers have what
  the head left of it. Over HTTP/2 and HTTP/3 it counts all names and values, and clients are told of it.
- `max_h2_field` and `max_h3_field` limit one name, or one value, over that version.

0, the default, is no such limit. A request that passes `max_line` or `max_section` is refused as soon as so much of it
has come, and how the network cuts it into pieces changes nothing about its answer.

**Footgun:** a server that raises `max_line` alone still refuses a target past 8,192 octets and a head past 65,536. Over
HTTP/2 and HTTP/3 `max_head` counts 32 octets more for each field, so leave room for them.

## HTTP/2's limits

What one HTTP/2 connection may take, and what its client is told as it begins.

```c
options.h2.max_streams = 1000;              /* requests that a client may have open at once */
options.h2.stream_window = 1 << 20;         /* how far ahead it may send one request's content, in octets */
options.h2.connection_window = 16 << 20;    /* and all of them together */
options.h2.max_frame = 65536;               /* the largest frame */
options.h2.table = 16384;                   /* what HPACK keeps of earlier heads */
options.h2.ping_delay_ms = 30000;           /* a client that was silent for so long is asked whether it is there */
options.h2.ping_timeout_ms = 10000;         /* and given up where it says nothing for so much longer */
```

- `max_streams` (default 100) may be any number up to 2^31 - 1. One request more gets `REFUSED_STREAM`, and its client may send it again. Each that is open holds 2 KiB at the least, and its content.
- `stream_window` (262,144) and `connection_window` (16 MiB) say how fast an upload from far away can be: no faster than one window a round trip. They do not limit what the server holds, for it
  reads a content whole. `max_body` does, for each request.
- `max_frame` (16,384, and no less) is also what a connection's input grows to, for a frame is read whole.
- `table` (4,096) is for both directions, and the server uses 4,096 of it at the most for its own. `HTTPASM_H2_NO_TABLE` has none. With `HTTPASM_H2_PLAIN_FIELDS` in `h2.flags` the answers alone keep out of it: for those whose length must
  tell nobody what is in them.
- `ping_delay_ms` (none) and `ping_timeout_ms` (20,000) find a client that is gone without a word, because its machine lost power or its network changed, while its request is under way. Nobody waits for it then, for it is your program's turn. It gets a PING, and any frame
  of its own is an answer.

A number that the protocol does not allow fails `httpasm_server_create` with `-EINVAL`.

**Footgun:** with many thousands of streams, a client that changes its own window has the server look at each of them. So that counts against its budget of
[glitches](../architecture/http/limits.md#http2), which ends the connection of one that does it again and again.

## How long a client is waited for

A client that does nothing, or next to nothing, holds its connection and all that the server keeps for it. So the server waits for each thing for a time. By itself that is a minute for everything (`idle_timeout_ms`), and for a transfer another one as long as it moves `min_data_rate` octets a second. Each
thing can have its own:

```c
options.times.handshake_ms = 10000;         /* TLS's handshake, all of it */
options.times.keep_alive_ms = 130000;       /* the next request */
options.times.head_ms = 30000;              /* the rest of a head, from its first octet on */
options.times.body_rate = 240;              /* octets a second that a content has to bring, on the mean since it began, */
options.times.body_grace_ms = 5000;         /* and for so long nobody asks */
options.times.answer_rate = 240;            /* octets a second at which a client has to take an answer that waits for it, */
options.times.answer_grace_ms = 5000;       /* and the least time that it has for the next piece of one */
```

These are the numbers of ASP.NET Core's Kestrel, and the ASP.NET Core server sets them. What a client meets whose time is over:

| It owes | HTTP/1.1 | HTTP/2 | HTTP/3 |
|---|---|---|---|
| the handshake | the connection closes | the same | the same |
| the next request | the connection closes | a GOAWAY, and the connection closes. While a request is open nobody waits for another | the same, but that it closes once the client has the GOAWAY, or two seconds later |
| the rest of a head | 408, and the connection closes | a GOAWAY (`INTERNAL_ERROR`), and the connection closes, for nothing else may come before the head's end | 408, and the connection goes on |
| a content | 408, and the connection closes | 408, and the connection goes on | the same |
| to read its answer | the connection is reset | the same where its socket is full. Where the window of that one request is shut, the request is reset (`CANCEL`), and where the whole connection's is, all that wait for it | that request is reset (`H3_REQUEST_CANCELLED`) |

- **While the request is with your program no clock runs,** however long it takes. `h2.ping_delay_ms` ([above](#http2s-limits)) finds out meanwhile whether the client is there.
- **Nobody is cut too early,** and hardly too late: by 192 milliseconds at the most.
- **While a handler of yours holds its worker up no time passes** for the worker's other clients. What they send meanwhile lies unread, and nobody is late for that. So it is too when the whole process stands still, in a debugger say.
- **How an answer's rate counts:** what the client took has the time that so much takes at the rate, and the next 64 KiB have as long as they take, or the grace. So at 240 octets a second a client that stops in the middle of an answer is cut after four and a half minutes, however large the answer is, and one
  that took it faster before has that time on top. Over HTTP/3 what a client takes of any answer counts for each that it was given before ([each request by itself](../architecture/engine/timers.md#http3-each-request-by-itself)).
- **`HTTPASM_NO_LIMIT`** waits for as long as it takes. Footgun: a client that does nothing holds its connection for good then.

Footguns:

- **A rate and its grace come together.** One without the other fails `httpasm_server_create` with `-EINVAL`.
- **A PING is no request.** A client that sends one now and then loses its idle connection all the same. gRPC's clients expect otherwise: `HTTPASM_H2_PING_IS_ACTIVITY` in `h2.flags` has it count, as on Kestrel. A `ping_delay_ms` below `keep_alive_ms` then keeps each idle connection whose client is there, for good: its answers
  to the server's own PINGs count as well.
- **A high rate with a short grace cuts clients that read slowly, however steadily.** They are seen to read only when their kernel says that there is room again, which may take nearly all of their receive buffer: 127,000 octets on Linux at first ([what moved](../architecture/engine/timers.md#what-moved)).
- **QUIC has an idle timeout of its own besides,** which is none unless you name one (`quic->params.max_idle_timeout`). It ends a connection over which nothing goes for so long, and with it a request that your program is still working on. To find out who is gone you need it no more.

## How many clients there may be

By itself a server takes as many connections over TCP as the process has descriptors, and over QUIC `quic_connections` for each worker. It may have a number of its own:

```c
options.max_connections = 10000;            /* so many at once, over all workers: of TCP's and of QUIC's each */
options.backlog = 1024;                     /* and so many more may wait in the kernel, for each worker and family, until one accepts them */
```

One client more is sent away as it comes: over TCP its connection closes without a word, and over QUIC its handshake is refused (`CONNECTION_REFUSED`). `httpasm_server_connections_refused` says how many there were since the server was made, those included that found no place on a worker over QUIC. Who each of them was your
`connection_refused` hears.

- **A client has its place from the first thing that comes of it,** before TLS and before it has asked for anything, until its connection closes. If your program is still working on a request of its then, until that is answered: it never works for more connections at once than there are places.
- **A place is free at once.** Who sees that the server ended its connection may come back in that moment, and meet any worker. So may whoever has an answer that ends its connection (`Connection: close`, HTTP/1.0): the server waits up to two seconds for that client's end, and its place is another's meanwhile. As many connections
  as there are places may wait so, 64 at the least: count with so many descriptors more.

Footguns:

- **Who connects and says nothing has a place too,** for as long as [the times](#how-long-a-client-is-waited-for) let it. Where the number is small keep those for the handshake and for the next request short, or a few idle clients keep everybody else out.
- **It limits connections, and not requests:** over HTTP/2 and HTTP/3 a client may have a hundred open on one.
- **Over QUIC a client may be invented,** for a first packet names whichever address its sender likes. So nobody gets one of the last places who has not proven its address: once as many handshakes are in progress, all workers' together, as places are left, new clients go one round trip further (a Retry). That needs a
  `token_key`, and `HTTPASM_QUIC_RETRY_NEVER` turns it off.
- **`connection_refused` is called on a worker,** whose other clients wait meanwhile, and as often as somebody likes to connect. For a number ask for the count.

## Rings

With `ring_slots` set instead of a handler, the workers never call the program: each defers its requests and
publishes them into its own ring, and one thread per worker takes them with `httpasm_ring_take` and answers them
from any thread. What the program waits for with [an answer in parts](#an-answer-in-parts) comes through the ring as well. See [Rings](../examples/rings.md).

## Server push

`httpasm_exchange_push(exchange, &promised)` promises the client the answer to a GET or HEAD it did not send, over
HTTP/2 and HTTP/3, and returns the promised exchange to answer like any other; NULL when the client refuses pushes,
the version has none, or the limits are reached. Push before answering the exchange. See
[Server push](../architecture/http/push.md).

## Addresses

| Set | The server listens on |
|---|---|
| nothing | both families, `0.0.0.0` and `::` (IPv6 left out where the kernel has none) |
| `address4` alone | that IPv4 address alone |
| `address6` alone | that IPv6 address alone (`scope_id` for a link-local one) |
| `HTTPASM_SERVER_IPV4` and/or `_IPV6` | the families named, on their addresses |

**Footgun:** naming one family's address listens on that family alone, so a server told 127.0.0.1 never listens on
IPv6 - name both, or set both flags. `httpasm_server_listening` tells what listens.

`httpasm_exchange_peer(exchange, &address)` says where a request's client is, and `httpasm_exchange_local(exchange, &address)` which of the server's own addresses it reached, for a server that listens on several of them.
Over TCP the second asks the kernel, a system call each time: what every request needs you keep [with the connection](#keeping-something-with-a-connection). Over HTTP/3 a client may move to another address and its connection goes on, so both say what was true as the request came whole.

## One version alone

A server without TLS speaks HTTP/1.1 and HTTP/2 on its port, for a connection's first octets tell which one its client speaks: HTTP/2's preface (prior
knowledge), or anything else. With one of two flags it speaks one of them, and tells the other's clients so before it closes:

| Flag | Who comes with the other version |
|---|---|
| `HTTPASM_SERVER_HTTP1_ONLY` | HTTP/2's preface gets a GOAWAY frame with `HTTP_1_1_REQUIRED`, which its client reads as what to do instead |
| `HTTPASM_SERVER_HTTP2_ONLY` | an HTTP/1.x request gets a 400 in HTTP/1.1, whose text says that the server speaks HTTP/2 alone, once its first line is whole; what is neither gets a GOAWAY frame with `PROTOCOL_ERROR` |

Over TLS the configuration's protocols (`alpn`) say which versions are spoken. The two flags are refused beside `tls`, and so are both together.

A server with HTTP/3 and nothing beside it has `HTTPASM_SERVER_HTTP3_ONLY`: see [HTTP/3 alone](http3.md#http3-alone).

## Ports

- **Port 0** asks the kernel. A start whose port turns out taken on the other transport or family tries another, up
  to 8 times; a restart tries the last port first.
- **A named port is never changed:** a start where it is taken fails with `-EADDRINUSE`, and nothing is left
  running.
- **One server per port:** a server still in its stop's grace keeps its UDP side, so a new server on that port fails
  until the stop ends.

**Footgun:** over TCP alone, without QUIC, a second HttpAsm server of the same user is not refused. The listeners of both
have SO_REUSEPORT, so both starts succeed and the kernel spreads new connections over the two. A program started twice by
mistake hears of nothing.

## Backends

Workers wait on epoll by default. `HTTPASM_SERVER_URING` gives each worker its own io_uring (Linux 5.13 and later),
and a worker whose ring the kernel refuses runs on epoll all the same: `httpasm_server_io` tells what the workers
use. epoll measured as cheap or cheaper for TCP; io_uring cost 7-12% less of the server's work for 1 MiB answers
over QUIC. See [epoll and io_uring](../architecture/engine/backends.md).

## Stopping

`httpasm_server_stop` stops the listeners at once, closes idle connections, lets exchanges in flight - deferred ones
too - finish for 5 seconds, then closes the rest and returns when every worker has exited. The server may be
started again. **Every deferred exchange must be answered before `httpasm_server_destroy`:** an answer after the stop
is dropped and freed by the destroy; one never given leaks its connection's memory.
