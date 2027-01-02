# Workers

A server runs one worker thread per CPU its process may run on (its affinity mask), or as many as
`options.workers` says. Each worker owns everything it touches: its listening sockets, its connections,
their buffers and timers, its QUIC state. Nothing is shared between workers on a request's path.

## Sockets

- **TCP:** each worker binds its own listener to the server's port with SO_REUSEPORT, one per address
  family the server listens on (IPv4 on `address4`, IPv6 on `address6` with IPV6_V6ONLY). The kernel
  spreads new connections across the group.
- **UDP (QUIC):** each worker has a UDP socket per family on the same port, in the port's SO_REUSEPORT
  group. A classic BPF program on the group sends each datagram to the worker its connection ID names;
  one that still reaches another worker is handed over to its owner (see
  [The datapath](../quic/datapath.md)).

## The loop

A worker sleeps until an event arrives or its earliest deadline is due; with no connection and no timer it
waits without a timeout at all. Nothing ticks. A turn:

1. **Wait** - in `epoll_wait`, or in the worker's own `io_uring_enter` (see [Backends](backends.md)). With
   QUIC the wait is to the microsecond (`epoll_pwait2`, or io_uring's own timespec): a pacer's next send or
   an acknowledgment's delay is often under a millisecond away.
2. **Events:** accept; [read, serve, send](#read-serve-send), each for several connections that are ready.
3. **QUIC's input:** datagrams other workers handed over, the timers that came due.
4. **Ring delivery,** when the server uses it: the turn's requests published together.
5. **Answers posted from other threads:** the worker takes its lock-free stack whole and appends each answer
   to its connection; requests pipelined behind them are parsed and go in this turn too. A connection's answers leave together, 64 KiB
   of them at a time: over HTTP/2, where many streams are answered at once, one send for all of them costs a sixth of the CPU that one for each did
   (32 in flight, 2026-12-27), and over HTTP/1.1, where a client pipelines, a ninth (16 in flight, 2026-12-28).
6. **QUIC's output:** every connection with something to send, the turn's answers included, then one
   `sendmmsg` per family.
7. **Memory:** once a second, while there is any, buffers that no connection needed since go back to the allocator, and HTTP/2 connections that were quiet since are
   folded (see [A server's buffers](../memory-and-threads.md#a-servers-buffers)): a bounded number of each a turn.
8. **Deadlines:** each TCP connection whose time may be over is judged (see [Timers and timeouts](timers.md)).

## Read, serve, send

On epoll a worker reads from several connections that have something, then serves them - parses, and calls the handler or collects the
request for the ring - and only then sends. Until 2026-12-28 it did the three for one connection after the other. The instructions are
nearly the same; what changed is where they find their memory. A read and a send are the kernel's, with its own code and data, and behind an
ASP.NET Core application each had put the application's out of the caches, and the application the kernel's, once a request. Now one
request finds there what the one before it has used. (On io_uring the kernel reads and sends for all of a turn as it is.)

An answer waits for the handlers that run behind its own. So how many connections make such a portion follows from what that costs and what it saves:

- **A portion less is a switch less** between the kernel and the program, and everybody who is still to be served is some 3 µs sooner through:
  the others of the turn, and those who come before the worker rests. How many these will be nobody knows. As many as have come since a turn
  had one event or none stand for them. So a worker that has been busy for a while saves work, and one that has little to do saves time.
- **A connection more holds up every answer before it,** for a read and for as long as its requests take. That nobody knows either, and the mean of
  how long requests took lately stands for it. A connection joins as long as all these waits, added up, stay below what a switch less is worth.

With quick handlers that is five of a dozen that come at once, and all that is ready on a worker that has been busy for a while. With handlers of 50 µs it is one
connection, read, served and sent as before, unless the worker has more to do than it can. A request that comes alone goes alone, without a look at the clock.

Three bounds hold besides:

- **A millisecond.** A mean can be wrong. Once a portion's handlers have taken so long, the answers that are there leave, and the serving goes on.
- **128 KiB.** Once so much was read it is served, and once so much is ready it leaves, while the caches have it still. So large
  answers do not pile up in the worker's memory.
- **Buffers.** What is read lies in a [buffer of the worker's](../memory-and-threads.md#a-servers-buffers) until it is served. A worker that has few, and gets no more,
  serves what it has read before it reads on.

## Handlers and rings

A server is created with exactly one of the two:

- **A handler,** called on the worker for each complete request (head, body, trailers). It answers before
  it returns, or defers the exchange and answers later from any thread. It must not block: every
  connection of that worker waits meanwhile. A handler that returns without doing either answers 500, and
  closes an HTTP/1.1 connection; over HTTP/2 and HTTP/3 its stream alone ends.
- **Rings** (`ring_slots`, a power of two from 16 to 65,536): the worker defers every request itself and
  publishes the turn's requests into its own ring at the turn's end, or as soon as 64 have gathered. One
  thread per worker takes them in batches (`httpasm_ring_take`), sleeping on a futex while the ring is
  empty, and answers them from any thread. The worker never calls the program, so a garbage collection or
  a blocked thread holds up nothing of the network side. Requests that an HTTP/1.1 client sent without waiting for the answers go
  into the ring together, as far as they may be worked on side by side ([Pipelining](../http/http1.md#the-connection)). A request that finds its worker's ring full is
  refused at once (HTTP/1.1 with `refusal_status`, 503 by default, or 429 with Retry-After; HTTP/2 with
  REFUSED_STREAM; HTTP/3 with H3_REQUEST_REJECTED) and never reaches the program.

## Answering later

`httpasm_exchange_defer` in the handler keeps the exchange open: its connection waits, and so do the
requests pipelined behind it, since answers leave in request order. HTTP/2 and HTTP/3 streams are
independent: a deferred stream holds up nothing else. While a connection waits, what its client sends on stays in the socket. Nothing is asked of the kernel for that until something
comes: nearly every client sends nothing before it has its answer.

Answered from another thread, the answer is serialized on that thread - the writer touches no worker
state - posted on the worker's lock-free stack (a compare-and-swap), and the worker's eventfd is written if
the worker sleeps; a busy worker takes its stack at the end of its turn. Of all who post while it sleeps the first two write, and the
others leave it to them: one thread that stands still before its write holds up nobody. An answer of some hundred octets is written into the memory that its request
has left over, which is the exchange's own until then: over HTTP/1.1 the rest of the records' area, 4 KiB less 32 octets a field, over HTTP/2 the rest of the stream's block of
2 KiB. So no memory is taken for it and none given back. A longer one has a block of its own, which one thread allocates and another frees: an allocator's dearest case. So over HTTP/2, once such
an answer of less than 4 KiB found too little room, the streams that begin get a block of 5 KiB, until 32 answers in a row did not need it. And a longer one is best [lent](#lent-answers). Each worker's
eventfd and stack live as long as the server, not only while it runs: an answer may come at any time, after a stop too, and
then waits for the next start or for `httpasm_server_destroy`, which frees it.

## Lent answers

An answer's body is copied before `httpasm_exchange_respond` returns: in the handler once, into the connection's output, and from another
thread twice, into the posted answer and out of it. With `httpasm_exchange_respond_borrowed` the answer carries a note of 128 octets instead, that says
where the body lies, how much of it is left, and whom to tell. Who reads the body, and until when:

- **HTTP/1.1 in the clear:** the kernel, in the one `sendmsg` that takes the answer's head as well. Nothing is answered behind the body before it has left, so the
  requests behind it wait as they do behind a full output.
- **HTTP/1.1 over TLS:** the records' encryption, a record at a time as the socket takes them. The body is given back with its last record sealed.
- **HTTP/2:** the kernel, in a `sendmsg` of up to 64 DATA frames whose heads lie between pieces of the body; over TLS the encryption, in records of whole frames. A frame is made when the socket has
  room for it, not when the answer is given. So the streams of a connection take turns, frame by frame, and one that a client resets has nothing left in an output.
- **HTTP/3:** the QUIC core, as it sends, and again for what was lost, so it keeps the body until the client has acknowledged all of it.

The program hears of it when the worker's turn ends, with nothing half done: it may answer other requests then, and lend again. A client that takes a body as fast as it is sent has
a mebibyte of it, and then the worker's other connections come first.

Which bodies are copied all the same is a matter of measurements, not of taste ([when a copy is cheaper](../../benchmarks/http.md#answers-from-the-programs-memory)). A loan costs a `sendmsg` with two parts instead of one,
and a body that nothing may follow before it has left. Where a client pipelines, or a ring's program answers several of its requests at once, one send takes all of the answers if they are copied.

## Answers in parts

An answer that leaves while it is made (`httpasm_exchange_part`, not in 0.1.0-prerelease2) goes the way of one that is given later, once for each part. The thread that gives a part makes it ready as far as it can alone. Over HTTP/1.1 that is all
of it: the head, and a chunk around each part of a content whose length nobody has told. Over HTTP/2 and HTTP/3 the worker compresses the head and makes the frames, for those hang on what else the connection sends. Then the part goes onto the
worker's stack, which keeps the order in which the parts were given, and the worker puts it behind those before it.

What the client does not take yet waits: over HTTP/1.1 in the connection's output, over HTTP/2 and HTTP/3 in the part's own memory, from which the frames are sent without another copy, and [lent](#lent-answers) content where it lies. Over HTTP/2 and HTTP/3 the
connection's other requests go on meanwhile.

**How much waits is a difference of two numbers.** One says how much the program gave, and its thread alone writes it. The other says how much has left, and the worker alone writes that. So `httpasm_exchange_part` tells it without asking anybody, and no lock is held.

**An event says "look again", and nothing else.** A program that waits for room, or wants to know when its client goes, leaves a mark in the exchange's block of 208 octets, and looks whether it is so already. The worker writes what has happened, and then looks whether there is a mark.
One of the two sees the other however their threads run, so nobody waits for good, and nobody has to look every few milliseconds. The worker tells the events of a turn as it ends, with nothing half done: by the options' function, or through the ring. A ring that is full refuses requests and never an
event: that one waits until there is a place. And one that comes late finds a program that looks, and sees what is so by then.

A whole answer has nothing of this, no block and no mark. What it costs is measured [beside one in parts](../../benchmarks/aspnetcore.md).

## Stopping

`httpasm_server_stop` sets the server's stop flag and wakes every worker:

- The listeners stop at once: each is shut before it is closed, so that a copy of its descriptor in a
  forked child cannot keep it listening. Connections to the port are refused from then on, or taken by a
  restart's listeners alone.
- Connections between requests close, over TLS with a close_notify; exchanges in flight - deferred ones too, even when their client is
  gone - may finish for 5 seconds; then whatever remains closes. HTTP/2's hear of it first: a GOAWAY and a PING, and the connection closes once the PING came
  back, so that no request on its way is lost.
- QUIC connections close once their exchanges are answered or the grace ends; an HTTP/3 one after its
  GOAWAY is acknowledged.
- The UDP sockets stay open until their worker exits, and then leave the port's SO_REUSEPORT group before
  they close (bound to an interface index no interface has), so a forked child's copy takes no share of the
  port's datagrams.

`stop` returns when every worker has exited. The server may be started again; a restart tries the last
start's port first.

## Ports

Port 0 asks the kernel for a free port. TCP's choice never looks at UDP, so a start that finds the
kernel's TCP port taken on the UDP side - another program's socket, or IPv6's beside IPv4's - closes
everything and tries again from port 0, up to 8 times. A port the caller named is never changed: such a start
fails with `-EADDRINUSE`.

On the UDP side "taken" includes another server's SO_REUSEPORT sockets, of this process or one of the same user. A server
in its stop's grace keeps its UDP side until the stop ends; a server started on that port meanwhile would
join the group, and the kernel would hand a share of its new clients to the stopping one. So each start
probes the port first, with a socket bound to the loopback device, which the kernel refuses for any live
socket there but not for a stopped server's detached one.

TCP's side has no such probe: a stopping server's listeners are closed at once, so none of them could take a
new client. Two running servers of one user without QUIC share a port, each with its part of the connections.

## Forks

A child between its fork and its exec holds copies of every descriptor the server has. HttpAsm's
registrations and listeners end with its own descriptors whatever copies exist: a closed connection gets
no more events, a stopping server's listener stops listening, and a restart's listeners take every
connection, on epoll and on io_uring (`tests/native/forks`).
