# Faults

On a healthy machine, `malloc` does not return NULL and `accept4` does not fail with `EMFILE`, so no
ordinary test reaches the code that handles them. That code is where servers crash, hang or spin under
load. `tests/native/faults.c` reaches it on purpose: it fails each allocation and each system call in
turn, at every point a whole server's life reaches, and requires the server to survive each one.

## The scenario

One run of the scenario is a whole life, through the public API as any caller drives it:

- **The cleartext server:** created and started on 127.0.0.1 and ::1; an HTTP/1.1 request; a deferred one
  answered from another thread; requests that a client pipelined, taken together from a ring and answered in any order, with short answers and long ones; answers of 256 KiB sent from the program's own
  memory, over HTTP/1.1, HTTP/2 and HTTP/3; a request in HTTP/1.1 to a server that speaks HTTP/2 alone, whose client is told so; a chunked 40 KB upload with a trailer, echoed; over QUIC, hq-interop
  requests over IPv4 and IPv6 and the same over HTTP/3 (a GET whose QPACK instruction comes cut, a POST
  with a body and trailers deferred and answered with 256 KiB), HTTP/3 pushes; HTTP/2 requests whose
  heads span CONTINUATION frames, uploads with trailers, a 256 KiB answer past its stream's window,
  pushes promised in a handler and from a thread.
- **The client:** its own requests over HTTP/1.1 (one whose 64 KB head outgrows its input, one whose 5 KB
  head outgrows its output), then over HTTP/3: a POST echoed, three requests in one call, a request
  whose 4,100 fields outgrow its room. Then over HTTP/0.9 on QUIC (hq-interop): a key update made while
  the core still refuses it, a 256 KiB answer, two requests in one call.
- **The upstream client,** with the cleartext server as its origin: an upstream; a server that never
  listens and requests posted to it from the scenario's thread - a 2 MiB answer, whose input grows once into
  a mapping of its own, kept for the connection's next answer (in use); a 17 MiB answer on the same
  connection, which grows that kept mapping with `mremap` and gives it back the moment it is done (no idle
  connection holds more than 16 MiB); a request on the connection again, or on a new one when giving the
  input back failed; two messages over a connection that their caller keeps between them, as NTLM needs, and then gives
  back for the next request; a cancel to a server of two workers, whose two records are both allocated before either is
  pushed (so a lack of memory leaves no worker with half a cancel), and two requests there, the first of which asks for the
  counts of what idles where (without them both are answered all the same); a request the server's own handler sends
  upstream; and the proxy - its create, a request whose
  4 KB cookie needs the handler's heap area, a live update. A posted request must reach its
  callback whatever fails, so the step waits for each with no time limit: a lost one would hold the child
  until its alarm.
- **The upstream client over HTTP/2:** an upstream whose member speaks HTTP/2 in the clear, on the same
  server - a request on a new connection (its HTTP/2 state and HPACK's tables made at the dial), a 64 KB
  head in CONTINUATION frames, a 2 MiB answer, a 200,000-octet POST echoed, the 2 MiB answer streamed both
  ways (pushed to a callback, and pulled read by read with the octets between reads held). Then an HTTP/2
  origin of the program's own, which plays a script on each connection - bursts of SETTINGS and PING
  frames, a frame that breaks the protocol, a body past its content-length, windows taken to their grant,
  a pulled body's octets past its read, and more of them than their first room takes, a lent body answered before
  it all left, an upload whose last piece is empty.
  Three requests have an `Authorization` of their own - this lent body's, the echoed POST and the one that the handler sends -, for
  what the library made of it is wiped wherever it is freed, on the ways that a failure takes too.
- **The upstream client over HTTP/3:** an upstream over IPv6 and one over IPv4, whose member speaks HTTP/3 on
  the same server's UDP side - a request on each (the worker's HTTP/3 side made at the first dial), a 64 KB
  head cut between datagrams, a 2 MiB answer, a 200,000-octet POST echoed, an upload in pieces small (copied)
  and large (lent until acknowledged), the 2 MiB answer streamed both ways. Then a QUIC server of the program's
  own, on the library's core, that answers a request as soon as it begins, while its content is still on the
  way: a lent body, whole and streamed, and an upload's pieces, whose rest the client must copy to give them
  back. It allows one request at a time, so that a second connection is made beside a full one. And it closes each connection after its
  answer, so that the next one resumes the session of the one before, with the request in its early data, which the server takes once and
  refuses once.
- **The upstream client's race of HTTP/3 and TCP,** each side alone in turn: a member the program's own QUIC server serves,
  where TCP is refused - a request the server sends to a lower version, one it answers and then closes the connection, one
  once it is gone -, and a member the HTTPS server serves, where nothing answers over UDP, whose HTTP/3 is dialled again in the
  background at each request. Whatever fails on one side, the other must still answer.
- **The upstream client through proxies:** one of the program's own (`tests/native/proxy_peer.h`), which allocates nothing itself - a tunnel by CONNECT whose head
  outgrows its first room, refused once on a connection that is kept and once by 20 KB of fields on one that closes, a callback answering, so that the dial moves
  to another connection; and HTTP/2 through a SOCKS 5 server that asks for a user name. Then the cleartext server as a proxy that reads the requests.
- **The stop and the destroy.**
- **HTTPS:** a second server under a TLS configuration that issues tickets; the client's requests over
  TLS with the sessions they give, one with a content of 100,000 octets; the upstream client's TLS members - one speaking HTTP/1.1, one speaking
  HTTP/2 alone, each with such a content too, the first also with one in two pieces, and one offering both whose first connection the server answers with HTTP/1.1 and its next
  with HTTP/2, so the member is marked HTTP/1.1 and then a connection dialled that way is taken over as
  HTTP/2; its TLS to a proxy, and the origin's TLS inside a proxy's, two layers on one socket; HTTP/2 over TLS; a cleartext request on the TLS port, answered
  with an alert.
- **Clients' certificates that the program judges** from a thread of its own, over TLS on TCP and by a server of HTTP/3 alone, whose port the kernel
  chooses: a client that is let in, whose request has the program ask which address it reached, and one that is gone before the word comes.
- **Certificates:** trust stores and CRL stores loaded from files, directories and the system's paths;
  fetches over HTTP (a large body under the client's limit and deadline, a query too long for the fetch's
  frame, a name through the resolver, OCSP requests as GET and as POST); the online verification asking
  both responders, answering again from its cache, and fetching CRLs into its store.
- **Cookies:** a store created, twelve cookies received, which make it ask for memory in each way it does (its first
  piece, another for a cookie that does not fit, another for the domain of one that did). After a refusal the store must
  hold what it held, and take the same cookie when it comes again.

## What fails, and what must hold

1. **Every allocation, in turn.** The program defines `malloc`, `calloc`, `realloc` and `posix_memalign`,
   which replace the C library's for the whole process, the library included. Three runs count the
   allocations; then each one returns NULL in a child process of its own. An allocation is named so it is
   the same one in every run: by the scenario's step, the place in the code that asked, and which call from
   that place it is, on the scenario's own thread and on the others apart. A number in one sequence would
   name another allocation from run to run.
2. **System calls, lastingly.** For each system call the server and the client make, a child installs a
   seccomp filter that fails every call of it with an error (`EMFILE`, `ENOMEM`, `ENOBUFS`, ...), then runs
   the scenario.
3. **System calls, one at a time.** A filter that fails every call reaches only the first place that
   makes it. Here a seccomp user-notification filter hands each call to a supervisor thread, which lets
   every call through but one. One run counts the calls; then the k-th fails, k from the first to the 48th,
   a child each; then, for every place the counting run saw a call come from, up to eight of the calls from
   there, spread from the first to the last, whatever their numbers. So each call site meets its own failure
   in every run, early in a connection's life and late, the transient ones (`EINTR`,
   `EAGAIN`, `ECONNABORTED`) included. The blocking client's clock fails at every one of its reads, some 400:
   what a refused read does depends on the read before it. Two entries fail a pair, for paths that only two failures reach: a send into
   a full socket and the next one from the same place, and a send into a full socket and the allocation that would
   have kept what it did not take.
   And three calls fail by name, right after the scenario's own step has said that they come next, for no count finds them in every run: the first
   poll of a key update; the connect by which a dial that its proxy refused goes on over another connection; and TCP's connect in a race with QUIC.
   What was waiting for each must hear of that failure, and of no other.
4. **Descriptor exhaustion, on each backend:** a server whose process can open only four more descriptors,
   and twelve connections from another process. Accepting must stop at the limit, the server must rest
   (its CPU over a second near zero, where a spinning worker uses all of it), then take the waiting
   connections once descriptors free and answer the request that waited, with both families' listeners.
5. **The datapath's own rules,** under the conditions they answer: a route that cannot segment (every
   send asking for GSO refused with `EIO`, as the kernel does), a kernel without that option (`EINVAL`, and `ENOPROTOOPT` to
   whoever asks for its value, as gVisor's answers), one that has it and refuses each worker a single train, and the like. A refused
   train must go out at once, one datagram at a time, and only a worker whose next train may pass must ask for one again.
   Among these checks is a client that never gets the buffer into which
   it seals a large content: each of its requests must be answered all the same.
   And an HTTP/2 connection with more requests open than it has places for by itself, on a server that allows so many: where a larger table of them gets no memory, that
   connection ends with INTERNAL_ERROR, behind every answer that came before, and the next one is served. One that did get it gives it back while it idles.
   And three HTTP/2 clients whose time is over just when the server gets no memory to say so, for a PING, a 408 or a reset: each connection ends without a word, and the
   next one is served. A judge that went on as if it had told them would keep them for good. Over HTTP/3 a late request for which there is no 408 is reset, and its client
   idles from then on, as any other; where there is no memory either to tell the client's encoder that a section was not read, its connection ends.

The sweep table holds 83 system-call failures over 33 system calls, among them `socket`, `bind`,
`listen`, `accept4`, `epoll_ctl`, `epoll_wait`, `epoll_pwait2`, `io_uring_setup`, `recvmmsg`, `sendmmsg`,
`mremap`, `clone3`, `clock_gettime` and `sched_getaffinity`.

**Every child must end by itself** - the scenario succeeding, or an API call reporting the failure - never
by a signal, within 20 seconds, and without spinning past a CPU limit. A child's exit status says how far
its scenario got. Where QUIC recovers from a failure (one send the kernel refused, one receive interrupted),
the requests must still be served.

**And it must leave nothing behind.** The program defines `free` too, follows every block the library asks for, and at the scenario's
end, when every server, client and store is destroyed, none may be left, whatever failed on the way. The first run found a leak in the
HTTP/2 server: the copy of an answer's rest that waited for a window, when the output then found no memory to grow (2026-12-23). A body that a program lent to an answer has to be its own again
by then, and to have been given back once.

**Nor may anything be written behind a block.** 32 octets behind each one that the library asks for are the program's, and are looked at when the block is freed or moved. An answer that goes into
a buffer which found no memory to grow writes over whatever lies there, and mostly nothing comes of it, not even for the client: a library broken on purpose in just that way passed this program until it had
these guards (2026-12-30).

**Nor may a client keep what it no longer needs.** The buffer for a large content over TLS is 64 KiB a connection
([The upstream client](../architecture/engine/upstream.md#what-goes-out-over-tls)). At each moment when a client has said all it had to - a request waits for
its answer, an upload for its next piece, a connection for a request - the program looks whether one is still out. A test in C# cannot: it shares its heap with
.NET's compiler, and one passed while connections kept their buffers for good (2026-12-26).

**What the client reads** meanwhile is another program's to judge: `edges` ([the native checks](native.md)) lets a server's answers find no memory
at each of their octets, and holds what comes against what each handler was told. `relay` does so to a reverse proxy, whose client was left with nothing only where two
allocations failed behind each other; the sweeps here fail one.

## Lessons kept in the program

- **Name what fails by its place, never by its number.** Counting allocations in one sequence across threads
  named a different one from run to run, and some were never failed: on 2026-11-26 the client's third
  allocation and the copy of an HTTP/2 answer were found missed that way. The scenario's own thread kept its
  numbers until 2026-12-22, taken to allocate in one order every run. It does not: in 3 of 48 runs the
  dynamic loader allocated once more in the middle, every later number named the next allocation, and a
  site that one child alone reaches went unfailed in about one run of seventeen. The coverage gate noticed,
  as a branch that had always run and one day did not. The system calls' numbers moved more: over 24 counting
  runs of each entry, 16 pairs of site and error fell outside every child's number now and then, the TLS
  server's first `recvfrom` in one run of four, which is why each site's first call now fails by its place
  too.
- **Fail every call one at a time, not only lastingly.** A filter that fails every call of a system call
  reaches only the first place that makes it; transient errors failed lastingly can only become a spin.
- **Give a scene a server of its own, where another one came before it.** A worker keeps the buffers that nobody needs for a second. A pipeline whose answers were lent ran behind one whose
  answers were copied, on the same server, found all the buffers it wanted there, and asked for none that could have been refused: two faults made on purpose went past every one of its
  children (2026-12-30).
- **Give every step a row of its own.** The worker threads' allocations are named by step, in tables with
  room for a fixed number of steps; past the last, steps share its row and their sites are named alike.
  The scenario had grown to 29 steps against room for 24 - found on 2026-12-12, when the upstream client's
  steps listed their sites under "the trust stores' loads". The tables hold 80 now, for the scenario's 76.
- **End a step where nothing allocates after it.** A step ends when its request is answered, and the upstream client gives a
  large input back after it told the answer: the small block that replaces it was named by whichever thread was quicker, and
  a sweep whose counting runs and child disagreed never failed it. On 2026-12-23 the coverage gate showed the branch
  that had not run. That request shares its step with the next one now, which the worker takes only once it is done; and
  the program lists its call sites with every step entered after a rest, so that a site listed under another step than
  usual shows the next such case.
- **An allocation fails only where one is made.** An HTTP/2 connection's output grows when a frame does not
  fit and never shrinks, and each turn's flush empties it; so a small frame the client answers with - an
  acknowledgement, a window update, a reset, a GOAWAY - allocates only when the frames written before it in
  the same turn filled the output. The scenario's own server never makes that happen, so the sweeps could
  never fail those frames' room. The program's own HTTP/2 origin sends bursts measured to fill the output
  of a new connection (195 octets after its first request) just short of its end, then the frame whose
  answer must pass it - a burst for each kind of frame, the two acknowledgements sharing one. HTTP/3 has the
  same gap elsewhere: its client copies what the server has not acknowledged only when an answer ends first,
  and a server that reads a request before it answers acknowledges it on the way. So the program's own QUIC
  server answers at the first octet of a request.
- **A partial load is a failure.** While only allocations fail, a store loaded from a directory must hold
  every entry its files hold or report the failure: a CRL store that quietly passed over a file would read
  "unknown" where it should read "revoked".
- **A clock that cannot be read must still move.** When `clock_gettime` fails, the client's clock reads 0.
  A wait that only the clock ends then never ends: on 2026-12-11 the client's key update, which waits in
  rounds until the core takes it, hung for good under a lasting `clock_gettime` failure. Each wait that
  times out now moves the client's clock to at least that wait's end, so every deadline ends in about its
  time whether the kernel answers or not. **Nor may it go back:** on 2026-12-23 a single refused read, between a
  deadline and the wait for it, made that wait as long as the machine had been up, for a deadline less 0 is the
  deadline. One read of some 400 does it, and no sweep had drawn that one before. A refused read repeats the last.
