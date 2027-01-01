# Timers and timeouts

## A client owes one thing at a time

A client can hold a connection, and all that a server keeps for it, by doing nothing, or next to nothing. So each thing that the server waits
for has its time. One clock runs on each TCP connection, for what the client owes now:

- **What has to come is waited for in the order in which it comes:** the handshake, the next request's first octet, the rest of its head, its
  content. The next clock starts when a step is done, and no octet starts one again. So a head that trickles in has as long as one that
  stands still, which ends slowloris. Control frames are no activity: an HTTP/2 connection that only PINGs closes, with GOAWAY
  (a server may have them count, as Kestrel does).
- **While the socket is full one thing counts alone,** that the client takes what is there for it. Nothing is read from it meanwhile, so it
  could not do anything else. What it is waited for next has all of its time once the answer is out.
- **While the program has the request the client owes nothing.** A deferred exchange holds its connection open for as long as the program likes.
- **The time that a program takes to judge the client's certificate** is the handshake's.

By itself a server gives each of them `idle_timeout_ms`, 60 seconds. `options.times` has a time for each
([How long a client is waited for](../../guide/server.md#how-long-a-client-is-waited-for), with what becomes of a client whose time is over; not
in 0.1.0-prerelease1, which has none of these rules for HTTP/3).

## How fast is fast enough

A large transfer takes as long as it needs, at any pace that a real client keeps (RFC 9112 9.5). Who does not keep one - a slow body (RUDY), or a
slow read, by which a client holds an answer's memory - is found in one of two ways:

- **By windows,** the default. A transfer that moved `min_data_rate` octets a second over a window of `idle_timeout_ms` (240, ASP.NET Core
  Kestrel's) gets another window.
- **By a rate,** where `times` has one, as on Kestrel. A content is judged by all of it since it began: once its grace is over, what came may not
  be less than the rate would have brought. An answer that waits for its client has the time that what the client took takes at the rate, and for the
  next piece, 64 KiB at the most, as long as that takes, or the grace.

**By a piece, and not by all that is left:** a client that asks for 100 MB and reads none of them would hold them for five days at 240 octets a
second. By the piece it is four and a half minutes. Nobody is cut who takes an answer at the rate, in lumps of up to a piece.

## HTTP/2: each request by itself

Requests go side by side there. So each stream has a clock of its own beside the connection's, and a busy connection hides no stuck one. A
content that is too slow is answered 408 (Request Timeout) and its stream is reset; an answer whose window its client does not open is reset with CANCEL.
The connection goes on. While the socket is full all these clocks stand still, for nothing of theirs could move.

**The connection's window is waited for by all who need it together.** Copied answers leave in the order in which they came, so the last of a
hundred waits until the client has taken the others, however fast it takes them. By its own octets that one would be given up. So content that the client lets through for
any of them counts for all, and where that is too little all of them are reset.

**A client that says nothing can be asked** (`h2.ping_delay_ms`): who is gone without a word, because its machine lost power or its network
changed, is found out while its request is with the program, where nobody waits for it otherwise.

## HTTP/3: each request by itself

QUIC puts no order among a connection's streams, so nothing that one request does holds up another, and each has its times from its head on. Who is late with a head or a content is answered 408, the rest
is not read, and the connection goes on. An answer that its client does not take is reset (H3_REQUEST_CANCELLED), and a pushed one's promise is taken back.

- **What a client takes it acknowledges,** and the acknowledgments come to the worker itself. No kernel has to be asked, and what was taken is known at each look.
- **What it takes of any answer counts for each that waits.** An answer is judged by all that its client has acknowledged since it was given. Who asks for a hundred things at once over a slow
  line has the last one late, and is not slow for that. One clock for all of them would not do: a client that is far away, and asks for something small again and again, has something on its way
  at any moment, and never much of it.
- **An answer that waits at its own stream's window is judged by its own octets as well,** for the time that it waits there. Nothing but that stream's reader holds it back then. Without this a client
  could keep a hundred answers in the server's memory and read one.
- **A client that idles is told before its connection closes.** A GOAWAY names the first request that was not taken, so one that crosses it may be sent again elsewhere (RFC 9114 5.2). The connection
  closes once the client has acknowledged that, or two seconds later.
- **A one-way stream says what it is for in the time of a head,** or it is not read any more.

Of hq-interop's clients, which the interop runner's tests are, the handshake and the next request are waited for so, and nothing else.

## What moved

Over TCP two counts say how far an answer came while its clock ran, and in a window either is enough:

- **What this side's kernel took or gave:** one addition per send or read.
- **What the client's kernel acknowledged.** The server asks its own for that (`TCP_INFO`) as it looks at the connection.
  No request pays for it.

**Where an answer has a rate the second alone counts.** A socket has room again as well when the kernel makes its send buffer larger, a megabyte
within a tick, and at 240 octets a second that would be worth more than an hour to a client that takes nothing. And the kernel says how much was
acknowledged by now, not since when. So the first look comes at the wheel's next tick and only asks. The client's time counts from there, and so does what
it takes: nobody is held to octets that nobody counted.

The first alone would cut steady readers. A socket takes up to 4 MiB of an answer at once, and has room again only
when a third of its send buffer is free: over loopback, 0.9 to 1.4 MB. A client that reads 500,000 octets a second
needs two to three seconds for so much, and with a window of one second it would have moved nothing. For the same
reason a client does not idle until its kernel has all of the last answer. A connection that is closed before that,
because the server has nothing more to do for it, answers the client's next octets with a reset, and what had not left
yet is lost.

Nor is an answer over because nothing is on its way. A client that takes the last of what the server's socket held
leaves it empty until the server sends again, and its time may end in that very moment. What waits here for the
socket is in progress still, and what the client took meanwhile decides.

Where the kernel does not say what was acknowledged, as in a gVisor sandbox, the first count decides alone.

An upstream's `response_timeout_ms` goes by the same two ([the upstream client](upstream.md#connections)).

**Footgun:** a client whose program reads slowly is seen to read only when its kernel says that there is room again,
and that may take nearly all of its receive buffer. A packet's memory is free once its last octet was read, and over
loopback packets have up to 64 KiB: of the 128 KiB that Linux gives a connection at first, 127,000 octets had to be
read. One that needs longer for so much than a window, or than it has for the next piece, is cut, however steady it is. The default window of 60 seconds
leaves it time; one of a second or two may not.

## TCP's deadlines: a wheel

A clock that starts is three stores, and nobody is told when it ends. Each connection stands in a wheel of its worker's, in one of 1,024 slots of 64
milliseconds, and is looked at when its slot's turn comes. Only then is the clock that runs held against the rules. Where it has time left the
connection goes to the slot where that ends.

- **Hardly a request touches the wheel.** A clock that starts moves its connection only where the next look would be too late for it, and with an
  ordinary client it never is: whatever runs by then is seen at that look.
- **To put a connection into a slot, or to take it out, touches three records,** however many connections there are, and asks for no memory.
- **A time may be longer than a round,** which is 65 seconds: who stands in a slot whose turn has come, and is meant for a later round, stays.
- **A bit for each slot** that has somebody says how long the worker may sleep.

A clock that starts in a worker's turn starts with that turn, for that is when the worker last read the time: some microseconds too early, or as many milliseconds
as a handler had taken by then. So each has a tick more than it was given. A client over TCP is cut up to 128 milliseconds late, or 192 where an answer has a rate, and never early.
The clock is the coarse monotonic one, in milliseconds, read through the vDSO without a system call, behind each wait and at each turn's end.

Until 2027-01-01 the connections stood in a list in the order of their deadlines, and each request moved its own to the end, which touched two others'
records. Such a list stays in order as long as all of them wait for the same length of time, and no longer.

## A worker that is held up

A worker reads nothing while it runs a handler, while another program has its processor, or while its machine stands still. Its clients know nothing of that and go on sending
what they owe. By the machine's clock all of them are late as it comes back; and a turn reads from 64 of them, so the others would be cut with their
requests unread. Therefore the clients' time is a clock of its own, which stands still for as long as the worker is held up:

- **A turn counts for a tick at the most,** whatever was done in it. Where every handler takes 100 ms the clients' time passes more slowly, and it never stops: who
  holds a connection and does nothing is found out all the same.
- **A wait that ends more than a tick too late counts up to a tick before its end.** So nobody's time is over as the worker comes back, and its next turns
  read what has come.

A worker with QUIC waits for its timers to the microsecond, and its clients' time over HTTP/3 is this one as well. Only the core of QUIC, which retransmits and paces, goes by the machine's clock.

Kestrel leaves such time out as well where it judges a pace, and goes by the machine's clock for a head and for the next request.
[`standstill`](../../proof/native.md) stops a server for three times as long as its clients have, while they send what they owe: each of 150 over TCP has to be served, and each of 24 over QUIC.
The library of 0.1.0-prerelease1 would cut those whose minute is over by then.

## QUIC's timers: a 4-ary heap

A QUIC connection's next deadline is anything from a pacer's microseconds to the minute that an idle client has,
and it moves at nearly every call: only a priority queue keeps the earliest at hand without a walk. Each
worker keeps its QUIC connections in a 4-ary min-heap ordered by deadline (microseconds on
CLOCK_MONOTONIC).

- **Four children a node instead of two:** half the levels, and a node's children sit side by side in the
  array, so a sift down reads four keys a level where a binary heap reads two on twice as many levels - the
  known trade for timer loads that move keys more often than they pop them.
- **Each connection holds its own position and its key,** so setting or removing one is O(log₄ n) with no
  search.
- **The array is sized once,** at the worker's start, to its connection cap: an insert never grows it and
  never fails, since the driver refuses a connection past the cap before it exists. No allocation, no
  system call.
- **Who owes something is looked at by the same heap** (not in 0.1.0-prerelease1). A connection's key is the earlier of QUIC's own deadline and the next look at its client. A request that comes moves
  nothing: while one is open its connection is looked at each time that the shortest of a request's times may have run out. So a client over HTTP/3 is cut up to 64 milliseconds late.

## The Date field

Every answer carries a Date field (RFC 9110 6.6.1), an IMF-fixdate of 29 octets. A worker formats it once
per second of real time and reuses it in between. It is computed by HttpAsm rather than by `strftime`,
whose day and month names follow the process's locale, which a host program may have set: the names must
be English. An answer that another thread gives takes the worker's Date too, where that stands for this second, and else formats
one for itself. The worker may be writing the next second's at that moment, and says so in a word beside it, which the other
thread reads before and behind the octets. `tests/native/dates` checks the value on every day the realtime clock can hold, against
glibc's `gmtime_r`, and has each of the two threads stand still before every one of its instructions while the other goes on.
