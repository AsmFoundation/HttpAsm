# Timers and timeouts

## Idle timeouts are windows

A server's `idle_timeout_ms` (60 seconds by default) is a window for each TCP connection, judged when it ends.
(A QUIC connection has [its own idle timeout](../quic/lifetime.md#the-idle-timeout), and HTTP/3
[none of the rules below yet](../http/limits.md#connections).)

- **Nothing in progress:** the connection closes. That covers HTTP/1.1 between requests or within a request
  head - a head must be whole within one window, which ends slowloris - and HTTP/2 with no active stream.
  Control frames are no activity: an HTTP/2 connection that only PINGs closes, with GOAWAY.
- **A transfer in progress** - a request body arriving, an answer leaving - gets another window when it
  moved at least `min_data_rate` octets a second over the one that ended (240 by default, ASP.NET Core
  Kestrel's). Below that the connection closes: slow bodies (RUDY) and slow reads, a client holding an
  answer's memory by reading it a few octets at a time. So a large transfer takes as long as it needs, at
  any pace a real client keeps (RFC 9112 9.5).
- **HTTP/2's streams are judged one by one,** so busy connections cannot hide stuck streams: a stream whose
  request stopped arriving is answered 408 (Request Timeout) and reset; one whose answer stopped leaving -
  its window never opened - is reset with CANCEL.
- **A deferred exchange holds its connection open:** the program decides.
- **A TLS handshake counts as a request head.**

Counting costs one addition per send or read. New windows start at a request head (HTTP/1.1's body, an
HTTP/2 request) and at an answer queued.

**Footgun:** `min_data_rate` counts the octets the kernel took. A client with a large receive buffer takes
the first megabytes of an answer at once, and is then judged on how it reads the rest.

## TCP's deadlines: an ordered list

Every HTTP/1.1 and HTTP/2 connection of a server shares one idle timeout, so deadlines arrive in the order
they were set: a list kept in that order stays sorted, and the worker's wait ends at its head. The clock is
the coarse monotonic one, in milliseconds, read through the vDSO without a system call.

## QUIC's timers: a 4-ary heap

A QUIC connection's next deadline is anything from a pacer's microseconds to an idle timeout's minutes,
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

## The Date field

Every answer carries a Date field (RFC 9110 6.6.1), an IMF-fixdate of 29 octets. A worker formats it once
per second of real time and reuses it in between. It is computed by HttpAsm rather than by `strftime`,
whose day and month names follow the process's locale, which a host program may have set: the names must
be English. `tests/native/dates` checks the value on every day the realtime clock can hold, against
glibc's `gmtime_r`.
