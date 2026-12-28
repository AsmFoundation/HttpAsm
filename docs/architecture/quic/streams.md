# Streams and flow control

## Writing

What a stream writes stays in the caller's buffers - referenced, never copied - until an ACKED event says the
peer has it; then the buffers below the acknowledged offset are the caller's again. A stream keeps up to
`config.segments` writes outstanding (8 by default); a write past them is refused until an acknowledgment
frees one. The FIN is a write's flag; a reset (`httpasm_quic_stream_reset`) abandons the stream's side.

**Writes in a row are one.** Octets that lie in memory right behind the last write's join it, so a caller that
fills one buffer in many small writes takes one of `config.segments`, however many they are. A write from anywhere
else, and one behind an earlier write with another between, takes a segment of its own.

**Footgun:** the buffers must stay as they are until acknowledged: the connection reads them again for every
retransmission.

**To have a buffer back sooner,** `httpasm_quic_stream_detach` copies what the peer has not acknowledged into memory of
the caller's and the stream reads it there from then on: every buffer written before is the caller's again at once.
A client whose answer came before the last acknowledgment gives its caller's body back this way; resetting the
stream instead would lose what is still on its way.

## Reading

What comes is handed over inside the datagram as STREAM events, in order, a frame's new octets at a time.
Data that arrives out of order waits in the reassembly pool, in blocks of 256 octets, and is told once the gap
before it fills. What comes in order behind a gap finds its place at once, however much waits there, and fills the blocks it
takes, however small its frames: a megabyte behind one lost packet is told as one event where the pool had it in one piece.

**The pool grows as far as flow control lets data come.** RFC 9000 2.2 asks a receiver to "buffer any data that is
received out of order, up to the advertised flow control limit". A connection's own memory has `config.reassembly`
octets for that, 32,768 by default. Past them the whole pool moves into memory of `config.room`'s, four times its size at
a step, up to the receive window and a quarter more, and goes back once nothing waits: a connection that loses nothing
costs nothing more. The library's servers and clients take that memory from the heap (`httpasm_quic_room`) unless
the configuration names a source of its own.

**What finds no place is dropped,** its packet unacknowledged, for the peer to send again (RFC 9000 13.1): where there is
no memory, at that bound, or where a peer cuts a stream into so many pieces that finding a frame's place would take a
datagram more than 4,096 steps.

> [!WARNING]
> A connection of your own without `config.room` holds `config.reassembly`'s octets and no more. A peer that sends new
> data before what it lost then stops for good at the first loss that more than those octets follow. msquic does, and
> with it .NET. See [The HTTP/3 upload that stopped](../../articles/upload-stall.md).

**Flow control opens as the caller consumes,** not as data arrives (`httpasm_quic_stream_consumed`): a slow
reader holds back its own stream, never the connection's memory. MAX_DATA and MAX_STREAM_DATA follow
consumption.

**A stream's window may grow** (`config.window_most`). No more than a window comes in a round trip, so a sender far away waits for a
narrow one. Each half of its window that a stream's reader takes brings a MAX_STREAM_DATA. When a half took less than two round trips since the one
before, the window is what the sender waits for, and it doubles, to `window_most` at most. Where the path brings less, or the reader takes less, it stays:
a window ends at four to eight times what comes in a round trip. What one stream came to, later streams of the connection take over once
a quarter of their own window is taken. RFC 9000 4.2 leaves this to the receiver: it "can use an autotuning mechanism to tune the frequency
and amount of advertised additional credit based on a round-trip time estimate and the rate at which the receiving application
consumes data".

With `window_most` 0, the default, a window stays as the transport parameters gave it; the library's servers keep it so. Its two HTTP/3 clients
let a response's grow to 16 MiB.

## Stream limits

A connection holds stream slots for the peer's streams (its transport parameters' `initial_max_streams_bidi`
and `_uni`) and its own (`config.streams`, 16 by default), 65,536 at most in all. A slot of the peer's is raised
again (MAX_STREAMS) only as one of its streams ends. Any slot serves any stream: the one given back last is taken
first, and one that no stream ever had was never written. So limits cost memory by the streams that are open at once,
not by those that might be.
A stream's slot is free when the call that tells its end returns, wherever the stream stood meanwhile: one whose octets are
acknowledged late may be waiting to send them once more, behind streams more urgent than it.

**Footgun:** a stream never consumed to its end, or never finished (FIN or reset), keeps its slot - and a slot
of the peer's is a stream the peer may not open.

## Priorities

Each stream has an urgency, RFC 9218's scale from 0 (first) to 7 (last), 3 by default. Packets carry the most
urgent streams with something to send, round-robin among equals. DATAGRAM frames have an urgency too, and at
equal urgency go before streams.

## Datagrams

DATAGRAM frames (RFC 9221) are sent once and never again: lost with their packet. They are copied into a
queue (`config.datagram_room`) and must fit a 1-RTT packet of the active path. **Footgun:** a datagram queued
for a larger path that the connection then left (a migration starts the new path at 1,200 octets) is dropped
unsent, as RFC 9221 5 lets a sender.

## Stopping and resetting

STOP_SENDING from the peer resets our side with its code at once (RFC 9000 3.5), and the stream's buffers are
the caller's again. RESET_STREAM from the peer ends its side; data held for it is dropped.

## The head of line under loss

A receiver with no place left for what comes past a gap drops every such packet, and a probe timeout's probes carry the
oldest packets in flight. When the gap's retransmission was lost too, every original after it went into the
full pool and was dropped, no acknowledgment came, and each probe timeout reclaimed the next oldest originals
past the gap: the stream stalled for good. So **from the second probe timeout in a row, a probe carries each
stream's head of line** - its first unacknowledged octets, 1,200 at most - which a receiver takes whatever its
pool holds; its acknowledgment restarts loss detection, and the rest follows (see
[The HTTP/3 upload stall](../../articles/upload-stall.md)).
