# The HTTP/3 upload that stopped

*December 2026, milestone 4.*

## What was seen

An upload over QUIC stopped for good: the receiver silent, the sender probing with a doubling backoff until the test
gave up. CI saw it four times in three runs (48148525124, 48194778843, 48320160478): three times in an HTTP/3 server
test that sends a body past the flow-control windows, once in an HTTP/3 client test of the client's memory. Locally it
never happened in hundreds of runs.

## Making it happen

A stress script ran four loops of the client's memory test on two CPUs, so the scripted server's thread fell behind the
client's sends and its socket's queue overflowed: **23 stalls in about 250 runs**, each in the same state.

That state was read white-box at each stall, with diagnostics written for it and kept for the next stall of any kind:

- **The receiver:** datagrams still arriving, none recorded for 10 seconds, no failed open, no key change, flow control
  far from its limit - and its reassembly pool full, 0 of 128 chunks free. The stream was delivered up to an offset X,
  and all 128 held chunks lay past a gap above X.
- **The sender:** its acknowledged prefix exactly X, one acknowledged range above the gap (the held data), its recovery
  window empty, nothing new to send, seven probe timeouts in a row.

## Two rules, each sound alone

1. **A receiver whose reassembly pool has no room drops, unacknowledged, a packet whose data lies past its gap.** The
   peer will send those frames again.
2. **A probe timeout's probes carry the oldest packets in flight,** each reclaimed once and passed over at the next
   expiry.

Together: a loss burst took the gap's octets. The three packets after them were acknowledged, so the gap was declared
lost and sent again - and that copy was lost too, in the same overflowing queue. Every later original went past the gap
into a full pool and was dropped unacknowledged. With nothing newer acknowledged, nothing could declare the copy lost;
each probe timeout reclaimed the next oldest originals - all past the gap, all dropped - and the gap's copy, newer than
every original, was never reached. The stream stalled forever.

## The fix

From the second probe timeout in a row, **a probe also carries each stream's head of line**: its first octets sent and not
acknowledged, 1,200 at most. Those octets never need the receiver's pool - they lie at the receiver's delivered offset -
so the packet is taken and acknowledged; the acknowledgment declares what was sent before it lost, and recovery runs
again. The first probe timeout's probes stay the oldest packets alone. RFC 9002 6.2.4 leaves a probe's content free:
"Implementations MAY use alternative strategies for determining the content of probe packets".

The first build of the fix crashed the suite: it walked a freed stream slot, whose counters survive the free (only its
state is zeroed). Now only a slot the stream index finds under its ID counts - and a test holds that too.

## Proof

- A test replays the stall's sequence on the in-memory link - a stream's first packet lost, the next three acknowledged,
  the first's copy lost too - and requires the second probe timeout's probes to carry offset 0, then every octet
  acknowledged. Without the call it fails.
- The stress script: **0 stalls in 400 runs** after the fix, against 23 in about 250 before.

See [Loss recovery](../architecture/quic/loss-recovery.md) and [Streams](../architecture/quic/streams.md).
