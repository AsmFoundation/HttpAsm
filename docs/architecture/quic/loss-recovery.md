# Loss recovery

RFC 9002's loss recovery, both roles, each packet number space on its own.

## Detecting loss

- **By packet threshold:** a packet is lost once a packet three numbers past it is acknowledged.
- **By time:** a packet is lost 9/8 of an RTT after it was sent, when a later packet was acknowledged.
- **The probe timeout (PTO)** covers the rest: when it runs out, two probes go in the space whose timeout ran
  out, and one in each other space with packets in flight, each carrying the oldest unacknowledged packets'
  content - or a PING when there is none - and the next period doubles until an acknowledgment comes. A
  client keeps the doubling until it knows the server validated its address.
- **From the second PTO in a row,** a probe also carries each stream's head of line, which a receiver whose
  reassembly pool is full still takes (see [Streams](streams.md)).

## Sending again

What a lost packet carried is sent again frame by frame, each by its own rule (RFC 9000 13.3): CRYPTO and
stream data declared lost before new data; acknowledgments, flow-control credit and IDs as they stand now,
not as they were; a DATAGRAM never. A space's records are forgotten when its keys are discarded.

## Acknowledging

- **Every second ack-eliciting packet is acknowledged** at once (RFC 9000 13.2.2), and an ack-eliciting
  packet that carries an ECN-CE mark too (13.2.1); otherwise after the acknowledgment delay. A measurement kept
  this: acknowledging every tenth packet instead, as Chrome does, measured nothing on HttpAsm's flagship
  (1.008 and 0.983 against the A/A control's spread), since a receiver that reads a GSO train whole already
  acknowledges once a read.
- **ACK frames name what came,** with ranges, the delay, and the ECN counts when there are any. The delay
  counts from when the largest packet came: a packet held until its keys came has the time it waited counted
  (RFC 9000 13.2.5), so the peer takes it out of its sample.
- **What an acknowledged ACK frame named is not named again** (RFC 9000 13.2.4): once the peer acknowledges a
  packet of ours that carried an ACK frame, the ranges at or below that frame's Largest Acknowledged are
  dropped, and a packet at or below it that comes later is taken for a duplicate.

## Round-trip time

RFC 9002 5's estimate: the latest, the minimum, the smoothed RTT and its variation, the peer's acknowledgment
delay subtracted within its `max_ack_delay`. An ACK frame gives a sample when its own Largest Acknowledged is
newly acknowledged and at least one newly acknowledged packet was ack-eliciting (RFC 9002 5.1). The sample runs
to when the frame's packet arrived: a packet held until its keys came - a client's 1-RTT packet that acknowledges
its 0-RTT data, waiting for the handshake to complete - leaves the time it waited out (RFC 9002 5.3), a delay of
the receiver's own and not the path's.

> [!NOTE]
> A defect mutation testing led to: an ACK frame that arrived reordered - its Largest Acknowledged below one
> an earlier frame named, yet newly acknowledged - gave no sample. RFC 9002 5.1 asks only that the frame's
> own Largest Acknowledged be new, and now that is the rule.

## Proven by

The registry's rows of RFC 9002 5-6 and RFC 9000 13, a mutation round of 152 mutants (see
[Mutation testing](../../proof/mutation.md)), a deterministic network simulator, and OpenSSL 3.5.9's QUIC.
