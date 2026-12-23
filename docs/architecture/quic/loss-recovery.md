# Loss recovery

RFC 9002's loss recovery, both roles, each packet number space on its own.

## Detecting loss

- **By packet threshold:** a packet is lost once a packet three numbers past it is acknowledged.
- **By time:** a packet is lost 9/8 of an RTT after it was sent, when a later packet was acknowledged.
- **The probe timeout (PTO)** covers the rest: when it runs out, two probes go in the space whose timeout ran
  out, and one in each other space with packets in flight, each carrying the oldest unacknowledged packets'
  content - or a PING when there is none - and the next period doubles until an acknowledgment comes. A
  client keeps the doubling until it knows the server validated its address.
- **Before the handshake is confirmed,** the Application space has no timeout, since the peer may not have
  the keys to acknowledge its packets. A handshake space has one whenever it has something to get across: packets in
  flight, or CRYPTO octets - a client's Finished - that a full congestion window holds back, timed as if they were in
  flight. And a client keeps one until a Handshake packet of its own is acknowledged, whatever 0-RTT it has in
  flight (RFC 9002 6.2.2.1).
- **A path-MTU probe has none,** since its loss says only that its size did not fit (see [Paths](paths.md)). It
  takes its octets of the congestion window all the same, so a lost one could hold data back for good once
  everything else was acknowledged, with no acknowledgment left to come and widen the window. Then the data goes
  in what room the window has, from 256 octets on, or with less room on a probe timeout of its own, past the
  window. Either way the acknowledgment finds the lost probe and gives its octets back.
- **From the second PTO in a row,** a probe also carries each stream's head of line, which a receiver whose
  reassembly pool is full still takes (see [Streams](streams.md)).
- **A client's ClientHello goes in both probes** when it fits one datagram, as an X25519 share alone does:
  rather than the hello and a PING, the pair carries the hello twice, at no extra octet, since an Initial
  datagram is padded to 1,200 either way. Either datagram then lets the server answer, where a PING alone tells
  it nothing. The hybrid share's two-datagram hello goes as its two halves, one in each probe.

> [!NOTE]
> A defect HTTP/3's client found under loss, in the rule for the time before the handshake is confirmed. A
> client's Finished goes with a window of request data behind it, which the server can neither open nor
> acknowledge before it has the Finished. Lost twice inside one recovery period, the Finished waited for room in a
> window that nothing could empty, and RFC 9002's own pseudocode (A.8) sets no timer there: it looks at spaces with
> packets in flight, finds none in the Handshake space, and stops at the Application space. Of 1,000 simulated
> connections that filled their window at once and lost one datagram in seven each way, 10 of 500 full handshakes
> and 66 of 500 with 0-RTT stood still until their idle timeout. With CRYPTO octets timed while the window holds
> them, and probes free to pass it (RFC 9002 7.5), every one completes.

> [!NOTE]
> The rule for a path-MTU probe comes from a defect too, one that needed much loss: the window at its least, two
> datagrams, and the probe lost with it. An upload's last octets then waited until the idle timeout, in CI once and
> here in 3 of 300 runs that lost one datagram in three. A simulated link that plays such an upload in a millisecond
> showed it in 10 of 144,000, and in none since.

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
- **A packet of acknowledgments alone takes at most half of the records.** Every 1-RTT packet sent is
  recorded until it is acknowledged or lost, and `config.flight` packets' records are all there are. The peer
  owes no acknowledgment for a packet that elicits none (RFC 9000 13.2.1), and a receiver whose packets are
  all acknowledgments - a client downloading, a server taking an upload - sends nothing that draws one until it
  owes credit. So once half of the records are held, such a packet goes unrecorded. The other half stays for
  the packets that must be acknowledged - credit, new connection IDs, a PING - and the acknowledgment of the
  first of them lets the rest go.

> [!NOTE]
> A defect the QUIC interop runner found: before, packets of acknowledgments alone could take every record.
> Downloading a 5 MiB file, the client then could not send the stream credit the server waited for, and the
> transfer stopped at the stream's first 4 MiB. It failed so against the eleven servers that never acknowledge
> a packet of acknowledgments alone, quic-go and ngtcp2 among them.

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
