# Closing, idling and key updates

## States

A connection is in the handshake, connected, closing (we closed: our CONNECTION_CLOSE answers what comes,
RFC 9000 10.2.1), draining (the peer closed: nothing is sent, 10.2.2), or closed.

## Closing

`httpasm_quic_close` closes with an error - an application's (CONNECTION_CLOSE 0x1d) or a transport's (0x1c) -
and a reason of up to 512 octets, cut before a UTF-8 character it would split. Before the handshake is
confirmed the close goes in every packet type the connection can send, an application's turned into
APPLICATION_ERROR without its reason in Initial and Handshake packets (RFC 9000 10.2.3), so no application
detail leaks before the peer is authenticated. While closing, each packet that comes gets the close again, and
then the connection is closed: three probe timeouts on, counted from the first `httpasm_quic_send` or
`httpasm_quic_expire` after the close (which brings no time itself), however long the connection was quiet
before it.

## The idle timeout

The smaller of the two sides' non-zero `max_idle_timeout` (ours alone until the peer's parameters come;
none when both are 0), never under three probe timeouts, counted from the last packet received or the first
ack-eliciting packet sent after it (RFC 9000 10.1). When it runs out, the connection ends at once and
silently - nothing is sent - with a CLOSED event flagged idle.

**Footgun:** an idle application keeps a connection only by sending - `httpasm_quic_ping` sends a PING the
peer must acknowledge, which restarts both sides' timers - never by calling more often. Send it well within the
timeout: a PING sent near its end may arrive after the peer's timer ran out.

A sender that flow control holds keeps its connection by itself (RFC 9000 4.1): while nothing it sent is in
flight, half the idle timeout after the timer's start it sends its STREAM_DATA_BLOCKED or DATA_BLOCKED again,
at the limit it still waits at, and the peer's acknowledgment restarts both timers. Once nothing waits at a
limit, the frames stop. With no idle timeout at all (neither side announced one) nothing ends the connection,
and nothing is said again.

**Footgun:** whoever drives QUIC itself as a server needs one, or a clock of its own. In a handshake a connection goes by its own side's alone,
and the core has no other limit that ends a handshake which its client left in the middle. HttpAsm's server has
[that clock](../engine/timers.md#http3-each-request-by-itself), but not in 0.1.0-prerelease1: there such a client keeps its place among
`quic_connections` for good where `max_idle_timeout` is 0.

## The last packet number

A packet number space never sends 2^62 - 1 (RFC 9000 12.3): a connection that reaches it drains at once -
nothing more is sent, no CONNECTION_CLOSE either - its CLOSED event reporting INTERNAL_ERROR, and is closed
three probe timeouts later. A connection closing already when its numbers run out only drains: its own error
and its closing period stay, and a close the application asked for reports no CLOSED event, as always.

## Stateless resets

A server that lost a connection answers a packet for it with a stateless reset (RFC 9000 10.3), whose token
any instance holding the static key can make again. A connection that receives a datagram ending in one of
the peer's reset tokens ends, flagged reset.

## Key updates

1-RTT keys are updated during the connection (RFC 9001 6): the next generation's secret from the current one
(`quic ku`), the header protection key never updated.

- **The connection updates by itself** before AES-GCM's 2^23 packets under one key, and follows the peer's
  updates. `httpasm_quic_update_keys` asks for one sooner.
- **One update at a time:** a new one only after a packet of the current generation was acknowledged, and not
  within three probe timeouts of that acknowledgment. **Footgun:** a refusal there is timing, not failure: try
  again after a few round trips.
- **The next keys are made before they are needed,** so their making does not show when an update arrives
  (RFC 9001 9.5), and the connection reads both generations for three probe timeouts after an update.
- **One open per packet, whatever the Key Phase bit says:** the bit picks the generation - the next one made
  in advance - and a packet is never opened twice.

## Proven by

The registry's rows of RFC 9000 10 and RFC 9001 6, a mutation round of 104 mutants, and OpenSSL 3.5.9's QUIC
followed through key updates both ways.
