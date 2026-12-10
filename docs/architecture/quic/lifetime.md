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
then the connection is closed.

## The idle timeout

The smaller of the two sides' non-zero `max_idle_timeout` (ours alone until the peer's parameters come;
none when both are 0), never under three probe timeouts, counted from the last packet received or the first
ack-eliciting packet sent after it (RFC 9000 10.1). When it runs out, the connection ends at once and
silently - nothing is sent - with a CLOSED event flagged idle.

**Footgun:** an idle application keeps a connection only by sending - `httpasm_quic_ping` sends a PING the
peer must acknowledge, which restarts both sides' timers - never by calling more often. Send it well within the
timeout: a PING sent near its end may arrive after the peer's timer ran out.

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
