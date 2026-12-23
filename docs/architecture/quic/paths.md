# Connection IDs, paths and migration

## Connection IDs

- **Ours are drawn from the random source,** 8 octets by default (`cid_length`, 1 to 20). With steering
  (`config.steer`), a server's IDs also name the worker that owns the connection: the first four octets are
  `M' × ((worker << S) | random) mod 2^32`, which the steering program maps back with the secret odd
  multiplier M (see [The datapath](datapath.md)). An observer without M cannot link a connection's IDs, and
  M changes at every start.
- **They are issued once the handshake gives 1-RTT keys,** up to `config.ids` (4 by default) and the peer's
  `active_connection_id_limit`, 8 at most. A server's driver routes by them: each comes as a NEW_ID event
  before any frame gives it to the peer, and goes as a RETIRED_ID event when the peer retires it.
- **The peer's IDs** are held as RFC 9000 19.15 says, and a new one is used for each new path (RFC 9000
  9.5), so moving does not link the paths.

## Paths

Each datagram names the path it came on - the local address it arrived at, and the address it came from - and
each burst names the path it goes on. One path carries the connection at a time; a connection keeps up to 4
paths at once, validated or being validated.

- **Validation** (RFC 9000 8.2): PATH_CHALLENGE frames in 1,200-octet datagrams, answered by PATH_RESPONSE;
  a path first answered in a smaller datagram is validated again in a full one. A path that does not answer
  within three probe timeouts fails.
- **A server follows a client that moves or whose NAT rebinds** (a MIGRATED event, flagged as the peer's),
  validating the new address, and goes back when it does not answer (flagged reverted). A server can offer a
  preferred address of each family.
- **A client probes and moves itself** (`httpasm_quic_probe`, `httpasm_quic_migrate`) once the handshake is
  confirmed, unless the server disabled active migration; with `HTTPASM_QUIC_CF_PREFERRED` it follows the
  server's preferred address - never a loopback one (RFC 9000 21.5.6) - and a client that moves while it still
  validates that address validates it again from where it moved (9.6.3), moving there when it answers.
- **The RTT estimate starts again** on a new path (RFC 9000 9.4), and so does congestion control.
- **IPv6 flow labels** are keyed per connection over the path's peer ID (RFC 9000 9.7), so a new path's label
  is unrelated to the last.

## Path MTU discovery

DPLPMTUD (RFC 8899) raises the active path's datagrams from 1,200 octets toward the link's MTU
(`config.mtu`, 1,500 by default, less the IP and UDP headers) and the peer's `max_udp_payload_size`. Its
probes go only in a call with nothing else to send, and are congestion-controlled like data. A lost one brings no
probe timeout by itself, and holds no data back for long (see [Loss recovery](loss-recovery.md)).

**Black holes:** the second probe timeout in a row with the path above 1,200 octets returns it to 1,200, and
the search starts again below the size that vanished (RFC 8899 4.3). The IP layer's own path-MTU discovery is
off on the server's sockets (the don't-fragment bit set, the kernel's cache not consulted): the transport
sizes its datagrams, and a datagram too large for the interface fails at its send instead of being cut.

## Proven by

The registry's rows of RFC 9000 5.1, 8.2, 9 and RFC 8899, a mutation round of 286 mutants, and OpenSSL 3.5.9's
QUIC client followed through a NAT rebinding (see [Interop](../../proof/interop.md)).
