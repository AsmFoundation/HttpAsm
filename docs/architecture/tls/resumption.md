# Resumption and 0-RTT

## Tickets

After a full handshake a server sends tickets (2 by default, up to 8; 1 after a resumed one), each a sealed
session state a client offers to resume. A ticket lives `ticket_lifetime` (7,200 seconds by default, a week at
most), and the client never offers one past seven days from the full handshake that authenticated the server:
a chain of resumptions does not stretch it.

**What a ticket is bound to:** its server name, its protocol (ALPN), and - when the engine validated the
client's chain or its SCTs - that validation, so a configuration with a trust store resumes a ticket with a
certificate behind it only when the issuing handshake validated it.

**A client whose certificate the program judges gets no ticket** unless the program says so (not in 0.1.0-prerelease1). The engine makes tickets as it takes the client's last flight, before anybody could judge, and whoever comes back with
one shows no certificate: a client that is refused would come in the next time. `httpasm_tls13_hold_tickets` keeps them back and `httpasm_tls13_give_tickets` lets them go. The server does both by itself where it has a `tls_judge`, by the answer's
`HTTPASM_TLS_TICKETS`.

**Ticket requests** (RFC 9149): a client may ask how many tickets it wants after a full and a resumed
handshake.

## Ticket keys

A server's tickets are sealed under its ticket keys (`httpasm_tls13_ticket_keys`), or kept by a store of the
caller's (a callback pair) for single-use tickets.

- **Each ticket is sealed under its own ChaCha20-Poly1305 key,** derived from the key's secret and a salt drawn
  for it, so no nonce repeats however many tickets one secret seals.
- **Two keys at a time:** `httpasm_tls13_ticket_keys_add` makes a new key current; the one before still opens
  its tickets until their lifetime ends; an older one is dropped (its tickets get a full handshake).
- **Rotation never stops a worker:** connections read the keys under a sequence lock, and one writer adds a key
  while they run. Processes that share keys resume each other's tickets.

**Footguns:** rotate no more often than the ticket lifetime, or tickets die before their time; and every key's
name and secret must be fresh random octets - a secret reused under two names lets either name's tickets open
under the other.

## 0-RTT

A client resuming under a ticket that allows early data may send it in the first flight. It is replayable
(RFC 9846 8): an attacker may deliver it again on another connection. So:

- **The server takes 0-RTT only through a replay filter** (`httpasm_tls13_replay`, RFC 9846 8.2, 8.3): the
  caller's memory, one per server process, shared by its threads. A hello is accepted when it is fresh - its
  expected arrival within the tolerance of now (about 10,000 ms suits clients on the Internet) - and its key
  has not been seen; it then holds a slot for two to four tolerances. A full line of slots refuses the 0-RTT,
  never the handshake. The filter refuses everything in its first generation after init, since it cannot know
  what came before.
- **The filter's key is the PSK binder the engine verified,** never an unvalidated part an attacker could vary.
- **Requests that came in 0-RTT are marked** (`HTTPASM_REQUEST_EARLY_DATA`): answer 425 (Too Early) unless
  acting on the request twice is harmless; the client then sends it again after the handshake.
- **A client offers 0-RTT only under the session's protocol,** and learns at CONNECTED whether the server took
  it. Early data the server refused never arrived: sending it again is the caller's choice.

**Footgun:** a client clock floored to milliseconds makes a ticket's age up to 1 ms more than the truth, and a
server whose own view is the smaller refuses the early data. So the client offers one millisecond less unless
its configuration says the clock reads exact milliseconds (`HTTPASM_TLS_CLIENT_EXACT_CLOCK`); set on a floored
clock, 0-RTT to such servers failed at random (15% of loopback resumptions measured).

The HTTP clients: the HTTPS client completes the handshake before its first request (no 0-RTT); the HTTP/3
client sends safe requests in 0-RTT (see [The client](../engine/client.md)).
