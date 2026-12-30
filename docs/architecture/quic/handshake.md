# The handshake

QUIC carries TLS 1.3's handshake in CRYPTO frames - one ordered byte stream per encryption level - and
protects its packets itself. HttpAsm's TLS engine has a QUIC mode for it (RFC 9001 4, 8; see
[QUIC's mode](../tls/quic-mode.md)): the same engine, its suites, groups, certificates, resumption, 0-RTT, ECH
and validation, without what QUIC removes - records, change_cipher_spec, EndOfEarlyData, KeyUpdate,
post-handshake authentication, alerts.

## The levels

| Level | Keys | Carries |
|---|---|---|
| Initial | derived from the client's first Destination Connection ID (RFC 9001 5.2), each version with its own salt | the hellos |
| 0-RTT | the resumed session's early secret | a client's early data |
| Handshake | the handshake secrets | the rest of the server's flight, the client's Finished |
| 1-RTT | the application secrets | everything after; updated by key updates |

Each level's keys are installed as TLS releases its secrets, and each level's packet number space has its own
acknowledgments and loss recovery. The Initial and Handshake keys are discarded as RFC 9001 4.9 says, and
what was in flight under them is forgotten (RFC 9002 6.4). The 0-RTT keys go as soon as 1-RTT runs (RFC 9001
4.9.3): a client's when it installs its 1-RTT keys, a server's at the client's first 1-RTT packet - with TLS's
secrets, so a 0-RTT packet that comes after is dropped unopened.

## A client

`httpasm_quic_connect` draws the connection IDs and queues the first flight: the ClientHello in an Initial,
padded to 1,200 octets. With a saved session (`httpasm_quic_session_save` wrote it) the handshake resumes,
and with a ticket that allows early data the client may send 0-RTT at once. A server that refuses the early
data resets every stream the client opened in it (RFC 9001 4.6.2): the CONNECTED event says so, and the
buffers are the caller's again. A Retry keeps no state, so the 0-RTT packets that went before it reached no
connection: their data goes again in 0-RTT packets after the new Initial (RFC 9000 17.2.3).

## A server

`httpasm_quic_accept` takes a client's first datagram: an Initial of an accepted version, the datagram 1,200
octets at least (RFC 9000 14.1), its Destination ID 8 octets at least unless a Retry of this server gave a
shorter one. And an Initial packet in it has to open: noise in the shape of one starts nothing, and nothing is kept of it (RFC 9000
5.2.2).

- **Before the address is validated** the server sends at most three times what it received (RFC 9000 8.1),
  and `httpasm_quic_send` answers 0 when that limit holds.
- **A Retry** asks the client to prove its address first (RFC 9000 8.1.2): sealed tokens bound to the
  client's address, with the original IDs inside. HttpAsm's server sends Retries to every new client on
  request, and by itself once a worker's handshakes in progress hold half of the places that its established connections
  leave (or pass a number the caller sets) - so a flood of spoofed Initials never takes a worker's last places.
  A loop of your own asks by `HTTPASM_QUIC_CF_RETRY`: `httpasm_quic_accept` then answers -3 to a client whose
  address nothing has proven, and `httpasm_quic_send_retry` makes the datagram to send back. Do not go by whether
  there is a token: without the flag a client whose token does not hold is served, its address unproven (RFC
  9000 8.1.3). The flag is not in 0.1.0-prerelease1.
- **NEW_TOKEN tokens** let a returning client skip the Retry, and carry Careful Resume's observation (see
  [Congestion control](congestion-control.md)). Each is bound to its client's address and valid for a day by
  default; with a claims register (`token_claims`, a replay filter of the caller's) each validates once (RFC
  9000 8.1.4).
- **A refused connection is told so:** a client's first Initial that the server will not take - past a
  worker's connection cap, while it stops, with no memory for it - gets an Initial carrying CONNECTION_CLOSE
  with CONNECTION_REFUSED (`httpasm_quic_send_refusal`, RFC 9000 5.2.2), so the client ends at once instead
  of sending its Initial again into silence. A later Initial from another Source ID than the first one's is
  discarded (RFC 9000 7.2).
- **0-RTT** is accepted only under a ticket issued with the same early-data context: the server's transport
  parameters, its versions, and the application's own settings (HTTP/3's), so early data shaped by settings
  that changed is refused.

## Flights in datagrams

A datagram coalesces a packet for each level with something due, in order: Initial, then Handshake (or a
client's 0-RTT), then 1-RTT (RFC 9000 12.2, and RFC 9001 4's advice to coalesce). A datagram that carries an
ack-eliciting Initial packet - a client's always, a server's when it carries more than acknowledgments - is
1,200 octets at least (RFC 9000 14.1), the padding in its last packet. Each earlier packet leaves room for the
ones after it.

**A flight before the packets that need it.** The peer opens a Handshake packet only with the whole
ServerHello, a 1-RTT packet only after the server's Finished, and a server opens 0-RTT only with the whole
ClientHello (the key schedule of RFC 8446 7.1). A packet sent ahead of the flight it needs can only be held or
dropped by the peer (RFC 9001 5.7). So a later level's packet goes in a datagram only after the earlier
level's CRYPTO flight has ended. A level whose flight does not end in its packet takes the rest of the datagram,
and the later levels wait for the next datagram. With X25519MLKEM768 key shares - a ServerHello of 1,178
octets, a ClientHello of 1,300 and more - the first datagram carries the hello's start alone, and the second
carries its end with the next level's packets behind it. When the amplification limit leaves a datagram too
small for every level's packet, the earlier level's flight goes first.

**Closing is the exception:** every level's CONNECTION_CLOSE goes in the datagram, and when the room is short
the later levels' closes go first.

> [!NOTE]
> Found on 2026-12-11 by the QUIC interop runner. Before the rule, a server's first datagram under a hybrid key
> share left a Handshake packet 96 octets behind the ServerHello's first part. The runner decodes its captures
> with the endpoints' key logs, and it could not open that packet before the ServerHello was whole. It then
> found no Certificate message in the first handshake, and quic-go's resumption case failed.

## Confirmation

The handshake completes at the Finished messages and is confirmed by HANDSHAKE_DONE (a client) or the
client's Finished (a server). Our connection IDs beyond the first wait for 1-RTT keys; a client's migration
and the first key update wait for the confirmation.

## Proven by

The registry's rows of RFC 9001 and RFC 9000 7-8, the TLS QUIC-mode tests against OpenSSL 3.5's interface for
third-party QUIC stacks, handshakes both ways against OpenSSL 3.5's own QUIC (Retry and Version Negotiation
included), the QUIC fuzzers, and the QUIC interop runner (see [Interop](../../proof/interop.md)). The flights'
order in datagrams has tests of its own: each key share's first flight, a server's 0.5-RTT data behind a long
Handshake flight, an amplification allowance ending at every size around the reserve and the header, probes after
a lost flight, 0-RTT before and after a Retry, and closes under the limit. Each reads the datagrams back and checks
that no packet goes before a flight it needs.
