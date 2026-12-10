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
shorter one.

- **Before the address is validated** the server sends at most three times what it received (RFC 9000 8.1),
  and `httpasm_quic_send` answers 0 when that limit holds.
- **A Retry** asks the client to prove its address first (RFC 9000 8.1.2): sealed tokens bound to the
  client's address, with the original IDs inside. HttpAsm's server sends Retries to every new client on
  request, or once a worker's handshakes in progress pass a number the caller sets - so a flood of spoofed
  Initials costs no state.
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

## Confirmation

The handshake completes at the Finished messages and is confirmed by HANDSHAKE_DONE (a client) or the
client's Finished (a server). Our connection IDs beyond the first wait for 1-RTT keys; a client's migration
and the first key update wait for the confirmation.

## Proven by

The registry's rows of RFC 9001 and RFC 9000 7-8, the TLS QUIC-mode tests against OpenSSL 3.5's interface for
third-party QUIC stacks, handshakes both ways against OpenSSL 3.5's own QUIC (Retry and Version Negotiation
included), and the QUIC fuzzers.
