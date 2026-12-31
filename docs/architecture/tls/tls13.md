# TLS 1.3

The handshake of RFC 9846, both roles, sans-I/O: `httpasm_tls13_server_init` or `_client_init` starts a
connection in the caller's memory, `httpasm_tls13_receive` takes the peer's records one at a time, and
events say what happened - CONNECTED, tickets, the peer's KeyUpdate, post-handshake authentication, a
failure with the alert to send.

## The key schedule

RFC 9846 7.1-7.5: HKDF-Extract and HKDF-Expand-Label over SHA-256 or SHA-384, Derive-Secret over the
transcript, the early, handshake and master secrets and every traffic secret, exporters (`tls13 ` labels).
The schedule's functions are exported too (`httpasm_tls13_*`), for tests and for other stacks: QUIC uses them
with its own labels.

## Groups

A server takes the first of its groups the client sent a share for (one round trip), or, with
`HTTPASM_TLS_SERVER_GROUP_ORDER`, the first of its groups the client supports, even at the cost of a
HelloRetryRequest. The groups:

- **Elliptic curves:** X25519, X448, P-256, P-384, P-521.
- **Finite fields:** FFDHE 2048, 3072, 4096, 6144 and 8192 (RFC 7919).
- **Post-quantum hybrids** (RFC 10024): X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024 - ML-KEM
  (FIPS 203) beside a classical exchange, so the secret holds unless both are broken.

## Authentication

- **The server signs its handshake** with its key's scheme the client offers: ECDSA, RSA-PSS or EdDSA - or
  with a delegated credential (see [Delegated credentials](delegated-credentials.md)).
- **Client authentication** (RFC 9846 4.4.2): the server's flight asks (`HTTPASM_TLS_CLIENT_AUTH_REQUEST`),
  or requires (`_REQUIRE`: certificate_required without one); the client's CertificateVerify is checked against
  its leaf's key, and the chain is the caller's to judge - or the engine's, with a trust store in the
  configuration.
- **The server's program judges a client's certificate** where it has a `tls_judge` ([how](../../guide/https.md#judging-clients-certificates); not in 0.1.0-prerelease1).
  The certificate comes in the flight that ends the handshake, so the client takes itself for connected before anybody has looked. The server reads nothing more from it until the program has spoken, and what a refused client
  hears first is the alert. The wait is a deferred exchange's: the worker serves its other connections, a connection that closes meanwhile keeps its memory until the answer is there, and the answer comes by the worker's own queue.
- **Post-handshake authentication** (RFC 9846 4.7.2): a server configured with `_POST` keeps room for a chain
  and asks only later, with `httpasm_tls13_request_certificate`, of a client that offered
  post_handshake_auth - for a server that authenticates some resources only.

**Footgun:** without a trust store, the engine proves only that the peer holds its leaf's key, not who it is.
Validate the chain, or pin the leaf, before trusting the peer with anything.

## After the handshake

- **Key updates** (RFC 9846 4.7.3): `httpasm_tls13_key_update` moves to the next write key and may ask the peer
  to update too; one request outstanding at a time. The peer's updates are followed. AES-GCM's record limit
  makes the engine update by itself.
- **Exporters** (RFC 9846 7.5): `httpasm_tls13_exporter`, for protocols that bind to the connection.
- **Closing:** `httpasm_tls13_close` sends close_notify. A body delimited by the connection's end ends only
  at close_notify: a FIN without it is a truncation.

## Hardening

- **Downgrade protection:** a TLS 1.3 server's ServerHello random ends with RFC 9846 4.1.3's sentinel when it
  answers in TLS 1.2, and a TLS 1.3 client refuses a TLS 1.2 answer that carries it.
- **The engine refuses what RFC 9846 refuses** - a ClientHello offering TLS 1.3 must carry compression method 0,
  extensions once each, the right extensions in the right messages - with the alert the RFC names.
- **Messages are bounded:** a handshake message gathered is 16,384 octets by default (`max_message`), and records
  that bring nothing are counted, so a flood of them ends the connection.
- **Secrets are wiped** when a connection ends (`httpasm_tls13_wipe`), and every operation on a secret runs in
  constant time.

## Proven by

The registry's rows of RFC 9846, RFC 8448's traces, BoGo, tlsfuzzer, interop both ways, the TLS fuzzers
(server, client, messages, post-handshake), and constant time under valgrind.
