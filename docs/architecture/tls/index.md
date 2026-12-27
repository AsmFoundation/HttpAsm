# TLS in HttpAsm

HttpAsm's TLS is its own, written in assembly from RFC 9846 (TLS 1.3) and, within today's bounds, RFC 5246
(TLS 1.2). One engine serves both versions and both roles; its calls keep the `httpasm_tls13_*` names for
TLS 1.2 too.

## Sans-I/O

The engine does no I/O. Bytes go in - `httpasm_tls13_receive` takes one record a call and opens it in place -
and bytes come out: the connection's output span, which the caller drains (`httpasm_tls13_output`,
`_output_done`). Memory, randomness and time are the caller's: a configuration shared by connections, each
connection's state and spans in memory the caller gives, randomness and the clock through callbacks.

So the same engine runs:

- **in the server's workers,** between each HTTPS connection's socket and its HTTP layer, on both I/O
  backends (a connection borrows the configuration's memory for its handshake and is left with 256 octets of it: see
  [A server's buffers](../memory-and-threads.md#a-servers-buffers));
- **in the client** (`httpasm_client_connect_tls`, HTTP/1.1 over TLS);
- **inside QUIC,** in its QUIC mode, which hands the handshake over by encryption level instead of records
  (see [QUIC's mode](quic-mode.md));
- **in a program's own loop,** for any protocol over TLS.

## What it speaks

| | TLS 1.3 | TLS 1.2 |
|---|---|---|
| Key exchange | X25519, X448, P-256, P-384, P-521, FFDHE 2048-8192, the hybrids X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024 | ECDHE over X25519, X448 and the NIST curves |
| Ciphers | AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305 | the same AEADs, ECDHE_ECDSA's and ECDHE_RSA's six suites |
| Signatures | ECDSA (P-256, P-384, P-521), RSA-PSS (rsae and pss), Ed25519, Ed448; RFC 9963's PKCS #1 v1.5 for clients' keys on request | ECDSA, RSA-PSS, PKCS #1 v1.5 under SHA-256 and SHA-384; no SHA-1 (RFC 9155) |
| Resumption | tickets, PSK with (EC)DHE, 0-RTT | RFC 5077 tickets alone |
| Extras | ECH, certificate compression, delegated credentials, post-handshake authentication, key updates, exporters, ticket requests, OCSP stapling, SCTs, the key log | the extended master secret (required), OCSP stapling, SCTs, the key log |

## The pages

- [Configurations, server names and ALPN](configuration.md): what a configuration holds, and how one server
  serves many names.
- [The record layer](records.md): records, their limits, padding, the AEAD bounds.
- [TLS 1.3](tls13.md): the handshake both ways, client authentication, key updates.
- [Resumption and 0-RTT](resumption.md): tickets, their keys, the replay filter.
- [TLS 1.2](tls12.md): what is spoken and what is refused.
- [QUIC's mode](quic-mode.md), [Encrypted Client Hello](ech.md),
  [Certificate compression](certificate-compression.md), [Delegated credentials](delegated-credentials.md),
  [The key log](key-log.md).

Validating the peer's certificates - trust stores, path building, revocation, Certificate Transparency - is
in [Certificates](../certificates/index.md): the engine runs that validation when its configuration holds a
trust store.

## Proven by

The registry's rows of RFC 9846 and the TLS documents around it, RFC 8448's example handshakes read from the
pinned text, BoGo (about 1,080 cases passing), tlsfuzzer (86 scripts, about 46,000 probes), interop with
OpenSSL, GnuTLS, BoringSSL, rustls, Go, nginx, h2o, Chromium, Firefox and Schannel, the TLS fuzzers, and
constant time under valgrind (see [Proof](../../proof/index.md)).
