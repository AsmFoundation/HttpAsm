# Configurations, server names and ALPN

A configuration is everything connections share: the key and certificate chain, the groups, suites and
signature schemes in the server's order, the flags, the protocols, the tickets, the callbacks. It is
initialized once (`httpasm_tls13_server_config_init`, `_client_config_init`), which checks it whole and writes
back what connections need: the Certificate message, the schemes the key can make, the output span and the
memory each connection takes (a server's connections for their handshake alone).

**Configurations are read-only while connections run.** Every connection reads them at once, on every worker,
without a lock. A configuration's callbacks - random, time, server name, tickets, the key log - run on every
worker thread at once and must be thread-safe (`httpasm_tls_random` and `httpasm_tls_time` are). To change a
certificate, a staple or a store, initialize a new configuration.

## What a server configuration holds

| Part | What |
|---|---|
| The key and its chain | a private key (`httpasm_private_key_load`), the chain built into the Certificate message at init |
| Groups and suites | in the server's order, or the library's (0) |
| Client authentication | ask, require, or only after the handshake; RFC 9963's legacy PKCS #1 schemes for clients' keys on request |
| Protocols (ALPN) | a ProtocolNameList in the server's order, e.g. `\x02h2\x08http/1.1` |
| Tickets | ticket keys or a store, the replay filter, lifetimes, how many tickets, 0-RTT's allowance |
| ECH | the keys of a shared-mode ECH server and its retry configs |
| Certificate compression | zlib, Brotli and Zstandard, precompressed at init |
| A delegated credential | and its key |
| Validation of clients | a trust store, the CRLs, the CT logs and policy, a verification callback |
| OCSP stapling | a response per certificate, copied into the stapled messages at init |
| The key log | a callback - never in production |

## Many names on one server

A server chooses its configuration by the ClientHello's server name (RFC 6066 3) through an **SNI callback**:
given the name, it returns 0 to go on with the configuration the connection started with, or with another one -
whose key, certificate, lists, protocols, tickets and versions of TLS then serve the whole handshake - or an alert:
`unrecognized_name` for a name the server does not serve, `missing_extension` when a name is required and
none came. The callback runs once per connection, on its thread.

**A session resumes only under the name it was issued for:** the engine checks that itself, since tickets
carry their server name.

The other configuration must fit the connection's memory: its spans no larger than the started
configuration's. A configuration with an SNI callback always reserves room for a client's chain.

## ALPN

The server chooses the first of its protocols the client offers (RFC 7301). HttpAsm's server uses the choice:
`h2` speaks HTTP/2, `http/1.1` or none speaks HTTP/1.1 - never HTTP/2 over TLS without ALPN (RFC 9113 3.3).
A configuration that has other protocols and not `http/1.1` serves no HTTP/1.1: the connection of a client that
offers no protocol closes behind the handshake (not released yet; 0.1.0-prerelease1 speaks HTTP/1.1 with it).
A client whose server chose a protocol it did not expect closes. Over QUIC, ALPN is required (RFC 9001 8.1).

## Versions

Without flags a server speaks TLS 1.3 to a hello that offers it and TLS 1.2 to one that offers 1.2 alone, and
a client offers both. `HTTPASM_TLS_TLS13_ONLY` keeps a configuration to TLS 1.3. `HTTPASM_TLS_TLS12_ONLY`
makes a server answer in TLS 1.2 even a hello that offers 1.3 - **a footgun**: clients lose TLS 1.3's
protections (the encrypted handshake, its downgrade check), so it is for peers that must have TLS 1.2.

## Clocks and randomness

- **The random source** fills the randoms, ephemeral keys, ticket salts, ECDSA's hedge. A failure ends the
  handshake with internal_error. `httpasm_tls_random` is the kernel's `getrandom`.
- **The clock** is wall-clock milliseconds, since tickets outlive processes and cross machines. It is needed for
  tickets, delegated credentials and validation. `httpasm_tls_time` reads CLOCK_REALTIME.
