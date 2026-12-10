# QUIC's mode

QUIC carries TLS 1.3's handshake in CRYPTO frames - one byte stream per encryption level - and protects its
packets itself (RFC 9001). A configuration with `HTTPASM_TLS_QUIC` makes its connections QUIC's: started by
`httpasm_tls13_quic_server_init` or `_client_init`, fed and drained by level.

| Call | What it does |
|---|---|
| `httpasm_tls13_quic_receive` | takes the peer's handshake octets at one level |
| `httpasm_tls13_quic_output`, `_output_done` | hands ours over, level by level |
| `httpasm_tls13_quic_secret` | the secrets each level opens, for QUIC's packet keys |
| `httpasm_tls13_quic_params` | the peer's transport parameters, carried in the handshake |

## What QUIC removes

No records and no record protection; no change_cipher_spec; an empty legacy_session_id; no EndOfEarlyData; no
KeyUpdate (QUIC updates its own keys); no post-handshake authentication (RFC 9001 4.4); no alerts - a failure's
event names the QUIC error to close with: CRYPTO_ERROR plus the TLS alert, PROTOCOL_VIOLATION, or
TRANSPORT_PARAMETER_ERROR.

Everything else is the engine's as on TCP: suites, groups, certificates, resumption, 0-RTT, ECH, validation.
The record calls refuse a QUIC connection, and the QUIC calls a record one.

## Rules of the mode

- **TLS 1.3 alone** (RFC 9001 4.2), and **ALPN required** (8.1): a configuration without protocols is refused at
  init, and a peer that chooses none fails.
- **Transport parameters** travel in the handshake - the client's in its ClientHello, the server's in
  EncryptedExtensions - 2,048 octets at most either way.
- **0-RTT's context:** a server's tickets carry a hash of what its 0-RTT relies on - its transport parameters,
  its versions, the application's settings - and 0-RTT is accepted only under a ticket of the same context.

## Proven by

RFC 9001's registry rows, and both roles against OpenSSL 3.5's interface for third-party QUIC stacks
(`tests/interop/quictls.c`) and OpenSSL 3.5's own QUIC.
