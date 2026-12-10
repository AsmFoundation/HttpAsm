# The key log

A diagnostic tool reads a captured TLS connection only with its secrets. The key log (RFC 9850, the
SSLKEYLOGFILE format) hands each secret of the key schedule to a callback as it is made:

| Label | Version |
|---|---|
| CLIENT_EARLY_TRAFFIC_SECRET | TLS 1.3 (a server logs it only when it takes the 0-RTT) |
| CLIENT_HANDSHAKE_TRAFFIC_SECRET, SERVER_HANDSHAKE_TRAFFIC_SECRET | TLS 1.3 |
| CLIENT_TRAFFIC_SECRET_0, SERVER_TRAFFIC_SECRET_0 | TLS 1.3 |
| EXPORTER_SECRET | TLS 1.3 |
| CLIENT_RANDOM | TLS 1.2 (the master secret) |

The callback gets the label, the connection's client random and the secret; a caller writes each as
`label hex(random) hex(secret)`. It is called on the connection's thread, during the engine's calls.

## Never in production

RFC 9850 says the key log "MUST NOT be used in a production system": whoever reads the log reads - and can forge -
every logged connection's traffic. So HttpAsm offers a guarantee a deployment can rely on: **a library built
with `HttpAsmNoKeyLog=true` has no key log at all**, and its configuration inits refuse a key log callback. The
guarantee comes from conditional assembly, not from a setting that could be turned on.

`tests/native/keylog` checks both builds: a default build logs RFC 9850's five TLS 1.3 labels on both sides of a
handshake, identically; the NoKeyLog build refuses the callback and logs nothing.
