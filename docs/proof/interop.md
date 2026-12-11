# Interop

Conformance suites check HttpAsm against the documents. Interop checks it against other implementations,
written apart from it: real programs talking to HttpAsm's server and client over sockets, each case
checked from both sides where both report what they chose.

## TLS and HTTP over TCP

`tests/interop/run.sh` runs HttpAsm's test server (`httpasm-serve`, `tests/interop/serve.c`: HTTP/1.1 and
HTTP/2 over TLS) and its test client (`httpasm-peer`, `tests/interop/peer.c`) against these peers:

| Against our server | Against our client |
|---|---|
| curl (on OpenSSL) | OpenSSL's `s_server` |
| OpenSSL's `s_client`: the system's 3.0 and the pinned 3.5.9 | GnuTLS's `gnutls-serv` |
| GnuTLS's `gnutls-cli` | BoringSSL's `bssl server` |
| BoringSSL's `bssl client` | rustls's `tlsserver-mio` |
| rustls's `tlsclient-mio` | nginx |
| Chromium (BoringSSL) and Firefox (NSS), loading pages through Playwright | h2o |
| nghttp (nghttp2's client): server push, taken and refused | |

**What each case varies:** one choice per handshake (a group, a suite, a key kind, client
authentication, resumption, 0-RTT, a key update, post-handshake authentication, ALPN) and an exchange over
it. The server's page names what its connection chose; the client prints what it chose; both must agree.

**Validation both ways:** the client validates each server's chain for its name and must refuse a
chain for another name, and one under no anchor it holds, each with its own alert. The server validates a
client's certificate and refuses one issued for a server's purpose.

**TLS 1.2 both ways:** each peer is held to TLS 1.2 by its own options against our server offering both,
and the peers that speak 1.3 meet our server held to 1.2. The cases check what 1.2 changes: its suites
(ECDHE with AES-GCM or ChaCha20-Poly1305 under ECDSA, EdDSA and RSA keys), resumption by tickets, client
authentication, HTTP/2 over it, and its refusals: no extended master secret, the suites RFC 9325 retires
(static RSA, DHE, CBC), renegotiation.

At milestone 3's end (2026-12-05) the TLS 1.2 cases alone numbered 357, every one passing. In CI every
case must pass, and a missing peer fails the run.

**Windows' Schannel:** `tests/interop/schannel.cs` drives .NET's `SslStream`, which on Windows is
Schannel, against the server and the client running in WSL, over TLS 1.3 and 1.2 (it runs only from WSL
on Windows, not in CI).

**Encrypted Client Hello:** a peer written in Go (`tests/interop/echpeer`, on Go's own TLS) exchanges
ECH with HttpAsm. **Certificate compression:** OpenSSL 3.5.9, built with zlib, Brotli and Zstandard,
is the peer of RFC 8879's compressed certificates - an implementation of each codec of its own.

## QUIC and HTTP/3

| Program | HttpAsm's side | The peer |
|---|---|---|
| `tests/interop/quictls.c` | TLS 1.3's QUIC mode, both roles | OpenSSL 3.5's interface for third-party QUIC stacks |
| `tests/interop/quicossl.c` | The QUIC connection, both roles: handshake, Retry, Version Negotiation, streams and flow control (3 MiB echoed past both sides' windows), key updates, migration | OpenSSL 3.5's own QUIC client and server, in one process |
| `tests/interop/hqossl.c` | The server's QUIC datapath and hq-interop, over real UDP | OpenSSL 3.5.9's QUIC client |
| `tests/interop/h3ossl.c` | The server's HTTP/3 and QPACK | nghttp3 1.19.0 over OpenSSL 3.5.9's QUIC client |
| `tests/interop/h3get.c` | The HTTP/3 client: one request, many at once, sessions and 0-RTT | OpenSSL 3.5.9's demo HTTP/3 server (nghttp3), and aioquic 1.7.2's HTTP/3 server (`h3serve.py`) |
| `tests/interop/h3push.py` | The server's HTTP/3 push | aioquic 1.7.2's client (its last release that takes pushes) |

## Not yet run

The QUIC interop runner's stacks in both roles, Chromium's and Firefox's HTTP/3, and curl over HTTP/3 are
part of milestone 4's last step.
