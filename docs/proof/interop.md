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

## The QUIC interop runner

The QUIC interop runner is the QUIC community's shared matrix: each implementation is a Docker image, a
network simulator runs between a server's and a client's container, and each test case is judged by the
files the client downloaded and by the capture, decrypted with the endpoints' key logs. HttpAsm runs as
the implementation `httpasm`, its server and its client in one image (`tests/interop/qns/`):

- **The runner** is pinned at a commit of 2026-11-27, with its list of 18 implementations: 15 in both
  roles, nginx and haproxy as servers only, Chrome as a client only. It has 22 test cases, among them
  handshake loss and corruption, a long round trip, migration, version 2, ECN, key updates and 0-RTT.
- **The image** is built on the runner's own endpoint image, pinned by digest. Its program compiles
  there, against the C library the run tests.
- **The server** is HttpAsm's own, offering HTTP/0.9 over QUIC (the runner's protocol for every case but
  its HTTP/3 one) and HTTP/3, with a Retry, ChaCha20 alone or QUIC version 2 where a case asks.
- **The client** is HttpAsm's C client, speaking HTTP/0.9 over QUIC or HTTP/3, and validating the
  server's chain against the runner's CA.

The runner needs a Linux host with Docker 28.1 or later. Two settings of Docker's matter there, and the
run script refuses a host without them:

- **Direct routing allowed** where the kernel's bridge netfilter is on. Otherwise Docker drops the
  client's datagrams on their way to the simulator.
- **A container may open many files.** Docker 29 allows a container 1,024 open files, and clients keep one
  open for each of the multiplexing case's 1,999 downloads.

### Our server against the runner's clients

Run on 2026-12-11 against the 16 clients of the pinned list, every case each. A case a client does not take
is its "unsupported", and Chrome takes only the HTTP/3 case.

| Case | Passed | Failed | The client does not take it |
|---|---:|---:|---:|
| handshake, transfer, long round trip, multiplexing, blackhole, amplification limit, transfer loss and corruption, IPv6, port and address rebinding | 15 each | 0 | 1 |
| ChaCha20 | 11 | 0 | 5 |
| Retry, resumption | 13 each | 0 | 3 |
| 0-RTT | 12 | 1 | 3 |
| HTTP/3 | 14 | 0 | 2 |
| key update | 11 | 0 | 5 |
| ECN | 7 | 0 | 9 |
| handshake loss, handshake corruption | 13 each | 1 each | 2 |
| version 2 | 8 | 1 | 7 |
| connection migration | 0 | 0 | 16 |

- **Connection migration** is declined by our server: it listens on one port, so it has no preferred
  address to offer.
- **The four failures are the clients' own.** mvfst's client keeps one connection where the handshake loss
  and corruption cases expect 50, and writes no key log under 0-RTT. It fails the same three cases against
  quic-go's server. quinn's client offers no version 2 (RFC 9368's version information), so no server can
  move it to version 2.
- **The address and port rebinding cases depend on the simulator's losses.** When the client's address
  changes, our server sends a PATH_CHALLENGE on the new path in its first packet there, and validates the
  old path as RFC 9000 9.3.3 requires. While slow start fills the simulator's 25-packet queue, that first
  challenge is sometimes dropped. The server sends it again a second later and the client answers, but
  the runner judges the first one. The same clients pass on another run.

> [!NOTE]
> The runner found a defect in the server's first run: under a hybrid key share, a Handshake packet was
> sent behind part of the ServerHello, which no one can open before the whole ServerHello arrives. quic-go's,
> neqo's and rama's resumption cases failed on it, and so did three clients' multiplexing cases. See
> [The handshake](../architecture/quic/handshake.md), "Flights in datagrams".

## Not yet run

Chromium's and Firefox's HTTP/3, and curl over HTTP/3, are part of milestone 4's last step.
