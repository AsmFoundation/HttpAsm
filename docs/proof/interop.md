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

**HTTP/2 from the upstream client:** `httpasm-upget` (`tests/interop/upget.c`) runs the upstream client - the one
`HttpAsmHandler` speaks HTTP/2 and HTTP/3 through - as a program. Its servers are nghttpd (nghttp2's own server), h2o, nginx and
`httpasm-serve`, each in the clear by prior knowledge and over TLS 1.3, and nginx held to TLS 1.2. The cases: bodies of
0, 1, 16,384, 16,385 and 1,048,576 octets with every octet checked, HEAD, 32 requests at once on one connection, and a
whole POST and an upload in pieces. Every answer must come over HTTP/2.

**Proxies in front of the upstream client:** the same program goes through squid, tinyproxy, microsocks and OpenSSH's `ssh -D` to nginx. Through each kind of
tunnel - CONNECT, SOCKS 4, 4a and 5 - it speaks HTTP/1.1 and HTTP/2, in the clear and over TLS 1.3 with the chain validated behind the proxy; squid and
tinyproxy read requests too, and squid is also spoken to over TLS. Credentials go with the first CONNECT or after a 407, which squid follows on the same
connection and tinyproxy by closing it. And each proxy's refusals must be told as what they are: no credentials and wrong ones, a port that is not
allowed, an origin that is not there, a proxy's certificate for another name or under no anchor. 58 cases, curl's own five among them, which prove
the setup.

**`HttpClient` through the same proxies:** `tests/interop/proxies/run.sh` sends `HttpClient` through these four programs to nginx and `httpasm-serve`, once over
`HttpAsmHandler` and once over .NET's own handler. Squid asks who is there in Basic, Digest, NTLM and Negotiate as well; Samba's `ntlm_auth` judges the last two.
The cases: files compared octet by octet, 640 requests at 32 at once, contents of up to 3 MB given back, over HTTP/1.1 and HTTP/2, in the clear and over TLS,
and every refusal told as what it is. On 2026-12-25 all 182 cases passed over `HttpAsmHandler`, and 150 of 155 over .NET's handler: two large contents to a squid
that wanted credentials ended with the request's timeout, and three requests that tinyproxy read itself ended early. In CI every case over `HttpAsmHandler` must
pass.

**`HttpClient` and servers that ask who is there:** `tests/interop/credentials/run.sh` makes a Kerberos realm of its own with MIT's KDC and starts Apache, which asks
by Kerberos, by NTLM (gss-ntlmssp's), Digest and Basic, lighttpd with Digest by MD5 and SHA-256, and nginx with Basic. `HttpClient` goes to each of them over
`HttpAsmHandler`, with either of its engines, and over .NET's own handler. The cases: a user let in by a password and by the ticket they have already, in the clear and
over TLS, the tokens bound to the server's certificate; a user whom the realm does not know; sixty requests at once on eight connections; contents that the server
hashes; over HTTP/2 a server that asks by Kerberos alone, which is asked again over HTTP/1.1; and somebody in between who breaks the server's own proof, after which nothing
more goes over that connection. 19 cases with GSS-API's NTLM, and the five that need no Kerberos once more with .NET's own. In CI every case must pass, and a missing server fails the run.

**`HttpClient` and the machine's roots:** `tests/interop/roots/run.sh` lays a copy of `/etc/ssl/certs` over the machine's, in a mount namespace of its own, with one
root added to the bundle and another beside it as a file of its own. `HttpClient` asks servers under these and under two more roots, over `HttpAsmHandler` with either of its
engines and over .NET's own handler, for nine settings of `SSL_CERT_FILE` and `SSL_CERT_DIR`, each in a process of its own. Both handlers have to trust the same roots. In CI
every case must pass.

**gRPC over the `HttpClient` handler** (and [grpc-dotnet's own tests](dotnet-tests.md#grpcs-own-tests) over it): grpc-dotnet's own client runs on `HttpAsmHandler` against grpc-dotnet's own server on Kestrel, over HTTP/2 in
the clear and over TLS, and over HTTP/3 with msquic. The cases: calls of every kind with metadata both ways, a message of 4 MiB there and back, a
thousand messages from either side, both sides talking at once, calls that fail at once and later, a deadline, a cancel in the middle, 200 calls at once.
Each runs over .NET's handler as well and is held to the same. Beside them run the tests of an answer's trailer fields, of contents that go on while
their answer comes, and of error codes, over HTTP/3 with msquic too.

**Post-handshake authentication over HTTP/2:** OpenSSL's `s_server`, the system's 3.0 and 3.5.9, asks for a client
certificate after the handshake, once after choosing `h2` and once after `http/1.1`. Our client refuses the request
after `h2`, as RFC 9113 9.2.3 requires, and answers it after `http/1.1`.

## QUIC and HTTP/3

| Program | HttpAsm's side | The peer |
|---|---|---|
| `tests/interop/quictls.c` | TLS 1.3's QUIC mode, both roles | OpenSSL 3.5's interface for third-party QUIC stacks |
| `tests/interop/quicossl.c` | The QUIC connection, both roles: handshake, Retry, Version Negotiation, streams and flow control (3 MiB echoed past both sides' windows), key updates, migration | OpenSSL 3.5's own QUIC client and server, in one process |
| `tests/interop/hqossl.c` | The server's QUIC datapath and hq-interop, over real UDP | OpenSSL 3.5.9's QUIC client |
| `tests/interop/h3ossl.c` | The server's HTTP/3 and QPACK | nghttp3 1.19.0 over OpenSSL 3.5.9's QUIC client |
| `tests/interop/h3get.c` | The HTTP/3 client: one request, many at once, sessions and 0-RTT | OpenSSL 3.5.9's demo HTTP/3 server (nghttp3), and aioquic 1.7.2's HTTP/3 server (`h3serve.py`) |
| `tests/interop/upget.c` | The upstream client's HTTP/3: whole and streamed content, sessions resumed, early data, QUIC version 2, the race against TCP | The same two servers |
| `tests/interop/h3push.py` | The server's HTTP/3 push | aioquic 1.7.2's client (its last release that takes pushes) |

**What the server saw** decides the upstream client's cases of resumption and early data: `h3serve.py` answers `/handshake` with
whether that connection resumed a session, whether it accepted early data, and whether this very request was read
before its handshake completed. So a connection that resumes sends its GET in early data where that was asked for and
after the handshake where it was not, a POST goes early never, and a server of QUIC version 2 alone, met in version 1,
is given no session of another version's.

**.NET's own HTTP/3, both ways:** `HttpClient` over .NET's `SocketsHttpHandler` against `httpasm-serve`, and ASP.NET Core's
Kestrel against the upstream client (`tests/interop/dotnet_h3.cs`). Both speak QUIC through msquic, Microsoft's
implementation, from its own package. 12 cases: small answers and megabytes either way, many at once, content echoed, and
each way again through a relay that loses every fiftieth datagram (`tests/interop/lossy.py`).

**An ASP.NET Core application on HttpAsm's server and on Kestrel, over HTTP/3** (`kestrel_h3`): five classes of the suite say an application's lines to
both servers and send both the same clients, over HTTP/3 and over TCP. Whom they serve, by which certificate, what the application reads of each request, what its client
gets, who is refused and what the servers log has to be the same, or is written down as something else. They run here because Kestrel's HTTP/3 stands on msquic, which the suite's own runs do not have.

> [!NOTE]
> The cases of `dotnet_h3` came of a defect they hold now. msquic sends new data before what it lost, and until 2026-12-23 the server held
> 32 KiB of what arrives past a loss and dropped the rest. So the first lost packet of a fast upload could stop .NET's
> client for good. The server holds what its flow control lets come now. See
> [Streams](../architecture/quic/streams.md), "Reading".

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

Run on 2026-12-11 against the 16 clients of the pinned list, every case and both measurements each, on the
library with the fix the client's run found (below). A case a client does not take is its "unsupported", and
Chrome takes only the HTTP/3 case.

| Case | Passed | Failed | The client does not take it |
|---|---:|---:|---:|
| handshake, transfer, long round trip, multiplexing, blackhole, amplification limit, transfer loss and corruption, IPv6 | 15 each | 0 | 1 |
| ChaCha20, key update | 11 each | 0 | 5 |
| Retry, resumption | 13 each | 0 | 3 |
| 0-RTT | 12 | 1 | 3 |
| HTTP/3 | 14 | 0 | 2 |
| ECN | 7 | 0 | 9 |
| handshake loss, handshake corruption | 13 each | 1 each | 2 |
| version 2 | 8 | 1 | 7 |
| address rebinding | 14 | 1 | 1 |
| port rebinding | 13 | 2 | 1 |
| connection migration | 0 | 0 | 16 |

The goodput measurement passed against the 15 clients that take it: 9.2 to 9.4 Mbit/s over the 10 Mbit/s link.
Beside a competing TCP flow it passed against 13 of them, at 3.0 to 6.8 Mbit/s.

- **Connection migration** is declined by our server: it listens on one port, so it has no preferred
  address to offer.
- **Four failures are the clients' own.** mvfst's client keeps one connection where the handshake loss
  and corruption cases expect 50, and writes no key log under 0-RTT. It fails the same three cases against
  quic-go's server. quinn's client offers no version 2 (RFC 9368's version information), so no server can
  move it to version 2.
- **A rebinding inside the handshake** failed both of aioquic's rebinding cases. aioquic's client starts
  about a second into the run, just when the simulator's first rebinding comes. In the address case the
  client's address changed after its ClientHello, so its Finished came from the new address. In the port
  case it changed before the server's answer arrived, so the client sent its ClientHello again from the new
  port. Until the handshake is confirmed, our server takes nothing from a new address: QUIC relies on a
  stable address for the whole handshake (RFC 9000 9), and msquic's and ngtcp2's servers do the same. So
  neither handshake could complete. In the port case, a ClientHello 51 seconds in, after the first connection
  had timed out, began a new one, too late for the case's 60 seconds. Run twice more, both cases failed again
  against our server. As controls, aioquic's client failed three of the same four runs against ngtcp2's server,
  its handshake stalled the same way, and all four against msquic's, where the runner counted two handshakes.
- **A lost challenge** failed neqo's port rebinding. When the client's address changes after the handshake,
  our server sends a PATH_CHALLENGE on the new path in its first packet there, and validates the old path as
  RFC 9000 9.3.3 requires. While slow start fills the simulator's 25-packet queue, that first challenge is
  sometimes dropped. The server sends another a second later, with new data (RFC 9000 13.3), and the client
  answers it, but the runner judges only the first. The same clients pass on another run.
- **Cross traffic against xquic and msquic** outlasted the clients' own time limits. The case downloads 25
  MiB while a TCP flow shares the link. xquic's client stops after 30 seconds, which would need 7 Mbit/s,
  and msquic's after 50, which would need 4.2. Our server gave them 2.9 and 3.8 Mbit/s. As controls, xquic's client
  failed the case against quic-go's and ngtcp2's servers too, at 3.2 and 4.5 Mbit/s. msquic's client passed twice
  against quic-go's server, at 4.5 and 4.3 Mbit/s, and failed the third run there; against ngtcp2's it passed all
  five runs, at 5.4 Mbit/s.

> [!NOTE]
> The runner found a defect in the server's first run: under a hybrid key share, a Handshake packet was
> sent behind part of the ServerHello, which no one can open before the whole ServerHello arrives. quic-go's,
> neqo's and rama's resumption cases failed on it, and so did three clients' multiplexing cases. See
> [The handshake](../architecture/quic/handshake.md), "Flights in datagrams".

### Our client against the runner's servers

Run on 2026-12-11 against the 17 servers of the pinned list, every case each, with the client's fix below. A case a
server does not take is its "unsupported".

| Case | Passed | Failed | The server does not take it |
|---|---:|---:|---:|
| handshake, long round trip, multiplexing, blackhole, key update, transfer loss and corruption, IPv6 | 17 each | 0 | 0 |
| transfer | 16 | 1 | 0 |
| resumption | 16 | 0 | 1 |
| ChaCha20, Retry, HTTP/3 | 15 each | 0 | 2 |
| amplification limit | 15 | 2 | 0 |
| port rebinding | 14 | 3 | 0 |
| address rebinding | 13 | 4 | 0 |
| 0-RTT | 12 | 3 | 2 |
| handshake loss, handshake corruption | 11 each | 5 each | 1 |
| ECN | 7 | 0 | 10 |
| version 2 | 5 | 4 | 8 |
| connection migration | 0 | 6 | 11 |

The runner's two measurements passed against every server: the goodput of a download over its 10 Mbit/s link, 8.7 to
9.6 Mbit/s, and the same beside a competing TCP flow, 3.1 to 8.6 Mbit/s.

- **Connection migration** is not built in the client: its socket is connected to the server's address, so the
  kernel drops what any other address sends, and it cannot follow a server's preferred address. The runner gives the
  client its transfer case and expects it to move, so the case fails against every server that offers an address.
- **Handshake loss and corruption** drop or corrupt 30% of the datagrams, in bursts, over 50 handshakes of 10 seconds
  each. The client's ClientHello takes two datagrams, its hybrid post-quantum key share (X25519MLKEM768) being 1,216
  octets, so both must arrive, and its probe timeout doubles from a second (RFC 9002 6.2.1: a client keeps its backoff
  until the server has validated its address). Against quiche, kwik and neqo, one or two handshakes of the 50 ran out
  of their 10 seconds. Against msquic, 19 and 15 did, msquic's own doing: when the hello's first datagram arrives
  alone, msquic acknowledges it under a Source Connection ID it later changes, and RFC 9000 7.2 makes the client
  discard every packet under the new one, so that handshake never completes. Against lsquic, 17 and 12 did: in the
  first run's capture, no datagram of lsquic's reached the client in 16 of its failed connections, though each sent its
  hello four times. In that first run, quic-go counted one handshake twice: it forgets a handshake that hears nothing
  for 5 seconds, and the client's backoff had passed that.
- **0-RTT** allows the client 1-RTT data of half its requests' size, across both of the case's connections. Two
  things of ours spend it. The first flight's congestion window, 12,000 octets, holds the two-datagram ClientHello and 8
  datagrams of 0-RTT, so where the handshake completes before the window frees, the last of the 40 requests go in
  1-RTT (7 against haproxy). And the client sends DPLPMTUD probes, 1,472 octets each, in its first idle moments on each
  connection. Against haproxy, msquic and rama the total passes the allowance; quic-go's and ngtcp2's clients stay
  within it.
- **Version 2:** the client starts in version 1 and offers version 2 (RFC 9368), preferring version 1. aioquic,
  picoquic, haproxy and kwik follow the client's preference and stay in version 1. ngtcp2's client, set to prefer
  version 2 in this case, passes. A setting for ours to do the same was offered and not taken: version 1 stays
  preferred (see [Decisions](../architecture/decisions.md)).
- **The amplification limit:** mvfst's server sends past it, and quic-go's and ngtcp2's clients fail the same. Against
  msquic, its Source Connection ID changes as under handshake loss.
- **Port and address rebinding** fail against nginx, haproxy and go-x-net, as quic-go's and ngtcp2's clients do.
  Against mvfst, address rebinding failed on the runner's check of the server: mvfst's first packet on the new path
  carried no PATH_CHALLENGE. It passed on another run.
- **mvfst's transfer:** mvfst's interop server is proxygen's HQ sample, whose transactions time out after 5 seconds
  without progress. The case downloads files of 2, 3 and 5 MiB at once, and our client gives each stream a 4 MiB
  window, raised once half of it is read. So the 5 MiB answer filled its window at once, and its last megabyte waited
  for our credit. At a third of the 10 Mbit/s link, reading the first 2 MiB took about 5 seconds, and the transaction
  timed out first: mvfst reset the stream 5.0 seconds after the request, with nothing of ours on that stream before
  it. quic-go's client raises its 512 KiB windows three times a second, and ngtcp2's 16 MiB window holds the whole
  file; both pass.

> [!NOTE]
> The runner found a defect in the client's first run: a download stalled for good against the eleven servers that
> never acknowledge a packet of acknowledgments alone, quic-go and ngtcp2 among them. Such packets filled every record
> the client keeps of its sent packets, and with no record free it could not send the stream credit the server waited
> for. See [Loss recovery](../architecture/quic/loss-recovery.md), "Acknowledging".

### The upstream client against the runner's servers

`HttpAsmHandler`'s HTTP/3 is the upstream client's, which speaks no HTTP/0.9, and the runner asks for that in every case but one. So
`tests/interop/qns/http3_cases.py` gives 17 cases an HTTP/3 form: the runner's networks, files and judgement of the capture, the server told
to serve HTTP/3, or its own Retry or version 2 where the case is about those. 0-RTT is asked for twice, because some servers allow it only when
told so, and some speak no HTTP/3 then. The other four - the handshake alone, ChaCha20, the key update, connection migration - are the C client's
above, over the same QUIC connection.

Run on 2026-12-23 against the 17 servers of the pinned list. go-x-net and msquic have no HTTP/3 there; the table is the other 15.

| Case | Passed | Failed | The server does not take it |
|---|---:|---:|---:|
| HTTP/3 (the runner's own), transfer, long round trip, multiplexing, blackhole, transfer loss and corruption, IPv6 | 15 each | 0 | 0 |
| resumption | 14 | 0 | 1 |
| port rebinding | 13 | 2 | 0 |
| amplification limit, handshake loss, handshake corruption, address rebinding | 12 each | 3 each | 0 |
| 0-RTT, the server told to serve HTTP/3 | 10 | 1 | 4 |
| ECN | 8 | 0 | 7 |
| 0-RTT, the server told 0-RTT | 7 | 1 | 7 |
| Retry | 6 | 2 | 7 |
| version 2 | 0 | 3 | 12 |

- **Handshake loss and corruption:** one handshake of 50 ran out of its 10 seconds against kwik (in both cases), quiche and picoquic, which is
  what a hello of two datagrams costs under such loss (see above); against lsquic 18 and 7 did, where the C client lost 17 and 12.
- **The amplification limit:** the client's second datagram carries the connection ID that xquic or picoquic chose, 12 and 8 octets, and a server may
  take that for a validated address (RFC 9000 8.1). Both then send past three times what came; the runner counts octets alone. mvfst
  passes the limit by itself, before it hears from the client again.
- **Rebinding** fails against nginx and haproxy, and mvfst's first packet on the new address's path carried no PATH_CHALLENGE, all as with the C client.
- **0-RTT against kwik:** kwik accepts the early data, then closes the connection with H3_CLOSED_CRITICAL_STREAM, though the client's control
  stream stands open.
- **lsquic told anything but HTTP/3's own case** (Retry, 0-RTT, version 2) ends every HTTP/3 request's stream without an answer; s2n-quic told
  Retry refuses the handshake (handshake_failure).
- **Version 2:** haproxy and picoquic follow the client's preference and stay in version 1. The other 12 do not take the case, or speak no
  HTTP/3 in it.

### The key share, measured

The client's default key shares, X25519MLKEM768 beside X25519, make a ClientHello of two datagrams. The runner
judges what HttpAsm ships, so the image keeps them, and an image whose client offers X25519 alone, a ClientHello of
one datagram, was measured beside it (see [Decisions](../architecture/decisions.md)). On 2026-12-11 each image in
turn ran the handshake loss and corruption cases against the five servers our client had failed them against, and
the 0-RTT case against its three. Handshakes that ran out of their 10 seconds, of 50 in each case:

| Server | Loss: X25519 alone | Loss: hybrid | Corruption: X25519 alone | Corruption: hybrid |
|---|---:|---:|---:|---:|
| quiche | 1 | 0 | 0 | 0 |
| lsquic | 0 | 17 | 1 | 14 |
| kwik | 1 | 5 | 0 | 3 |
| msquic | 4 | 22 | 4 | 21 |
| neqo | 0 | 0 | 0 | 0 |

- **Under loss,** X25519 alone left 11 of the 500 handshakes timed out, and the hybrid 82. A case passes only when
  all 50 succeed, so the cases passed went from 4 of the 10 to 5.
- **msquic's eight under X25519 alone** had the hybrid's cause: msquic acknowledged an Initial under the
  connection ID the client first chose, then answered under its own. Each time, the first datagram of the client's
  to reach msquic was a probe's PING: after a lost one-datagram hello, the client's probe was two datagrams, the
  hello again and a PING, and the PING arrived alone. Since 2026-12-12 both datagrams carry the hello (see
  [Decisions](../architecture/decisions.md)).

**The hello in both probes, measured** (2026-12-12): the X25519-alone image built from the library with the change
and from the one before it, in turn, twice, each time the same two cases against the same five servers. Handshakes
that ran out of their 10 seconds, loss and corruption together, of 100 a server:

| Server | With the change: run 1 | Run 2 | Before it: run 1 | Run 2 |
|---|---:|---:|---:|---:|
| quiche | 2 | 1 | 3 | 1 |
| lsquic | 0 | 0 | 2 | 2 |
| kwik | 0 | 0 | 2 | 1 |
| msquic | 0 | 0 | 6 | 5 |
| neqo | 0 | 0 | 0 | 0 |
| **All, of 500** | **2** | **1** | **13** | **9** |

- **msquic's timeouts are gone,** and lsquic's and kwik's with them: with either datagram of a probe bringing the
  hello, fewer handshakes wait out the doubled timeouts. The cases passed went from 4 of the 10 in both runs to 8
  and 9.
- **quiche's few came with both libraries,** so they are not this change's.
- **0-RTT:** of the 5,000 octets the runner allows in 1-RTT, the client sent 4,874 against haproxy, 3,016 against
  msquic and 5,675 against rama with X25519 alone, and 5,904, 5,688 and 5,699 with the hybrid. So X25519 alone
  passed against haproxy and msquic, and neither image passed against rama.

## Browsers and curl over HTTP/3

`tests/interop/run.sh` also runs the server's HTTP/3 against the clients people use. Each verifies the
server's certificate chain as it would any site's:

| Client | Its QUIC and HTTP/3 | How it reaches HTTP/3 |
|---|---|---|
| Chromium, through Playwright | Its own network stack's (Google's QUICHE), on BoringSSL | QUIC from its first request to the server's origin |
| Firefox, through Playwright | neqo, on NSS | The first page loads over HTTP/2, and its `Alt-Svc` header leads to HTTP/3 |
| curl 8.23.0 | ngtcp2 1.26.0 and nghttp3 1.19.0, on OpenSSL 3.5.9 | HTTP/3 alone, and from an HTTP/1.1 answer's `Alt-Svc` |

- **The browsers** each load the page, download a megabyte, POST 300 KB and get it back, and make 200
  requests at once, past the 128 streams the server allows at a time. Each exchange is checked from both
  ends: the server's page says the request came over HTTP/3, and the browser's own timing says `h3`.
- **curl** downloads 16 MiB, POSTs 5 MB, and makes 200 requests on one connection, past the server's
  first credit of 128 streams. It resumes a saved session and sends its request in 0-RTT. Offered a ticket
  that was already spent, the server refuses it, since its tickets are single-use: the handshake is full
  and the request is answered all the same.
- **curl's TLS choices:** every suite, and 13 groups. Among them are the three post-quantum hybrids and
  FFDHE up to 8,192 bits, whose key shares make ClientHellos of two packets. The server's ECDSA, RSA and
  Ed25519 chains each sign with their own scheme.

**Why the browsers trust the test CA:** neither browser's QUIC skips a certificate check that a test asks
it to skip. Chromium closes the handshake itself and Firefox drops the session. So each browser gets an
NSS database that trusts the test CA, and checks the chain in full. Three more of their rules shape the
cases:

- Chromium sent its QUIC for `localhost` to `::1` alone, where the test server does not listen, so its
  cases name `127.0.0.1`.
- Chromium takes HTTP/3 from an `Alt-Svc` header only for a chain under a root it ships, so its cases
  force QUIC for the server's origin.
- Firefox turns HTTP/3 off once any root has been added to its store, as the test CA is, unless a
  preference allows it.

**curl's build:** neither Ubuntu 24.04's curl nor CI's speaks HTTP/3, so `tests/interop/curl/build.sh`
builds one from pinned releases.

## Other people's servers

Every server above was set up by somebody who tests HttpAsm. `tests/interop/sites.cs` asks 216 addresses on the Internet that nobody here had a hand in: pages that many people open, content networks, documentation sites, servers kept for tests of redirects,
cookies, credentials and codings, and certificates of every authority. The whole `HttpClient` handler takes part, as a program has it. Each address is fetched seven ways: by .NET's `SocketsHttpHandler` and by `HttpAsmHandler`
over HTTP/1.1, over HTTP/2 and over HTTP/3, the last two "or lower", and over HTTP/1.1 by its blocking engine too. What a program sees has to be what it sees over .NET's: the status, where the redirects led, the type and the
charset, how the text begins, and of a content that never changes every octet. Where two answers differ both are asked again, for a page may be another one each time.

**2026-12-26,** from one of GitHub's machines:

- **No difference stayed.** Ten came and went, from servers that were down or slow in those minutes, and one server gives each new visitor one of two pages by lot.
- **Four servers are refused, as they should be.** All are badssl.com's: their TLS 1.2 lacks the extended master secret, and without it a client should give the handshake up unless it wants old servers too (RFC 7627 5.2). .NET's handler takes them.
- **HTTP/3 carried 65 of 195 answers,** and 3 of 200 over .NET's handler, which asks for it only once a server has said that it speaks it. `HttpAsmHandler` tries it beside TCP from the first request on.
- **How long a page takes is the network's part:** .NET's time over HttpAsm's, the geometric mean, was 1.00 over HTTP/1.1 and HTTP/3 and 0.98 over HTTP/2.

It needs the Internet, and its verdict is other people's to change. So it is run by hand when much of the handler changed, and no gate depends on it.
