# Glossary

**0-RTT** - data a client sends in its first flight, before the handshake completes, under a resumed session's keys.
Replayable: an attacker may deliver it again.

**ALPN** - Application-Layer Protocol Negotiation (RFC 7301): how a TLS handshake chooses the protocol, `h2`,
`http/1.1` or `h3`.

**Alt-Svc** - the field (RFC 7838) by which a server tells a client that the origin is served by another protocol or
port too: HTTP/3, here.

**Anchor** - a trust anchor: a certificate a trust store holds, at the top of every valid path.

**Backend** - how a worker waits and does its I/O: epoll, or io_uring.

**Challenge** - what a 401 or a 407 asks a client for: a scheme, `Basic` or `Negotiate` say, and its parameters (RFC 9110 11.3).

**Constant time** - code with no branch, memory address or loop count that depends on a secret value, so its timing
and cache traces say nothing of the secret.

**Content coding** - how a content was compressed for its way, and `Content-Encoding` says so: gzip, deflate, br, zstd.

**Declassify** - marking a value derived from a secret as public at a point where its publication is by design: a
tag's verdict, a decrypted length.

**Deferred exchange** - a request its handler chose to answer later, from any thread.

**DPLPMTUD** - Datagram Packetization Layer Path MTU Discovery (RFC 8899): QUIC raising its datagram size by probing
the path.

**ECH** - Encrypted Client Hello (RFC 9849): the ClientHello's sensitive parts encrypted to a key the server published.

**Exchange** - one request and its answer, `httpasm_exchange`.

**Flagship goal** - HTTP/3's server CPU per octet at or below HTTP/2 over TLS's.

**GRO, GSO** - Generic Receive and Segmentation Offload: the kernel handing a train of one flow's datagrams to one
call, and cutting one call's train into datagrams.

**h2c** - HTTP/2 in the clear; HttpAsm speaks it with prior knowledge.

**Handler** - the program's function a worker calls for each request.

**HPACK, QPACK** - HTTP/2's and HTTP/3's field compression.

**Hybrid** - a key exchange of a classical group and ML-KEM together, secret unless both break.

**Interim answer** - an answer with a status of 1xx, which another one follows: 100 (Continue), 103 (Early Hints).

**Known field** - one of the 77 field names with an id, so code compares numbers, not strings.

**Length-oblivious open** - opening a QUIC packet with nothing timed by its packet number's length, the tag checked
before anything is decrypted (RFC 9001 9.5).

**Member** - one server that an upstream sends requests to, by its address and by what it speaks.

**Milestone** - a step of HttpAsm's development: 1, HTTP/1.1 and HTTP/2; 2, cryptography and TLS 1.3; 3, TLS 1.2 and
certificates; 4, QUIC, HTTP/3, QPACK and push; 5, the .NET interfaces, under way.

**Origin** - a scheme, a host and a port together, `https://www.example.org:443` (RFC 9110 4.3.1): one server, as far as a client may
trust what it was told there.

**Pinned connection** - a connection that is kept for one caller's next request, and for nobody else's: NTLM and Negotiate need it.

**Prior knowledge** - speaking HTTP/2 or HTTP/3 to a server at once, because the program says that the server does.

**Protection space** - the part of an origin that one user name and password are for (RFC 9110 11.5).

**Public suffix** - a domain under which everybody can register names, `com` or `co.uk`: no cookie may be for all of it.

**Registry** - the table of every requirement (MUST, SHOULD, MAY) of the documents HttpAsm implements, each row proven
by a test or deferred with a reason.

**Ring** - a worker's queue of requests for one thread of the program's to take in batches.

**Sans-I/O** - code that does no I/O itself: bytes in, bytes and events out, the caller owning sockets and clocks.

**SCT** - Signed Certificate Timestamp: a Certificate Transparency log's promise to include a certificate.

**SNI** - Server Name Indication (RFC 6066): the name a client asks for in its ClientHello.

**Steering** - the classic BPF program that sends each QUIC datagram to the worker its connection ID names.

**Tier** - a version of a routine for a CPU level or instruction group: v1 to v4, AES-NI, VAES, the SHA extensions.

**Trailer fields** - fields that a message has behind its content, for what is known only then: a checksum, how a gRPC call ended.

**Tunnel** - a connection through a proxy that carries whatever client and server say to each other, unread: by CONNECT or by SOCKS.

**Turn** - one pass of a worker's loop: wait, events, QUIC's input, ring delivery, answers posted from other threads,
QUIC's output, deadlines.

**Upstream** - the servers that HttpAsm's asynchronous client sends one kind of request to, and its connections to them.

**Worker** - a thread with a loop of its own, one per CPU, owning its sockets, connections and timers: a server's, or those that carry
an `HttpClient`'s requests.
