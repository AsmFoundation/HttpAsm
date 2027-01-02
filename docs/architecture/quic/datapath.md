# The datapath

The server's QUIC runs on the kernel's UDP, batched. Each worker has a UDP socket per address family beside its
TCP listener, on the same port, in the port's SO_REUSEPORT group.

## The sockets

| Option | Why |
|---|---|
| SO_REUSEPORT, with the steering program | every worker's socket in the port's group; datagrams reach the worker that owns their connection |
| IPV6_V6ONLY | as the TCP listeners: IPv4 never reaches the IPv6 socket as a mapped address |
| UDP_GRO | one flow's datagrams come as one message, their size in a control message |
| SO_RCVBUF, 4 MiB | what comes while the worker is busy or off its CPU waits there; what finds no room is lost, and its sender takes that for congestion. The kernel grants `net.core.rmem_max` at most; a larger `net.core.rmem_default` stays |
| IP_RECVTOS / IPV6_RECVTCLASS | each datagram's ECN mark (RFC 9000 13.4) |
| IP_PKTINFO / IPV6_RECVPKTINFO | the local address a datagram came to, so a wildcard socket answers from the address the client used |
| IP_MTU_DISCOVER = PROBE | the don't-fragment bit set and the kernel's path-MTU cache not consulted: the transport's DPLPMTUD sizes datagrams |

## Receiving and sending

- **Receiving:** `recvmmsg` takes up to 32 messages at a time, each a GRO batch of up to 64 KiB, and every
  datagram goes to its connection with its path and ECN mark. A socket's readiness takes at most 8 such calls
  before the turn goes on, so a flood on one family cannot starve the other or the TCP side.
- **Sending:** each burst a connection writes - equal-sized datagrams on one path - goes straight into the
  worker's send area and becomes one message with a UDP_SEGMENT control message (GSO: the kernel cuts the
  train), its ECN mark and its source address. Up to 16 connections' bursts leave in one `sendmmsg`.
- **What a full socket buffer refuses is dropped,** as a network drops what its queue cannot hold: the
  connection's recovery sends it again, and the pacer keeps bursts to what the path carries.
- **What a kernel will not cut goes one datagram at a time.** A route that cannot take UDP_SEGMENT (no checksum
  offload) refuses every train, and so does a kernel without that option, such as gVisor's: the refused train
  goes out datagram by datagram, and GSO is off for the rest of the start. Linux may also refuse a single train,
  because the link got smaller or an address has gone. Then that one alone is cut. The error is the same for the
  last two, so the kernel is asked whether it knows the option. The client's workers keep the same rules.

## Steering datagrams to their worker

Without help the kernel picks a socket in the group by a hash of the 4-tuple. That is right for a client's first
datagrams - its Initial, retransmissions and 0-RTT share a 4-tuple and reach one worker - and wrong after a
client migrates or its NAT rebinds. So the server's connection IDs name their worker, and a **classic BPF
program** of 11 instructions, attached to the group, maps each datagram back:

```nasm
    ldb  [0]               ; the first octet
    jset #0x80, 4, 2       ; the header form: long (to 4), short (to 2)
    ld   [1]               ; a short header: our ID starts at octet 1 (its length is ours, 8)
    ja   7
    ldb  [5]               ; a long header: the Destination ID's length
    jeq  #8, 6, 10         ; only an 8-octet ID can be ours
    ld   [6]               ; its first four octets
    mul  #M                ; this start's secret odd multiplier
    rsh  #S                ; S = 32 - b: b bits name the workers
    ret  a                 ; an index past the group: the kernel's hash
    ret  #0xffffffff       ; any other length: the kernel's hash
```

Classic BPF needs no privilege (an eBPF program, which could decrypt QUIC-LB's encrypted IDs, needs
CAP_BPF). It hides the worker behind M, which an observer never sees and which changes at every start, so a
connection's IDs stay unlinkable (RFC 9000 9.5).

**Strays:** a datagram that still reaches another worker - coalesced by GRO with another connection's, or a
group a restart reordered - is handed to its owner through a lock-free stack per worker (1,024 at once at most),
and the owner is woken as answers wake it. gVisor's kernel takes the program and does not run it: its hash
decides there, and whatever comes to the wrong worker is such a stray.

## Routing within a worker

Each worker keeps an ID table of every ID of every connection it holds: the handshake's, each one issued, and
the client's original Destination ID until the handshake completes. The table is keyed by SipHash-1-3 under a
key drawn at each start - a client chooses its original ID, and an unkeyed hash would let it pile them on one
slot - with linear probing and no tombstones. It is as large as what is in it asks for: 64 slots before the first
client, twice as many whenever more than half would be taken, half as many once less than a sixteenth is. So
`quic_connections` is a limit, and no memory is set aside for those who are not there. Where there is none for a
larger table, the one that is there fills to three quarters, and who comes then is refused, as past the cap. (In
0.1.0-prerelease1 it is made at the start, for twice the IDs that the connection cap can hold:
[Memory and threads](../memory-and-threads.md#a-servers-buffers).)

A datagram for no connection:

- **a client's Initial** (1,200 octets at least) starts one - or gets a Retry first when the server asks every
  client for one, or once the worker is half full: the handshakes in progress hold half of the places that its
  established connections leave, or as many as the caller set. That is one comparison, for with C places and c
  connections, h of them in their handshakes, it is where h reaches C - c. Who brings a token that holds, a Retry's or
  one of an earlier connection from the same address, is not asked; any other token counts as none (in
  0.1.0-prerelease1 it went past the Retry). Past the worker's connection cap, while it
  stops, or with no memory for one, it gets CONNECTION_REFUSED in an Initial (RFC 9000 5.2.2). So does the rest
  of that client's hello for half a second, though there be room again by then: a hello with a post-quantum key
  share takes two datagrams, and the second alone would open a connection for a client that is gone;
- **a long header of an unaccepted version** gets a Version Negotiation, from a datagram of 1,200 octets or
  more;
- **a short header whose ID could be ours** gets a stateless reset, smaller than what it answers.

Version Negotiations, refusals and resets come from a bucket of 64, refilled at 1,000 a second: a flood of
spoofed datagrams gets no more answers than that, so the server is no amplifier. A Retry is smaller than the Initial
that asked for it and needs no bucket.

## The flagship goal

HTTP/3 at or below HTTP/2 over TLS's server CPU per octet. A 2024 study ("QUIC is not Quick Enough over Fast
Internet", WWW '24) found HTTP/3 up to 45.2% below HTTP/2's throughput on fast links. On loopback with 1 MiB
answers (2026-12-10), HttpAsm's HTTP/3 cost 1.70 to 2.06 times HTTP/2's server CPU per octet, from 3.72 to
3.93 before milestone 4's step 10 (see [Benchmarks](../../benchmarks/quic.md)). The goal is not reached yet.

## AF_XDP

An opt-in datapath for a server (`httpasm_server_options.xdp_ifindex`): a network card's own receive and send
rings carry the server's QUIC datagrams, past the kernel's IP and UDP layers. The kernel's UDP sockets stay
beside it.

- **For zero-copy NICs only.** A start on a driver without AF_XDP zero-copy fails with `-EOPNOTSUPP`. Copy
  mode, the only mode veth and virtio-net have, is the tests' alone (`HTTPASM_SERVER_XDP_COPY`): measured
  before it was written, bare datagram sends cost 5.5 times the kernel UDP's CPU per octet, because GSO's
  trains are lost; the datapath as built, serving HTTP/3 in copy mode, cost 1.10 times the kernel path's
  server CPU per octet at 0.84 times its throughput (15 paired rounds in a VM: the QUIC stack's own work is
  most of an octet's cost either way). Its speed with zero-copy is unmeasured, since no machine here has
  such a card on a spare port, and nothing is claimed for it.
- **What it takes.** An XDP program the library writes (43 eBPF instructions) hands each frame for the server's
  UDP port and its own address (IPv4 without options and not a fragment, IPv6 with UDP next) to the AF_XDP
  socket of the queue it came on. Every other frame goes to the kernel, so a host that forwards traffic keeps
  routing others' datagrams, and create refuses AF_XDP for a server on `0.0.0.0` or `::`. Each frame is then
  read with every length, address and checksum checked, as the kernel's UDP would; a frame addressed to
  another station's MAC is dropped, as the kernel drops it.
- **Which worker owns a connection:** the one whose queue its first Initial came on. The card's hash keeps a
  flow on one queue, so the connection's datagrams come straight to its worker. Only a peer that moves (a NAT
  rebinding, a migration) is handed to the owner, copied.
- **Sending.** Each datagram is copied into a frame of the socket's own memory and its Ethernet, IP and UDP
  headers written (both checksums, the ECN mark, IPv6's flow label), addressed to the MAC the peer's frames
  came from. The kernel's UDP socket sends instead for a peer not seen yet, or for a datagram larger than a
  frame.
- **What it needs:** root, Linux 5.9 or later, the server's own addresses, and as many card queues as workers
  for every connection to use it (a worker past the queues serves through the kernel).
- **Counted** by `httpasm_server_xdp_stats`: frames received, handed to another worker and refused; datagrams
  sent; bursts left to the kernel; the sockets; whether every one is zero-copy.
