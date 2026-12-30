# QUIC: the connection

The QUIC connection (M4 step 4a-2): RFC 9000's transport over TLS 1.3's QUIC mode, sans-I/O as the TLS engine is - the caller reads datagrams and hands each to httpasm\_quic\_receive (opened in place), asks httpasm\_quic\_send for packets to send, and calls httpasm\_quic\_expire when httpasm\_quic\_deadline's time comes. Memory, randomness and time are the caller's: a connection's memory is sized by its configuration (config-\>memory) and never grows; times are microseconds on one monotonic clock. Versions 1 and 2 (RFC 9369) with compatible negotiation between them (RFC 9368), Retry, Version Negotiation, stateless resets, the greased QUIC bit (RFC 9287); (4b) streams with flow control and priorities (RFC 9000 2-4), DATAGRAM frames (RFC 9221); (4c) connection IDs, paths, migration and DPLPMTUD (RFC 9000 5.1, 8.2, 9, 14; RFC 8899); (4d) the idle timeout and key updates (RFC 9000 10.1, RFC 9001 6); (5a) loss recovery (RFC 9002 5-6): a packet is lost three numbers past the largest acknowledged or 9/8 of an RTT after it was sent, the probe timeout covers the rest - and what a lost packet carried is sent again frame by frame (RFC 9000 13.3), stream data before new data, a DATAGRAM never. (5b) Congestion control (RFC 9002 7): a controller chosen by config.cc ((5c) CUBIC - RFC 9438 -, (5e) the default: measured the best across a network simulator's grid of rates, round trips, losses, queues and competition; or NewReno) holds the octets in flight to its congestion window and (5e) to config.flight packets - only acknowledgments, PTO probes and a close go past it - and a pacer spreads them at 1.25 windows per smoothed RTT, in bursts no larger than the initial window (7.7), so a call may send less than is due and name the time the rest may go (httpasm\_quic\_deadline). Losses and the peer's ECN-CE counts start recovery periods that cut the window (NewReno halves it; CUBIC keeps 0.7 of it and climbs back along its cubic curve, Reno's pace at least); persistent congestion takes it to its minimum (7.6); acknowledgments grow it while the application keeps it full (7.8). (5c) The slow start that opens a connection, config.slow\_start: RFC 9002's (every octet acknowledged) or HyStart++ (RFC 9406: left early on a rise in the round trip, through a slower Conservative Slow Start that a falling one undoes). ECN (RFC 9000 13.4): each path's first ten packets go marked ECT(0) (burst.ecn), and marking goes on only once the peer's ACK\_ECN counts proved the path and the peer carry it; the marks that come are counted and reported. (5d) Careful Resume (RFC 9959), a server's with HTTPASM\_QUIC\_CF\_RESUME: while it sends, it observes what one round trip delivers to the client and the least round trip, and its NEW\_TOKEN tokens carry the observation (sealed, bound to the client's address, the server's own address inside) - a new token whenever the observation moves by a quarter. The client's next connection that brings such a token, within config.resume\_lifetime, from the same address to the same server address, and the first such one at a time (config.resume\_claims), starts at the initial window as any does; once that first flight is acknowledged without congestion and the round trip still matches, the first time congestion control (the window or the pacer) holds data back it jumps to half the observation (paced at the window per round trip), validates the jump by its acknowledgments, and retreats below half of what was delivered at the first sign of congestion. The client needs nothing: it keeps the newest token, as for address validation. Connection IDs (4c): ours are drawn from the random source - with config.steer, the first four octets name config.worker to a classic BPF program on the server's SO\_REUSEPORT group ((6a) httpasm\_quic\_steer\_program makes it; f = M' x ((worker \<\< S) \| random) mod 2^32; (f x M) mod 2^32 \>\> S = worker), each connection's IDs unrelated to an observer without M - and issued once the handshake gives 1-RTT keys, up to config.ids and the peer's active\_connection\_id\_limit. A server's driver routes by them: each comes as a NEW\_ID event before any frame gives it to the peer (sequence 0, the handshake's, is httpasm\_quic\_scid's; until CONNECTED the client also addresses its original Destination ID, which the driver routed the first datagram by), and goes as a RETIRED\_ID event when the peer retires it. The peer's IDs are held as RFC 9000 19.15 says, a new one per path (9.5). Paths (4c): each datagram names the path it came on (httpasm\_quic\_receive's path: the local address it arrived at - family 0 when unknown, which matches any - and the address it came from); each burst names the path it goes on. One path carries the connection at a time (no multipath); others are validated (PATH\_CHALLENGE / PATH\_RESPONSE) or answered alongside. A server follows a client that moves or whose NAT rebinds (MIGRATED with EF\_PEER), validating the new address, and goes back when it does not answer (EF\_REVERTED); it offers a preferred address of each family from config.params. A client probes and moves itself (httpasm\_quic\_probe, httpasm\_quic\_migrate) and, with HTTPASM\_QUIC\_CF\_PREFERRED, follows the server's preferred address. DPLPMTUD raises the active path's datagrams from 1,200 octets toward config.mtu's (httpasm\_quic\_max\_datagram) - its probes only in a call with nothing else to send - and (5e) a black hole brings them back: the second probe timeout in a row with the active path above 1,200 octets returns it to 1,200 and searches again below the size that vanished (RFC 8899 4.3). Streams (4b): what a stream writes stays in the caller's buffers - referenced, never copied - until an ACKED event says the peer has it; what comes is handed over inside the datagram as STREAM events, in order, a frame's new octets at a time (out-of-order data waits in the reassembly pool: config.reassembly's octets, then (C4g) memory of config.room's, as much as flow control let come; what finds no place has its packet dropped, unacknowledged, for the peer to send again: RFC 9000 2.2, 13.1). Flow control opens as the caller reports octets consumed (httpasm\_quic\_stream\_consumed), not as they arrive: a slow reader holds back its own stream. Footgun: a stream the caller never consumes to its end, or never finishes writing (FIN or a reset), keeps its slot - and a slot of the peer's streams is a stream the peer may not open. Footgun: without config.room, a peer that sends new data before what it lost (msquic, and so .NET, does) stops for good at the first loss that more than config.reassembly octets follow.

**In this section:** [`httpasm_quic_path`](#httpasm_quic_path) · [`httpasm_xdp_frame_view`](#httpasm_xdp_frame_view) · [`httpasm_xdp_frame_parse`](#httpasm_xdp_frame_parse) · [`httpasm_xdp_frame_build`](#httpasm_xdp_frame_build) · [`httpasm_xdp_program`](#httpasm_xdp_program) · [`httpasm_quic_room_fn`](#httpasm_quic_room_fn) · [`httpasm_quic_room`](#httpasm_quic_room) · [`httpasm_quic_config`](#httpasm_quic_config) · [`httpasm_quic_event`](#httpasm_quic_event) · [`httpasm_quic_burst`](#httpasm_quic_burst) · [`httpasm_quic_connection`](#httpasm_quic_connection) · [`httpasm_quic_config_init`](#httpasm_quic_config_init) · [`httpasm_quic_config_h3_client`](#httpasm_quic_config_h3_client) · [`httpasm_quic_connect`](#httpasm_quic_connect) · [`httpasm_quic_accept`](#httpasm_quic_accept) · [`httpasm_quic_receive`](#httpasm_quic_receive) · [`httpasm_quic_send`](#httpasm_quic_send) · [`httpasm_quic_deadline`](#httpasm_quic_deadline) · [`httpasm_quic_expire`](#httpasm_quic_expire) · [`httpasm_quic_close`](#httpasm_quic_close) · [`httpasm_quic_state`](#httpasm_quic_state) · [`httpasm_quic_scid`](#httpasm_quic_scid) · [`httpasm_quic_session_save`](#httpasm_quic_session_save) · [`httpasm_quic_send_retry`](#httpasm_quic_send_retry) · [`httpasm_quic_send_refusal`](#httpasm_quic_send_refusal) · [`httpasm_quic_set_token`](#httpasm_quic_set_token) · [`httpasm_quic_stream_open`](#httpasm_quic_stream_open) · [`httpasm_quic_stream_write`](#httpasm_quic_stream_write) · [`httpasm_quic_streams_left`](#httpasm_quic_streams_left) · [`httpasm_quic_stream_detach`](#httpasm_quic_stream_detach) · [`httpasm_quic_stream_consumed`](#httpasm_quic_stream_consumed) · [`httpasm_quic_stream_reset`](#httpasm_quic_stream_reset) · [`httpasm_quic_stream_stop`](#httpasm_quic_stream_stop) · [`httpasm_quic_stream_priority`](#httpasm_quic_stream_priority) · [`httpasm_quic_datagram_send`](#httpasm_quic_datagram_send) · [`httpasm_quic_probe`](#httpasm_quic_probe) · [`httpasm_quic_migrate`](#httpasm_quic_migrate) · [`httpasm_quic_max_datagram`](#httpasm_quic_max_datagram) · [`httpasm_quic_idle_timeout`](#httpasm_quic_idle_timeout) · [`httpasm_quic_update_keys`](#httpasm_quic_update_keys) · [`httpasm_quic_ping`](#httpasm_quic_ping) · [`httpasm_quic_wipe`](#httpasm_quic_wipe)

> [!NOTE]
> The declarations and their comments below are `httpasm.h`'s own. A label such as `(M4 step 6a)` names the
> development step that added what follows it.

```c
#define HTTPASM_QUIC_CF_SERVER       0x0001  /* config.flags: the server's role */
#define HTTPASM_QUIC_CF_GREASE_BIT   0x0002  /* advertise grease_quic_bit (RFC 9287): take the
                                              * peer's packets with the QUIC bit 0. Whatever this
                                              * flag, our own bit is greased once the peer
                                              * advertised it (3.1's SHOULD; since M4 step 12a) */
#define HTTPASM_QUIC_CF_PREFERRED    0x0004  /* (4c) a client's: once the handshake is confirmed,
                                              * validate the server's preferred_address of the
                                              * active path's family and move there when it
                                              * answers (RFC 9000 9.6); the burst's path then
                                              * names that address, from the same local one */
#define HTTPASM_QUIC_CF_RESUME       0x0008  /* (5d) a server's Careful Resume (RFC 9959; see above):
                                              * needs token_key and resume_claims */
#define HTTPASM_QUIC_CF_RETRY        0x0010  /* (2026-12-30) a server's: a connection only for a client whose
                                              * address a token of ours has proven. httpasm_quic_accept
                                              * answers -3 to every other one's first datagram, for
                                              * httpasm_quic_send_retry to answer. Footgun: a loop that
                                              * asks by the look of the token field, without this flag,
                                              * is passed by any octet in it: accept serves a client
                                              * whose token does not hold, its address unproven. Two
                                              * configurations, one with the flag, ask some clients and
                                              * not others. Needs token_key. In a server's options
                                              * (httpasm_server_options.quic) it is
                                              * HTTPASM_SERVER_QUIC_RETRY */
#define HTTPASM_QUIC_CC_DEFAULT      0       /* (5b) config.cc: the default congestion controller -
                                              * (5e) CUBIC, measured the best across the network
                                              * simulator's grid of rates, round trips, losses,
                                              * queues and competition (config_init writes the one
                                              * it stands for) */
#define HTTPASM_QUIC_CC_NEWRENO      1       /* (5b) RFC 9002 7's NewReno */
#define HTTPASM_QUIC_CC_CUBIC        2       /* (5c) RFC 9438's CUBIC: a cut to 0.7 of the window, then
                                              * a cubic climb back to where the loss came and past
                                              * it, never slower than Reno's - for paths with a large
                                              * bandwidth-delay product */
#define HTTPASM_QUIC_SLOW_START_DEFAULT  0   /* (5c) config.slow_start: the controller's own - HyStart++
                                              * for CUBIC (RFC 9438 4.10), RFC 9002 7.3.1's for
                                              * NewReno: (5e) the simulator's grid measured each
                                              * controller best with its own (config_init writes the
                                              * one it stands for) */
#define HTTPASM_QUIC_SLOW_START_STANDARD 1   /* (5c) every octet acknowledged grows the window until
                                              * the first loss or ECN-CE (RFC 9002 7.3.1) */
#define HTTPASM_QUIC_SLOW_START_HYSTART  2   /* (5c) HyStart++ (RFC 9406): the connection's first slow
                                              * start ends early when a round trip's least RTT rises
                                              * 4-16 ms over the last one's, through five rounds of
                                              * Conservative Slow Start (a quarter the growth) that a
                                              * falling RTT undoes - less overshoot and loss on deep
                                              * buffers; a later slow start is the standard one */
#define HTTPASM_QUIC_ECN_NOT_ECT     0       /* (5b) the IP header's ECN field (RFC 3168 5), as */
#define HTTPASM_QUIC_ECN_ECT1        1       /* httpasm_quic_receive's and _accept's ecn take it */
#define HTTPASM_QUIC_ECN_ECT0        2       /* from the datagram and burst.ecn asks for it: */
#define HTTPASM_QUIC_ECN_CE          3       /* Not-ECT, ECT(1), ECT(0), CE */
#define HTTPASM_QUIC_IDS_MAX         8       /* (4c) connection IDs each side holds of the other's
                                              * at most: the active_connection_id_limit we
                                              * advertise and the IDs we issue */
#define HTTPASM_QUIC_PATHS           4       /* (4c) paths a connection keeps at once */
#define HTTPASM_QUIC_MTU_MIN         1228    /* (4c) config.mtu at least: the link MTU that carries
                                              * a 1,200-octet datagram in IPv4 */
#define HTTPASM_QUIC_VERSIONS_MAX    4
#define HTTPASM_QUIC_TOKEN_MAX       1024    /* a token a client keeps, octets at most */
#define HTTPASM_QUIC_SLOTS_MAX       65536   /* stream slots a connection holds at most: the peer's
                                              * (params.initial_max_streams_bidi + _uni) and ours
                                              * (config.streams) together */
#define HTTPASM_QUIC_POOL_BLOCK      256     /* config.reassembly's unit: held stream data is kept
                                              * in blocks of this many octets */
#define HTTPASM_QUIC_FLIGHT_MIN      16      /* (5e) config.flight at least */
#define HTTPASM_QUIC_FLIGHT_MAX      65536   /* (5e) config.flight at most */
#define HTTPASM_QUIC_CONTEXT_MAX     256     /* (M4 step 7c) config.context's octets at most */
#define HTTPASM_QUIC_DATAGRAMS       UINT64_MAX  /* httpasm_quic_stream_priority's "stream" for the
                                              * DATAGRAM frames (RFC 9221 5.1) */
```

<a id="httpasm_quic_path"></a>

### `httpasm_quic_path`

```c
/* A path (48 octets): the addresses (httpasm_address) a datagram came in on or goes out on.
 * Address tokens are bound to the remote one. */
typedef struct httpasm_quic_path {
    httpasm_address local;
    httpasm_address remote;
} httpasm_quic_path;
```

<a id="httpasm_xdp_frame_view"></a>

### `httpasm_xdp_frame_view`

```c
/* (M4 step 11) AF_XDP's frames. An AF_XDP socket hands its program the
 * frames the NIC received and sends the frames the program wrote, so the work of the kernel's IP and
 * UDP layers - lengths, checksums, which addresses may come or go - is the program's. These two do it
 * for an Ethernet frame carrying a UDP datagram over IPv4 or IPv6, sans-I/O: the server's AF_XDP
 * datapath reads every frame it receives through httpasm_xdp_frame_parse and writes every datagram it
 * sends through httpasm_xdp_frame_build.
 *
 * What httpasm_xdp_frame_parse read (72 octets): the path - local = the frame's destination address and
 * port, remote = its source; ports in host order and scope_id 0, as any path's -, both MACs (local_mac
 * the destination's: ours; remote_mac the source's: the peer's, or the last router's when the peer is
 * not on the link - where its answers go), the IP header's ECN field (HTTPASM_QUIC_ECN_*, as
 * httpasm_quic_receive's ecn takes it), and where the UDP payload lies in the frame. */
typedef struct httpasm_xdp_frame_view {
    httpasm_quic_path path;
    uint8_t local_mac[6];
    uint8_t remote_mac[6];
    uint8_t ecn;
    uint8_t reserved[3];
    uint32_t payload;                   /* the UDP payload's offset in the frame */
    uint32_t payload_length;            /* its octets: UDP's length less its 8-octet header */
} httpasm_xdp_frame_view;
```

```c
#define HTTPASM_XDP_IPV4_HEADERS     42      /* httpasm_xdp_frame_build's headers before an IPv4
                                              * payload: Ethernet 14, IPv4 20 (no options), UDP 8 */
#define HTTPASM_XDP_IPV6_HEADERS     62      /* before an IPv6 payload: Ethernet 14, IPv6 40, UDP 8 */
```

<a id="httpasm_xdp_frame_parse"></a>

### `httpasm_xdp_frame_parse`

```c
/* Reads frame[0..length), an Ethernet frame, into view - what the kernel would deliver to a UDP socket,
 * narrowed to what AF_XDP's datapath is handed (its XDP program leaves every other frame to the kernel).
 * Taken: untagged Ethernet II carrying IPv4 without options (IHL 5) that is not a fragment
 * (more-fragments clear, offset 0), its header checksum holding, or IPv6 whose next header is UDP (no
 * extension header); unicast addresses both ways (refused: what the kernel drops as a martian - IPv4's
 * 0/8, 127/8, a 224/4 or 255.255.255.255 source, IPv6's multicast source and ::1 - and what no server
 * answers from or to: IPv4's multicast and broadcast destinations, IPv6's multicast destinations, :: and
 * ::ffff:0:0/96 either way); UDP whose length is 8 or more and within the IP payload (shorter is
 * allowed, as the kernel allows it: the surplus is ignored), its checksum holding over that length -
 * always over IPv6 (RFC 8200 8.1 forbids 0), over IPv4 unless it is 0 (RFC 768: none computed). Every
 * length is checked against length before it is read: nothing past the frame is read, and octets past
 * the IP packet (Ethernet's padding to 60) are ignored. Returns 0, or -1 for anything else - view then
 * all zero, so a caller that ignores the answer reads no stale path. A refused frame is the network's
 * damage, a forgery, or not the datapath's: drop it. Footgun: a subnet's directed broadcast (10.0.0.255
 * on a /24) looks like any unicast address here - check the destination is one of your own. */
int httpasm_xdp_frame_parse(const uint8_t *frame, size_t length, httpasm_xdp_frame_view *view);
```

<a id="httpasm_xdp_frame_build"></a>

### `httpasm_xdp_frame_build`

```c
/* Writes the headers of a frame into frame[0..h), h the answer, for payload_length octets of UDP
 * payload already at frame + h (HTTPASM_XDP_IPV4_HEADERS or _IPV6_HEADERS, by the path's family): from
 * path->local's address and port to path->remote's, from local_mac to remote_mac (the peer's, or the
 * next router's), with ecn's low two bits (HTTPASM_QUIC_ECN_*) as the IP header's ECN field. Ethernet
 * II, then IPv4 (no options, don't-fragment with identification 0 - RFC 6864 4.1's atomic datagram -,
 * TTL 64; flow_label ignored) or IPv6 (hop limit 64, flow_label's low 20 bits as the flow label - RFC
 * 9000 9.7 asks for one: httpasm_quic_burst.flow_label, which the connection keys per path), then UDP,
 * both checksums computed (UDP's over IPv4 too; a computed 0 is sent as 0xFFFF, RFC 768). The path's
 * scope_id is not the frame's: the interface is the caller's choice. Returns h, or -1 (nothing
 * written) when the path's two families differ or are neither 2 (AF_INET) nor 10 (AF_INET6), or the
 * payload is longer than its IP header can say (65,507 octets over IPv4, 65,527 over IPv6). Footgun:
 * nothing checks the frame holds h + payload_length octets - the caller's frame (an AF_XDP UMEM frame)
 * bounds it. */
int64_t httpasm_xdp_frame_build(uint8_t *frame, const httpasm_quic_path *path,
                                const uint8_t local_mac[6], const uint8_t remote_mac[6],
                                uint32_t payload_length, uint32_t ecn, uint32_t flow_label);
```

<a id="httpasm_xdp_program"></a>

### `httpasm_xdp_program`

```c
/* (M4 step 11b) The XDP program of the server's AF_XDP datapath (options.xdp_ifindex), as eBPF for
 * BPF_PROG_LOAD (BPF_PROG_TYPE_XDP, expected_attach_type BPF_XDP): it hands each frame of a server on
 * port that httpasm_xdp_frame_parse could take - untagged Ethernet II carrying IPv4 without options and
 * not a fragment, or IPv6 with UDP next, to that UDP port and to the server's own address of its family
 * (address4, as httpasm_server_options holds it; address6's 16 octets) - to the AF_XDP socket the XSKMAP
 * map_fd holds for the receive queue the frame came on (bpf_redirect_map, XDP_PASS when the queue has
 * none), and every other frame to the kernel (XDP_PASS): another address's datagram to the port - a
 * forwarding host's traffic for others - stays the kernel's, as a socket bound to the server's address
 * never sees it. address4 0, or address6 NULL or ::, for a family the server does not serve: no frame
 * the parser takes goes to an unspecified address. Its octets name map_fd as the loading process's
 * descriptor: good for that process's load. Writes HTTPASM_XDP_PROGRAM_LENGTH instructions of 8 octets
 * to out (BPF_JMP32's 32-bit compares among them: Linux 5.1). Returns HTTPASM_XDP_PROGRAM_LENGTH, or -1
 * (nothing written) for port 0, a negative map_fd, or a NULL out. */
#define HTTPASM_XDP_PROGRAM_LENGTH   43
int httpasm_xdp_program(uint16_t port, uint32_t address4, const uint8_t *address6, int map_fd, void *out);
```

<a id="httpasm_quic_room_fn"></a>

### `httpasm_quic_room_fn`

```c
/* (M5's client, C4g) Memory for httpasm_quic_config.room, asked for and given back by a connection inside its own calls
 * (httpasm_quic_receive, _expire, _wipe), on their thread. memory NULL: returns octets of memory, 16-aligned, of any
 * content, or NULL when there is none (what asked is dropped, for the peer to send again). Else memory is one this
 * function returned, given back: octets is 0 and the answer is not read. */
typedef void *(*httpasm_quic_room_fn)(void *context, void *memory, size_t octets);
```

<a id="httpasm_quic_room"></a>

### `httpasm_quic_room`

```c
/* The heap (malloc, free) as an httpasm_quic_room_fn; context unused. What the library's own servers and clients use where a
 * configuration names no room. */
void *httpasm_quic_room(void *context, void *memory, size_t octets);
```

<a id="httpasm_quic_config"></a>

### `httpasm_quic_config`

```c
/* A configuration, shared by every connection made from it and kept by pointer while they live. */
typedef struct httpasm_quic_config {
    uint32_t flags;                     /* HTTPASM_QUIC_CF_* */
    uint32_t cid_length;                /* our connection IDs' octets, 1-20 (0: 8) */
    const httpasm_tls13_server_config *tls_server;  /* a server's (HTTPASM_TLS_QUIC), initialized */
    const httpasm_tls13_client_config *tls_client;  /* a client's (HTTPASM_TLS_QUIC), initialized */
    httpasm_quic_params params;         /* our transport parameters: the connection adds its IDs,
                                           version_information and (a server) its reset token -
                                           and (4c) a preferred_address's ID and token: a server
                                           sets its addresses and ports (an all-zero family is
                                           none of it) and the present bit, each connection makes
                                           the ID and token. active_connection_id_limit (2 when
                                           absent) is how many IDs of the peer's it holds:
                                           HTTPASM_QUIC_IDS_MAX at most */
    uint32_t versions[HTTPASM_QUIC_VERSIONS_MAX];   /* our preference, 0-ended (all 0: v1 alone):
                                           a server's accepted versions, a client's available */
    uint32_t version;                   /* a client's first flight's (0: version 1, the oldest -
                                           RFC 9368 2.5); one of versions */
    uint32_t ids;                       /* (4c) our connection IDs the peer may use at once, the
                                           handshake's included (0: 4; HTTPASM_QUIC_IDS_MAX at most,
                                           and no more than the peer's active_connection_id_limit):
                                           each a route to the connection, and one spent per move */
    httpasm_tls_random_fn random;       /* connection IDs, tokens' nonces */
    void *random_context;
    const uint8_t *reset_key;           /* a server's: 32 octets, its stateless reset tokens' key */
    const httpasm_aes_gcm_key *token_key;   /* a server's: address tokens (Retry, NEW_TOKEN), or NULL */
    uint64_t token_lifetime;            /* a NEW_TOKEN token's life, us (0: a day) */
    uint64_t retry_lifetime;            /* a Retry token's life, us (0: 10 seconds) */
    uint32_t crypto_room;               /* out-of-order CRYPTO octets kept per level (0: 4,096) */
    uint32_t streams;                   /* (4b) our own streams open at once (0: 16). The peer's are
                                           what params lets it open: initial_max_streams_bidi and
                                           _uni slots, each raised again (MAX_STREAMS) only as one
                                           of its streams ends */
    uint32_t segments;                  /* (4b) writes a stream keeps until acknowledged (0: 8): a
                                           write past them is refused until ACKED frees one. (C4b)
                                           Writes whose octets lie in memory one right behind another
                                           count as one (httpasm_quic_stream_write) */
    uint32_t reassembly;                /* (4b) octets of stream data held in the connection's own memory
                                           - out of order, or past a full event array - in blocks of
                                           HTTPASM_QUIC_POOL_BLOCK (0: 32,768; rounded up to a block);
                                           what waits past them is room's */
    uint32_t datagram_room;             /* (4b) octets of DATAGRAM payloads queued to send, each
                                           with 2 more (0: 4,096 when params.max_datagram_frame_size
                                           is set, else none: httpasm_quic_datagram_send refuses) */
    uint32_t mtu;                       /* (4c) the local link's MTU, IP octets (0: 1,500;
                                           HTTPASM_QUIC_MTU_MIN to 65,535): DPLPMTUD searches a path
                                           up to it less the IP and UDP headers (1,472 IPv4, 1,452
                                           IPv6) and the peer's max_udp_payload_size. 1,228 keeps
                                           IPv4 datagrams at 1,200: no search */
    uint64_t memory;                    /* out: a connection's memory, octets */
    uint32_t steer;                     /* (4c) worker steering: the secret odd multiplier M of the
                                           server's classic BPF program (0: none, our IDs all
                                           random; the same M for every worker's configuration,
                                           a new one at each start) */
    uint16_t steer_shift;               /* (4c) S, 1-31: an ID names worker (f x M) mod 2^32 >> S,
                                           f its first four octets as a big-endian integer */
    uint16_t worker;                    /* (4c) this configuration's worker, below 2^(32 - S): a
                                           server makes one configuration per worker */
    uint32_t steer_inverse;             /* out (4c): M's inverse mod 2^32 */
    uint32_t cc;                        /* (5b) the congestion controller, HTTPASM_QUIC_CC_* (0: the
                                           default; config_init writes the one it stands for) */
    uint32_t slow_start;                /* (5c) the slow start a connection (and each new path) opens
                                           with, HTTPASM_QUIC_SLOW_START_* (0: the controller's own;
                                           config_init writes the one it stands for) */
    uint32_t flight;                    /* (5e) the Application space's packets in flight at once -
                                           the records a connection keeps of them (0: 256;
                                           HTTPASM_QUIC_FLIGHT_MIN to _MAX): the window's ceiling in
                                           packets, whatever the controller - 256 datagrams of 1,200
                                           octets carry 30 Mbit/s over an 80 ms round trip at most.
                                           Each packet costs a connection 64 octets of memory and its
                                           frame records 2 x 24 (the frame ring the next power of two
                                           at or above twice the flight): size it to the paths' bandwidth
                                           times round trip, plus the bottleneck's queue */
    httpasm_tls13_replay *resume_claims;    /* (5d) a server's with HTTPASM_QUIC_CF_RESUME: the claims
                                           register - a filter of the caller's
                                           (httpasm_tls13_replay_init, its clock the connections'
                                           now in milliseconds: now / 1,000), shared by every
                                           connection that may resume, which lets one connection at a
                                           time per client address and server address resume (RFC
                                           9959 3.2-6.2.1): each claim holds for two to four of its
                                           tolerances, so a tolerance of a few seconds covers a
                                           resume's round trips; none in the filter's first two
                                           tolerances (it cannot know what came before). One filter
                                           may serve 0-RTT too; its own keeps 0-RTT's tolerance
                                           apart */
    uint64_t resume_lifetime;           /* (5d) how long an observation stays usable, us (0: five
                                           minutes; config_init writes it) - beside the token's own
                                           token_lifetime, which a token must pass first. Short for
                                           paths that change, longer only for stable ones nobody
                                           else shares (RFC 9959 4.3.1) */
    uint64_t resume_max_jump;           /* (5d) the resumed window's octets at most (0: no bound but
                                           half the observation; RFC 9959's max_jump) */
    const uint8_t *context;             /* (M4 step 7c) a server's: the application's part of the
                                           early-data context - what its 0-RTT relies on beside the
                                           transport (HTTP/3's settings, RFC 9114 7.2.4.2), in any
                                           encoding kept stable - which each accept appends to the
                                           parameters and versions it hashes into the tickets: 0-RTT
                                           is accepted only under a ticket of the same context, so
                                           an application whose settings changed refuses the early
                                           data its clients' remembered settings shaped. Kept by
                                           pointer. httpasm_server_create sets it on its workers'
                                           copies (a server offering "h3"): leave it 0 there */
    uint32_t context_length;            /* (7c) its octets: 0 none, HTTPASM_QUIC_CONTEXT_MAX at most,
                                           and taken from the parameters' room (config_init) */
    uint32_t reserved0;                 /* zero (unread) */
    httpasm_tls13_replay *token_claims; /* (M4 step 12a) a server's, optional: NEW_TOKEN tokens taken
                                           once (RFC 9000 8.1.4-5#3) - a filter of the caller's
                                           (httpasm_tls13_replay_init, its clock the connections' now
                                           in milliseconds) where each token that validates an address
                                           is claimed as of the time it was made; a second
                                           presentation within the filter's memory leaves its client
                                           unvalidated, as a token that does not hold. NULL: a token
                                           validates within its token_lifetime however often it comes
                                           (bound to its client's address alone). Footgun: a claim
                                           holds two to four tolerances and the filter refuses all
                                           in its first two after init, so give it a tolerance of
                                           token_lifetime at least - and expect tokens refused for
                                           two of them after a restart: a short token_lifetime suits
                                           a register of tokens taken once */
    httpasm_quic_room_fn room;          /* (M5's client, C4g; optional) memory for stream data that waits
                                           past reassembly's octets: RFC 9000 2.2 has a receiver hold what
                                           comes out of order up to the flow control limit it advertised.
                                           The pool moves into it whole, four times its size at a step, up
                                           to params.initial_max_data and a quarter more (a block holds
                                           256 octets, a frame's last one fewer), and goes back once
                                           nothing waits. NULL: httpasm_server_create's copies and
                                           httpasm_client_connect_quic take httpasm_quic_room; a connection
                                           of the caller's own has reassembly's octets alone, and what
                                           finds no place there is dropped, unacknowledged. Footgun: a
                                           peer that sends new data before what it lost (msquic does) then
                                           never comes to it: the stream, and with it the connection's
                                           credit, waits for ever */
    void *room_context;                 /* (C4g) room's first argument */
    uint64_t window_most;               /* (M5's client, C4h; optional) octets a stream's receive window may
                                           grow to, 2^30 at most; 0: a stream keeps the window params gave
                                           it. A window is all that comes in a round trip, so a sender far
                                           away waits for a narrow one: when half of it was consumed in
                                           less than two round trips since the half before, the
                                           MAX_STREAM_DATA that follows doubles it, and later streams of the
                                           connection start from there once a quarter of their own is
                                           consumed. Under a slow reader or a near peer nothing grows. A
                                           stream's window is worth no more than the connection's: give
                                           params.initial_max_data twice as much. Footgun: a stream that was
                                           read fast and is read no more may hold this much */
} httpasm_quic_config;
```

```c
#define HTTPASM_QUIC_EVENT_CONNECTED 1   /* the handshake completed: data/length the protocol, a
                                          * the version, flags _EF_RESUMED / _EF_EARLY */
#define HTTPASM_QUIC_EVENT_CLOSED    2   /* the connection ended: a the error, b the frame type,
                                          * data/length the peer's reason (in the datagram: valid
                                          * while it is), flags _EF_APPLICATION / _PEER / _RESET /
                                          * _REFUSED */
#define HTTPASM_QUIC_EVENT_NEW_TOKEN 3   /* a client's: a token (data/length) for its next
                                          * connection to this server */
#define HTTPASM_QUIC_EVENT_SESSION   4   /* a client's: tickets came (a of them): each one's
                                          * httpasm_quic_session_save */
#define HTTPASM_QUIC_EVENT_STREAM    5   /* (4b) stream data, in order: a the stream, b the offset
                                          * of data/length, flags _EF_FIN (it ends the stream; the
                                          * length may be 0), _EF_OPENED (the first event of a
                                          * stream the peer opened), _EF_EARLY (it came in 0-RTT) */
#define HTTPASM_QUIC_EVENT_STREAM_RESET 6 /* (4b) the peer reset its side of stream a (RESET_STREAM):
                                          * b its error, length the final size; flags _EF_OPENED.
                                          * Nothing more comes on it; data held for it is dropped */
#define HTTPASM_QUIC_EVENT_STOP_SENDING 7 /* (4b) the peer asked stream a to stop (STOP_SENDING, b its
                                          * error): its side is reset with that code already (RFC
                                          * 9000 3.5) and the stream's buffers are the caller's
                                          * again; flags _EF_OPENED */
#define HTTPASM_QUIC_EVENT_ACKED     8   /* (4b) stream a's first b octets are acknowledged: the
                                          * buffers written below that are the caller's again;
                                          * flags _EF_FIN when the FIN is acknowledged too (the
                                          * stream's side done) */
#define HTTPASM_QUIC_EVENT_STREAMS   9   /* (4b) the peer raised MAX_STREAMS: a bidirectional and b
                                          * unidirectional streams may be opened now */
#define HTTPASM_QUIC_EVENT_DATAGRAM  10  /* (4b) a DATAGRAM frame's payload (RFC 9221), data/length;
                                          * flags _EF_EARLY. One that finds no room in the array is
                                          * dropped (RFC 9221 5.3) */
#define HTTPASM_QUIC_EVENT_NEW_ID    11  /* (4c) a connection ID of ours the peer may address from
                                          * now on: data/length the ID, a its sequence number. Route
                                          * datagrams carrying it here: no frame gives it to the
                                          * peer before this event is told */
#define HTTPASM_QUIC_EVENT_RETIRED_ID 12 /* (4c) the peer retired an ID of ours (RETIRE_CONNECTION_ID):
                                          * data/length the ID, a its sequence number - stop routing
                                          * it here */
#define HTTPASM_QUIC_EVENT_PATH_VALIDATED 13 /* (4c) a path answered our PATH_CHALLENGE: data/length the
                                          * path (a httpasm_quic_path) - its address and a 1,200-
                                          * octet datagram proven (a path first answered in a
                                          * smaller datagram, as a new client address's limit makes
                                          * it, is validated again in a full one before this is
                                          * told: RFC 9000 8.2.1-6) - or, flags _EF_FAILED, did
                                          * not within its time (RFC 9000 8.2.4): nothing goes there
                                          * now */
#define HTTPASM_QUIC_EVENT_MIGRATED  14  /* (4c) the active path changed: data/length the new one
                                          * (where bursts go now); flags _EF_PEER (the peer's address
                                          * changed: its move or a NAT rebinding), _EF_REVERTED (back
                                          * to the last validated path, the new one not answering:
                                          * RFC 9000 9.3.2), _EF_PREFERRED (a client moved to the
                                          * server's preferred address); none: the caller's own
                                          * httpasm_quic_migrate */
#define HTTPASM_QUIC_EVENTS_RESERVE  4   /* the slots at the array's end kept for CONNECTED, CLOSED,
                                          * NEW_TOKEN and SESSION, given once a call each (a later
                                          * SESSION or NEW_TOKEN replacing the call's earlier one).
                                          * In an array of fewer slots one that finds none is lost,
                                          * but CLOSED waits for the next call, a peer's without its
                                          * reason */
#define HTTPASM_QUIC_EVENTS_MIN      8   /* the smallest array that delivers stream data: the
                                          * reserve and four more. Stream and datagram events take
                                          * the slots below the reserve; what does not fit waits
                                          * (httpasm_quic_deadline answers 0 meanwhile: call
                                          * httpasm_quic_expire for it), stream data copied into the
                                          * reassembly pool when it must */
#define HTTPASM_QUIC_EF_RESUMED      0x0001  /* CONNECTED */
#define HTTPASM_QUIC_EF_EARLY        0x0002  /* CONNECTED: our 0-RTT accepted; STREAM, DATAGRAM:
                                              * carried in 0-RTT (replayable: RFC 9001 9.2) */
#define HTTPASM_QUIC_EF_REJECTED     0x0004  /* CONNECTED: our 0-RTT refused - every stream reset
                                              * (RFC 9001 4.6.2): ours are gone, their buffers the
                                              * caller's again, the IDs start from 0 */
#define HTTPASM_QUIC_EF_APPLICATION  0x0001  /* CLOSED */
#define HTTPASM_QUIC_EF_PEER         0x0002  /* CLOSED: the peer closed it; (4c) MIGRATED: the peer moved */
#define HTTPASM_QUIC_EF_RESET        0x0004
#define HTTPASM_QUIC_EF_REFUSED      0x0008
#define HTTPASM_QUIC_EF_FIN          0x0010  /* STREAM, ACKED */
#define HTTPASM_QUIC_EF_OPENED       0x0020  /* STREAM, STREAM_RESET, STOP_SENDING */
#define HTTPASM_QUIC_EF_FAILED       0x0040  /* (4c) PATH_VALIDATED */
#define HTTPASM_QUIC_EF_REVERTED     0x0080  /* (4c) MIGRATED */
#define HTTPASM_QUIC_EF_PREFERRED    0x0100  /* (4c) MIGRATED */
#define HTTPASM_QUIC_EF_IDLE         0x0200  /* (4d) CLOSED: the idle timeout ended it silently -
                                              * nothing was sent, a and b are 0 (RFC 9000 10.1) */
```

<a id="httpasm_quic_event"></a>

### `httpasm_quic_event`

```c
typedef struct httpasm_quic_event {
    uint32_t kind;
    uint32_t flags;
    uint64_t a, b;
    const uint8_t *data;
    uint64_t length;
} httpasm_quic_event;
```

<a id="httpasm_quic_burst"></a>

### `httpasm_quic_burst`

```c
/* What httpasm_quic_send wrote (48 octets): count datagrams of size octets each, the last one
 * possibly shorter, length in all - one sendmsg with UDP_SEGMENT = size. A route that cannot cut
 * it refuses that with EIO, and a kernel without the option with EINVAL, gVisor's for one, each time:
 * send the datagrams one by one then, or no handshake ends whose flight takes more than one. */
typedef struct httpasm_quic_burst {
    uint64_t size;
    uint64_t count;
    uint64_t length;
    uint32_t ecn;                       /* (5b) the ECN codepoint to set on its datagrams
                                           (HTTPASM_QUIC_ECN_*: IP_TOS / IPV6_TCLASS's low bits):
                                           ECT(0) while the active path's ECN is tested or found
                                           capable, else Not-ECT (RFC 9000 13.4.2) - never on
                                           another path's burst or a DPLPMTUD probe's. A caller
                                           that cannot set it sends Not-ECT: the peer's counts
                                           then fail the test, and marking stops */
    uint32_t flow_label;                /* (4c) an IPv6 path's flow label (RFC 9000 9.7; 20 bits,
                                           never 0): keyed per connection over the path's peer ID,
                                           so a new path's is unrelated. 0 on IPv4 */
    const httpasm_quic_path *path;      /* where to send it: from path->local to path->remote (the
                                           connection's: valid until its next call) */
    uint64_t release;                   /* the earliest time to send it: the call's now - (5b) the
                                           pacer holds back what may not go yet instead, and
                                           httpasm_quic_deadline names when it may */
} httpasm_quic_burst;
```

<a id="httpasm_quic_connection"></a>

### `httpasm_quic_connection`

```c
#define HTTPASM_QUIC_CONNECTION_SIZE 9024
/* A connection (9,024 octets since M5's client, C4g; 8,976 before), opaque; best 16-aligned. Its secrets
 * are secret: httpasm_quic_wipe - which also gives back what config.room gave. */
typedef struct httpasm_quic_connection {
    uint64_t opaque[HTTPASM_QUIC_CONNECTION_SIZE / 8];
} httpasm_quic_connection;
```

```c
#define HTTPASM_QUIC_STATE_HANDSHAKE 0
#define HTTPASM_QUIC_STATE_CONNECTED 1
#define HTTPASM_QUIC_STATE_CLOSING   2   /* we closed: our CONNECTION_CLOSE answers (10.2.1) */
#define HTTPASM_QUIC_STATE_DRAINING  3   /* the peer closed: nothing is sent (10.2.2) */
#define HTTPASM_QUIC_STATE_CLOSED    4
```

<a id="httpasm_quic_config_init"></a>

### `httpasm_quic_config_init`

```c
/* Checks a configuration and fills config->memory, normalizing it in place: cid_length 0 becomes 8,
 * an all-zero version list version 1 alone, a client's version 0 version 1, crypto_room 0 4,096
 * (any other the next power of two), and the parameters absent from params - not sent, so the
 * peer assumes their defaults - take the defaults' values for the connection's own use
 * (max_udp_payload_size 65527, ack_delay_exponent 3, max_ack_delay 25, active_connection_id_limit
 * 2); (4b) streams 0 becomes 16, segments 0 8, reassembly 0 32,768 (any other rounded up to whole
 * HTTPASM_QUIC_POOL_BLOCK blocks), datagram_room 0 4,096 when params.max_datagram_frame_size is
 * set (else it stays 0); (4c) ids 0 becomes 4, mtu 0 1,500, steer_inverse M's inverse (0 without
 * steering), and a preferred_address's ID length cid_length; (5b) cc 0 the controller the default
 * stands for ((5e) HTTPASM_QUIC_CC_CUBIC); (5c) slow_start 0 the controller's own
 * (HTTPASM_QUIC_SLOW_START_HYSTART for CUBIC, _STANDARD for NewReno); (5d) resume_lifetime 0 five
 * minutes (300,000,000 us); (5e) flight 0 256. Returns 0; -1 for a role
 * without its TLS configuration (or with the other's), a TLS configuration without
 * HTTPASM_TLS_QUIC, an unknown flag, a connection ID length past 20, no random source, versions other than 1 and 2 or
 * a first version not among them, a server without its reset key, a crypto_room under 4,096,
 * parameters httpasm_quic_params_write would refuse from this role or that do not encode within
 * HTTPASM_TLS_QUIC_PARAMS_MAX less 4 octets per HTTPASM_QUIC_VERSIONS_MAX and less context_length
 * (2,032 without a context: a server's 0-RTT context is its parameters, then its version list, then
 * (7c) the application's context), (7c) a context_length past HTTPASM_QUIC_CONTEXT_MAX, one without
 * its context, or a client's context (a client sends none), (4b) more than HTTPASM_QUIC_SLOTS_MAX
 * stream slots in all (initial_max_streams_bidi + initial_max_streams_uni + streams: every stream
 * the peer may have open at once, and ours), segments past 4,096, reassembly past 64 MiB or a
 * datagram_room past 16 MiB, or (4c) ids or params.active_connection_id_limit past
 * HTTPASM_QUIC_IDS_MAX, an mtu outside HTTPASM_QUIC_MTU_MIN-65,535, an even steer, a steer_shift
 * outside 1-31, a worker of 2^(32 - steer_shift) or more, or steering with IDs under 4 octets, or
 * (5b) a cc that names no controller, or (5c) a slow_start that names no slow start, or (5d)
 * HTTPASM_QUIC_CF_RESUME for a client, or without a token_key or resume_claims, or
 * HTTPASM_QUIC_CF_RETRY for a client or without a token_key, or (5e) a flight outside
 * HTTPASM_QUIC_FLIGHT_MIN-_MAX. */
int httpasm_quic_config_init(httpasm_quic_config *config);
```

<a id="httpasm_quic_config_h3_client"></a>

### `httpasm_quic_config_h3_client`

```c
/* (M5's client, C4a) Fills config whole with the library's own choices for an HTTP/3 client over tls (a client's,
 * initialized with HTTPASM_TLS_QUIC and offering "h3": kept by pointer) and initializes it, ready for
 * httpasm_upstream_options.quic: QUIC version 1 with version 2 offered; a 30 s idle timeout; up to 256 streams of ours at
 * once, each with a receive window of 1 MiB, which grows to 16 MiB for a stream that waits for it (window_most), and a connection
 * window as wide as all of them at 1 MiB together - streams nobody reads can then never hold back one that is read -; 8 unidirectional streams for the server's control and QPACK
 * streams; httpasm_quic_room for octets that come out of order; 1,024 packets in flight; 32 writes a stream until acknowledged. A
 * caller with an opinion changes a field and calls httpasm_quic_config_init again (keep initial_max_data at the streams'
 * windows together, or unread answers can starve one another). Returns 0, or -1: config or tls NULL, or what
 * httpasm_quic_config_init refuses (a tls without HTTPASM_TLS_QUIC). */
int httpasm_quic_config_h3_client(httpasm_quic_config *config, const httpasm_tls13_client_config *tls);
```

<a id="httpasm_quic_connect"></a>

### `httpasm_quic_connect`

```c
/* Starts a client connection in memory[0..length) (config->memory octets at least) towards the
 * path's remote address: its connection IDs drawn, its first flight - the ClientHello in an
 * Initial, padded to 1,200 octets - queued for httpasm_quic_send. tls: TLS's client options
 * (server_name, a session httpasm_quic_session_save wrote, HTTPASM_TLS_RESUME_EARLY_DATA, ECH ...),
 * or NULL. Footgun: tls itself is read during the call alone, but what it points at - the name, the
 * session, the identity, the ECH configs - must stay as it is until the handshake ended (CONNECTED,
 * or CLOSED): a second hello names the session's ticket again, and a server that answers with a
 * Version Negotiation has the handshake begun anew in another version, asking for the same name, identity
 * and ECH, with no session. Returns 0, or -1 (nothing started): a server configuration, too little
 * memory, or what httpasm_tls13_quic_client_init refuses. */
int httpasm_quic_connect(httpasm_quic_connection *c, const httpasm_quic_config *config,
                         uint8_t *memory, size_t length, const httpasm_quic_path *path,
                         const httpasm_tls13_client_options *tls, uint64_t now);
```

<a id="httpasm_quic_accept"></a>

### `httpasm_quic_accept`

```c
/* Starts a server connection from a client's first datagram (its first packet an Initial in a
 * version of config->versions, the datagram 1,200 octets at least: RFC 9000 14.1, its Destination
 * ID 8 octets at least - RFC 9000 7.2 - unless a Retry of this server gave a shorter one, which the
 * Initial's valid Retry token then names), then takes the
 * datagram as httpasm_quic_receive would - (5b) ecn its ECN mark, as there - (its events are not
 * reported: a close shows as the answer, and its CLOSED comes with the next httpasm_quic_receive or
 * _expire, a peer's without its reason). A token in it is checked (config->token_key): a Retry's validates the address and
 * names the original connection IDs (an invalid one closes with INVALID_TOKEN, 8.1.2); a
 * NEW_TOKEN's validates the address - and (5d) with HTTPASM_QUIC_CF_RESUME, one that carries an
 * observation within resume_lifetime, made for this server address, whose claim is free, starts
 * Careful Resume. A NEW_TOKEN's that does not hold - none of ours, too old, another address's or
 * version's - is as none: the client's address stays unproven, and three times what it sends is all
 * it gets until it answers (8.1). Returns 0 (the handshake under way: httpasm_quic_send next),
 * -1 (no connection, and nothing kept: not such a first datagram, or one in which no Initial
 * opened - drop it, or answer it with
 * httpasm_quic_version_negotiation / httpasm_quic_send_retry), -2 (started and already
 * closing: send what httpasm_quic_send gives, then wipe it), or -3 (with HTTPASM_QUIC_CF_RETRY alone:
 * nothing in it proves the client's address; no connection, and nothing kept: answer it with
 * httpasm_quic_send_retry). */
int httpasm_quic_accept(httpasm_quic_connection *c, const httpasm_quic_config *config,
                        uint8_t *memory, size_t length, const uint8_t *datagram, size_t size,
                        const httpasm_quic_path *path, uint32_t ecn, uint64_t now);
```

<a id="httpasm_quic_receive"></a>

### `httpasm_quic_receive`

```c
/* Takes one datagram (GRO's segments one call each) that came on path with ECN codepoint ecn -
 * (5b) the IP header's ECN field, HTTPASM_QUIC_ECN_* (its low two bits are read): each packet of
 * it taken counts it in its space, for our ACK_ECN frames (RFC 9000 13.4.1; 0 from a caller that
 * cannot read it: nothing is counted), and a CE mark on an ack-eliciting packet is acknowledged at
 * once (13.2.1) - opening its packets in place, and reports what happened in events[0..capacity) - give
 * HTTPASM_QUIC_EVENTS_MIN at least (see it). path (4c): the local address it arrived at (family 0
 * when the caller does not know: it matches any) and the address it came from (NULL: the active
 * path's). A client drops a datagram from an address it never sent to (RFC 9000 9-6); a server
 * takes one from a new address once the handshake is confirmed, as a new path. An event's data
 * points into the datagram (a reason, a token, stream data, a datagram's payload), the connection
 * (the protocol, an ID, a path) or its reassembly pool (stream data that waited): valid until the
 * connection's next httpasm_quic_receive or httpasm_quic_expire, and no longer than the datagram's
 * buffer - copy what must outlive them. Returns the events written; -1 when the connection is
 * closed. */
int64_t httpasm_quic_receive(httpasm_quic_connection *c, uint8_t *datagram, size_t size,
                             const httpasm_quic_path *path, uint32_t ecn, uint64_t now,
                             httpasm_quic_event *events, size_t capacity);
```

<a id="httpasm_quic_send"></a>

### `httpasm_quic_send`

```c
/* Writes the packets due now into out[0..capacity) as a burst of equal-sized datagrams on one path
 * (*burst says how and where). Call it again until it answers 0 (4c: another path's answers, a
 * DPLPMTUD probe and the active path's data are bursts of their own). Returns the octets written,
 * 0 when nothing is due (an amplification limit included, RFC 9000 8.1, 9.3.1), -1 when closed.
 * capacity: 1,200 octets at least for one datagram; the active path's datagrams are its PLPMTU
 * (httpasm_quic_max_datagram) when capacity holds that. (4d) Before sealing anything it keeps AES-GCM's
 * confidentiality limit (RFC 9001 6.6): it updates the keys as the limit nears, and when no update
 * can go in time it closes the connection with AEAD_LIMIT_REACHED, its CONNECTION_CLOSE in this
 * burst - the last 64 packets under an AES-GCM key are a CONNECTION_CLOSE's alone, so data waits
 * there rather than spend them, however many packets one call seals. Footgun: this call has no
 * events array, so that close's CLOSED event comes with the next
 * httpasm_quic_receive or _expire - httpasm_quic_deadline answers 0 until it is told. (5a) What is
 * owed again goes first in its space: CRYPTO octets and stream data declared lost (or reclaimed by a
 * probe timeout) before new ones, and a space that owes probe timeout probes sends them - its own
 * content, or a PING when it has none - ack-eliciting, within the amplification limit like any
 * packet. (5b) The active path's datagrams stay within the congestion window - one goes only when
 * the octets in flight and its full size fit, so a call may answer 0 with data waiting, which the
 * acknowledgments that come let go - and within the pacer's allowance, whose time
 * httpasm_quic_deadline names while it holds something back; past both go a datagram of ACK frames
 * alone (RFC 9002 7, 7.7-4), PTO probes (7.5), a close, and the one datagram a recovery period's
 * start lets past the window (B.6). A DPLPMTUD probe is held to both like data. (M4 step 12a) A packet
 * number space never sends 2^62 - 1 (RFC 9000 12.3-10#2): reaching it, the connection drains at once,
 * nothing more sent - no CONNECTION_CLOSE either - and its CLOSED (INTERNAL_ERROR, no flags) comes
 * with the next call, as the AEAD limit's close's. */
int64_t httpasm_quic_send(httpasm_quic_connection *c, uint8_t *out, size_t capacity, uint64_t now,
                          httpasm_quic_burst *burst);
```

<a id="httpasm_quic_deadline"></a>

### `httpasm_quic_deadline`

```c
/* The time the connection next needs httpasm_quic_expire (an ACK owed, (4c) a path's validation or
 * DPLPMTUD timer, (4d) the idle timeout's end or the previous key generation's, (M4 step 12a) a sender
 * held by flow control saying so again - half the idle timeout on, nothing in flight -, (5a) the loss
 * detection timer - a loss by time, or the probe timeout -, the close's end), 0 while events wait
 * that an earlier call's array had no room for, or UINT64_MAX for none. An ACK an expire made due is
 * no timer: the next httpasm_quic_send takes it (and while the active path waits for an ID of the
 * peer's, nothing can be sent there). (5a) A time in the past is due at once - a server whose
 * amplification limit a datagram just lifted may find its probe timeout passed already. (5b) While
 * the pacer holds something back, the time it lets it go: httpasm_quic_expire has nothing to run
 * for it, and the httpasm_quic_send after it sends what the pacer now allows. */
uint64_t httpasm_quic_deadline(const httpasm_quic_connection *c);
```

<a id="httpasm_quic_expire"></a>

### `httpasm_quic_expire`

```c
/* Runs the timers due at now and gives the events that waited; reports events as
 * httpasm_quic_receive does. (4d) The idle timeout (RFC 9000 10.1): the smaller of the two sides'
 * non-zero max_idle_timeout (ours alone until the peer's parameters come; none when both are 0),
 * never under three PTOs (10.1-4), counted from the last packet taken or the first ack-eliciting
 * packet sent after it (10.1-2); when it runs out the connection ends at once and silently - nothing
 * is sent - with CLOSED and HTTPASM_QUIC_EF_IDLE, and is closed (wipe it). Footgun: an idle
 * application keeps a connection only by sending (httpasm_quic_ping), never by calling more often -
 * though (M4 step 12a) a sender that flow control holds keeps it by itself: with nothing in flight,
 * half the idle timeout after the timer's start its STREAM_DATA_BLOCKED or DATA_BLOCKED goes again at
 * the limit it waits at (RFC 9000 4.1-10#2), and the peer's acknowledgment restarts both timers.
 * (5a) The loss detection timer (RFC 9002 6): packets declared lost by time are sent again; a probe
 * timeout owes probes - two in the space whose timeout ran out, one in each other space with packets
 * in flight, each carrying the oldest unacknowledged packets' content - and doubles the next period,
 * until an acknowledgment comes (a client keeps the doubling until it knows the server validated its
 * address). The probes go with the next httpasm_quic_send: call it after this. */
int64_t httpasm_quic_expire(httpasm_quic_connection *c, uint64_t now, httpasm_quic_event *events,
                            size_t capacity);
```

<a id="httpasm_quic_close"></a>

### `httpasm_quic_close`

```c
/* Closes the connection with an error (application non-zero: an application's, CONNECTION_CLOSE
 * 0x1d; else a transport's, 0x1c) and a reason (NULL: none; at most 512 octets kept, a longer one
 * cut before the UTF-8 character the cut would split): its CONNECTION_CLOSE goes out with the
 * next httpasm_quic_send - before the handshake is confirmed in every packet type it can send, an
 * application's turned into APPLICATION_ERROR without its reason in Initial and Handshake packets
 * (RFC 9000 10.2.3) - and again for each packet that comes while it closes, then it closes: three
 * probe timeouts on (10.2), counted from the next httpasm_quic_send or httpasm_quic_expire, for this
 * call brings no time. A reason that does not fit a packet's room is left out of it. Returns 0, or -1
 * when already closing or closed, or for an error of 2^62 or more (no variable-length integer holds
 * it). */
int httpasm_quic_close(httpasm_quic_connection *c, uint64_t error, int application,
                       const uint8_t *reason, size_t length);
```

<a id="httpasm_quic_state"></a>

### `httpasm_quic_state`

```c
/* The connection's state (HTTPASM_QUIC_STATE_*). */
int httpasm_quic_state(const httpasm_quic_connection *c);
```

<a id="httpasm_quic_scid"></a>

### `httpasm_quic_scid`

```c
/* Our handshake's connection ID (sequence 0: the first one the peer addresses; 4c's later IDs come
 * as NEW_ID events): *cid and its octets. */
size_t httpasm_quic_scid(const httpasm_quic_connection *c, const uint8_t **cid);
```

<a id="httpasm_quic_session_save"></a>

### `httpasm_quic_session_save`

```c
/* A client's: the session of ticket `index` (of a SESSION event's count) with the server's
 * transport parameters and version - what 0-RTT must remember (RFC 9000 7.4.1) - into
 * out[0..capacity), for a later httpasm_quic_connect's tls->session. The tickets are TLS's
 * pending ones (httpasm_tls13_session_save), forgotten when the connection takes more CRYPTO
 * data. Footgun: a ticket's octets are read where they came - in the datagram the SESSION event's
 * httpasm_quic_receive was given (or the connection's own reassembly of CRYPTO data) - so save
 * each when its SESSION event comes, before that datagram's memory is reused or freed: saved
 * later, the session carries whatever that memory holds by then, a ticket no server opens (the
 * handshake goes full, its 0-RTT refused). Returns its octets; -1 for no such ticket, a server
 * connection, or no room. Footgun: the session holds a PSK, a secret: keep it as you keep keys. */
int64_t httpasm_quic_session_save(const httpasm_quic_connection *c, size_t index, uint8_t *out,
                                  size_t capacity);
```

<a id="httpasm_quic_send_retry"></a>

### `httpasm_quic_send_retry`

```c
/* A server's stateless Retry (RFC 9000 8.1.2, 17.2.5) for a client's first datagram whose
 * header is `received`, on path, at now: a fresh connection ID of config->cid_length octets and a
 * token sealed under config->token_key (the address, the time, the client's original IDs), the
 * Retry built (httpasm_quic_retry) into out[0..capacity). Returns its octets, or -1 (send
 * nothing): a client's configuration, no token key, not an Initial, a Destination ID under 8
 * octets (no client's first Initial: RFC 9000 7.2) or past 20, no path, a random source that
 * fails, or no room. */
int64_t httpasm_quic_send_retry(const httpasm_quic_config *config,
                                const httpasm_quic_header_view *received,
                                const httpasm_quic_path *path, uint64_t now, uint8_t *out,
                                size_t capacity);
```

<a id="httpasm_quic_send_refusal"></a>

### `httpasm_quic_send_refusal`

```c
/* (M4 step 12a) A server's stateless refusal of a new connection (RFC 9000 5.2.2-5: "If a server
 * refuses to accept a new connection, it SHOULD send an Initial packet containing a
 * CONNECTION_CLOSE frame with error code CONNECTION_REFUSED") for a client's first datagram whose
 * header is `received`: an Initial to the client's Source ID from a fresh ID of config->cid_length
 * octets, in the received version, under the server's Initial key of the client's Destination ID,
 * carrying CONNECTION_CLOSE 0x1c with CONNECTION_REFUSED - its client ends at once (CLOSED with
 * that error) rather than sending its Initial again into silence. It elicits nothing, so it goes
 * as it is, 31 to 71 octets: far smaller than the Initial it answers, no amplifier; still, a server
 * answering floods sends it within a budget (the driver's stateless reply bucket). Returns its
 * octets, or -1 (send nothing): a client's configuration, not an Initial, a Destination ID under 8
 * octets or past 20, a version whose Initial keys the library cannot make, a random source that
 * fails, or no room. */
int64_t httpasm_quic_send_refusal(const httpasm_quic_config *config,
                                  const httpasm_quic_header_view *received, uint8_t *out,
                                  size_t capacity);
```

<a id="httpasm_quic_set_token"></a>

### `httpasm_quic_set_token`

```c
/* A client's: the token its Initial packets carry - a NEW_TOKEN event's from an earlier
 * connection to the same server (RFC 9000 8.1.3), which lets that server skip a Retry - copied in;
 * before the connection's first httpasm_quic_send; one given before is replaced. Returns 0, or -1
 * for a server's connection, a token longer than HTTPASM_QUIC_TOKEN_MAX (1,024) octets, or a
 * connection that sent already or has ended. */
int httpasm_quic_set_token(httpasm_quic_connection *c, const uint8_t *token, size_t length);
```

<a id="httpasm_quic_stream_open"></a>

### `httpasm_quic_stream_open`

```c
/* (4b) Opens a stream of ours - bidirectional, or unidirectional when unidirectional is non-zero -
 * and returns its ID (RFC 9000 2.1: a client's 0, 4, 8 ... and 2, 6, 10 ...; a server's 1, 5 ...
 * and 3, 7 ...). The peer learns of it when it is first written to. Returns -1 when the peer's
 * limit is reached (a STREAMS_BLOCKED goes, and the STREAMS event says when more may open; a
 * client before the handshake completes knows no limit - 0 - unless it resumes with 0-RTT, which
 * uses the limits it remembers), when every slot of config.streams is in use, or when the
 * connection is closing or closed. */
int64_t httpasm_quic_stream_open(httpasm_quic_connection *c, int unidirectional);
```

<a id="httpasm_quic_stream_write"></a>

### `httpasm_quic_stream_write`

```c
/* (4b) Queues data[0..length) on stream - ours, or a bidirectional one the peer opened - after
 * what was written before, and a FIN after it when fin is non-zero (nothing may be written after
 * a FIN). The octets are NOT copied: they must stay as they are until an ACKED event's count
 * passes them, the stream's side is reset (httpasm_quic_stream_reset, a STOP_SENDING event) or the
 * connection closes. (M5's client, C4b) Octets that lie in memory right behind the last write's join
 * it: a caller that fills one buffer in many small writes takes one of config.segments, however many
 * they are. length may be 0 with fin. Returns 0, or -1: an unknown or ended stream, the
 * peer's unidirectional stream (receive-only), a FIN or a reset already, every segment in use
 * (config.segments: an ACKED event frees them), more than 2^62 - 1 octets written in all, length 0
 * without fin, or a connection closing or closed. */
int httpasm_quic_stream_write(httpasm_quic_connection *c, uint64_t stream, const uint8_t *data,
                              size_t length, int fin);
```

<a id="httpasm_quic_streams_left"></a>

### `httpasm_quic_streams_left`

```c
/* (M5's client, C4a) How many streams of ours - bidirectional, or unidirectional when unidirectional
 * is non-zero - may be opened now: what is left of the peer's MAX_STREAMS, or the slots left of
 * config.streams (both kinds share them) when those are fewer. 0 when none may, before the peer's
 * limits are known (a client's handshake without 0-RTT), or once the connection is closing. For a
 * pool choosing a connection: asking changes nothing, where an httpasm_quic_stream_open that fails
 * at the peer's limit tells the peer so (STREAMS_BLOCKED). */
uint64_t httpasm_quic_streams_left(const httpasm_quic_connection *c, int unidirectional);
```

<a id="httpasm_quic_stream_detach"></a>

### `httpasm_quic_stream_detach`

```c
/* (M5's client, C4a) Detaches stream from the caller's buffers: the octets written to it and not
 * acknowledged yet - what the connection may still read, to send them or to send them again - are
 * copied, in order, into copy[0..capacity), and the stream reads them there from now on. Every
 * buffer written to it before is the caller's again when this returns; copy is the stream's
 * instead, on a buffer's terms: until an ACKED event's count passes its octets, the side is reset,
 * or the connection closes. For a caller that lent a buffer and must give it back before the peer
 * acknowledged it all - a client whose answer came first -, where resetting the stream would lose
 * what is still on its way. The writes copied become one, so the segments they took
 * (config.segments) are free for more. Returns the octets not acknowledged (0: nothing to keep,
 * copy is not used), or -1, nothing changed: an unknown stream, one with no sending side or whose
 * side was reset or done, a connection closing or closed, or a copy too small. With copy NULL it
 * changes nothing and returns that count - the room to get. */
int64_t httpasm_quic_stream_detach(httpasm_quic_connection *c, uint64_t stream, uint8_t *copy,
                                   size_t capacity);
```

<a id="httpasm_quic_stream_consumed"></a>

### `httpasm_quic_stream_consumed`

```c
/* (4b) Tells the connection the caller is done with `octets` more of stream's data (in the order
 * STREAM events gave it). This is what opens flow control: the stream's window and the
 * connection's move on with what is consumed, not with what arrived (MAX_STREAM_DATA and MAX_DATA
 * go once half a window is consumed). A stream the peer finished leaves its slot only once
 * consumed to its end. Once the stream's receiving part was reset (a STREAM_RESET event: the
 * receive that told it took the reset before the caller saw any of its events) or stopped
 * (httpasm_quic_stream_stop), every octet of it counts consumed already: a call for it changes
 * nothing and answers 0 while the stream is known - and such a stream may be gone by the time the
 * caller looks (its last event told), when the call answers -1. Returns 0, or -1: an unknown or
 * ended stream, our unidirectional one (send-only), octets past what was delivered, or a
 * connection closing or closed. */
int httpasm_quic_stream_consumed(httpasm_quic_connection *c, uint64_t stream, uint64_t octets);
```

<a id="httpasm_quic_stream_reset"></a>

### `httpasm_quic_stream_reset`

```c
/* (4b) Abandons sending on stream with application error `error` (RESET_STREAM, RFC 9000 3.1,
 * 19.4): what was not sent is never sent, and every buffer written to it is the caller's again
 * when this returns. Returns 0, or -1: an unknown stream, the peer's unidirectional one, a side
 * already reset or whose FIN was acknowledged, an error of 2^62 or more, or a connection closing
 * or closed. */
int httpasm_quic_stream_reset(httpasm_quic_connection *c, uint64_t stream, uint64_t error);
```

<a id="httpasm_quic_stream_stop"></a>

### `httpasm_quic_stream_stop`

```c
/* (4b) Asks the peer to stop sending on stream (STOP_SENDING with application error `error`, RFC
 * 9000 3.5, 19.5): from now on what comes on it is discarded - its flow control credit given back
 * - and no more events come for it; its end, by FIN or the peer's reset, ends it quietly. Returns
 * 0, or -1: an unknown stream, our unidirectional one, one stopped already or whose data all came
 * or that the peer reset, an error of 2^62 or more, or a connection closing or closed. */
int httpasm_quic_stream_stop(httpasm_quic_connection *c, uint64_t stream, uint64_t error);
```

<a id="httpasm_quic_stream_priority"></a>

### `httpasm_quic_stream_priority`

```c
/* (4b) Sets stream's urgency (RFC 9000 2.3; RFC 9218's scale, 0 first to 7 last, 3 by default):
 * packets carry the most urgent streams with something to send, round-robin among equals.
 * HTTPASM_QUIC_DATAGRAMS as stream sets the DATAGRAM frames' urgency (RFC 9221 5.1; 3 by default;
 * at equal urgency datagrams go before streams). Returns 0, or -1 for an unknown stream or an
 * urgency over 7. */
int httpasm_quic_stream_priority(httpasm_quic_connection *c, uint64_t stream, uint32_t urgency);
```

<a id="httpasm_quic_datagram_send"></a>

### `httpasm_quic_datagram_send`

```c
/* (4b) Queues data[0..length) as one DATAGRAM frame (RFC 9221), copied into the connection's queue
 * (config.datagram_room) and sent once - lost with its packet, never sent again. Returns its number
 * (0, 1, 2 ... in this connection's order), or -1: no queue, no max_datagram_frame_size from the
 * peer (a client in 0-RTT uses the one it remembers: RFC 9221 3), a frame - type, length and data -
 * larger than that or than a 1-RTT packet of the active path holds whatever the peer's ID (4c: its
 * PLPMTU less 41 octets - 1,159 at 1,200), no room left in the queue, or a connection closing or
 * closed. Footgun: one queued for a larger path that the connection then left (a migration starts
 * the new path at 1,200 octets) is dropped unsent, as RFC 9221 5 lets a sender. */
int64_t httpasm_quic_datagram_send(httpasm_quic_connection *c, const uint8_t *data, size_t length);
```

<a id="httpasm_quic_probe"></a>

### `httpasm_quic_probe`

```c
/* (4c) A client validates path - a new local address (another socket) toward the server, or the
 * server's address from another local one - without moving to it (RFC 9000 9.1): PATH_CHALLENGE
 * frames go on it, in 1,200-octet datagrams, sent with an ID of the server's not used before; a
 * PATH_VALIDATED event tells the outcome. A validated path stays ready for httpasm_quic_migrate.
 * now is the caller's clock, as the other calls take it: the validation's challenges and its end
 * (three PTOs of an unknown path at least, RFC 9000 8.2.4) are timed from it. Returns 0 (also when it
 * is validated or being validated already), or -1: a server, a connection not connected with its
 * handshake confirmed (RFC 9000 9-2), the server using zero-length IDs (9.5-7), a new local address
 * after the server's disable_active_migration (9-3#1; until the client moved to the server's
 * preferred address, which frees it: 18.2-4.30.1), no unused ID of the server's (it gives them by
 * NEW_CONNECTION_ID: 9.5-3), every path slot in use, the active path itself, or NULL. */
int httpasm_quic_probe(httpasm_quic_connection *c, const httpasm_quic_path *path, uint64_t now);
```

<a id="httpasm_quic_migrate"></a>

### `httpasm_quic_migrate`

```c
/* (4c) A client moves to path (RFC 9000 9.2): every packet goes there from now on - bursts name it -
 * with an ID of the server's not used there before (9.5); the RTT estimate starts again (9.4). A path
 * not validated yet (httpasm_quic_probe's validated one moves at once) is validated now, timed from
 * now; its failure moves back to the path left (MIGRATED with EF_REVERTED). Returns 0 (also when path
 * is the active one), or -1 for what httpasm_quic_probe refuses. */
int httpasm_quic_migrate(httpasm_quic_connection *c, const httpasm_quic_path *path, uint64_t now);
```

<a id="httpasm_quic_max_datagram"></a>

### `httpasm_quic_max_datagram`

```c
/* (4c) The largest datagram the active path carries now: DPLPMTUD's PLPMTU (RFC 8899 4.4), 1,200
 * octets until a probe raises it - (5e) and again after a black hole -, config.mtu less the IP and
 * UDP headers at most. */
size_t httpasm_quic_max_datagram(const httpasm_quic_connection *c);
```

<a id="httpasm_quic_idle_timeout"></a>

### `httpasm_quic_idle_timeout`

```c
/* (M5's client, C4a) The idle timeout in force, in microseconds (RFC 9000 10.1): the smaller of the
 * two sides' non-zero max_idle_timeout - ours alone until the peer's parameters came with the
 * handshake -, or 0 when neither has one. A connection quiet this long ends at both sides without a
 * word (never sooner; httpasm_quic_expire's raise to three probe timeouts may make it later), so a
 * request sent near its end may reach a server that has let the connection go: use a quieter
 * connection no closer to it than a second or so, and httpasm_quic_ping well before it to keep one. */
uint64_t httpasm_quic_idle_timeout(const httpasm_quic_connection *c);
```

<a id="httpasm_quic_update_keys"></a>

### `httpasm_quic_update_keys`

```c
/* (4d) Our key update (RFC 9001 6): from the next packet on, 1-RTT packets go under the next
 * generation of keys, its Key Phase bit flipped; the peer answers in kind, and the connection reads
 * both generations for three PTOs. The connection updates by itself before AES-GCM's 2^23 packets
 * under one key (6.6), and follows the peer's updates; a call is for an application that wants fresh
 * keys sooner. now is the caller's clock. Returns 0, or -1: not connected, the handshake not
 * confirmed (6.1-5#1), and - after an update - no packet of the new generation acknowledged yet
 * (6.1-5#2), within three PTOs of the acknowledgment that confirmed it (6.5-6), or the previous
 * generation still read (one update in flight at a time); the first update needs the confirmation
 * alone. Footgun: the refusals are timing, not failure: try again after a few round trips. */
int httpasm_quic_update_keys(httpasm_quic_connection *c, uint64_t now);
```

<a id="httpasm_quic_ping"></a>

### `httpasm_quic_ping`

```c
/* (4d) A PING in the next 1-RTT packet (RFC 9000 10.1.1, 10.1.2): ack-eliciting, so the peer's
 * acknowledgment shows it is still there, and both idle timers start again - how an application
 * keeps a quiet connection (send one well within the idle timeout: a PING sent close to its end may
 * arrive after the peer's timer ran out, 10.1.2). Not resent when lost: ask again. Returns 0, or -1
 * when not connected (closing, closed, or the handshake not complete). */
int httpasm_quic_ping(httpasm_quic_connection *c);
```

<a id="httpasm_quic_wipe"></a>

### `httpasm_quic_wipe`

```c
/* Wipes the connection's secrets - its keys, TLS's - and what its memory kept of anybody's data (stream data that came out of order,
 * datagrams, the handshake's octets, a token, the close's reason), and leaves it closed. Of its memory only what was written: numbers and
 * pointers stay - when packets went, how far a stream was -, so whoever gives the memory to somebody who must not learn those zeroes it. */
void httpasm_quic_wipe(httpasm_quic_connection *c);
```
