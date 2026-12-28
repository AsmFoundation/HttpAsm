# QUIC in HttpAsm

HttpAsm's QUIC is RFC 9000's transport over TLS 1.3's QUIC mode (RFC 9001), with RFC 9002's loss recovery and
congestion control, versions 1 and 2, both roles. Like the TLS engine it does no I/O: the caller owns the
socket, the clock and the memory, and the connection is a state machine fed datagrams and asked for packets.

## The contract

| Call | When | What it does |
|---|---|---|
| `httpasm_quic_connect` / `httpasm_quic_accept` | a client starts; a server takes a client's first datagram | the connection made in the caller's memory, its first flight queued |
| `httpasm_quic_receive` | a datagram came | its packets opened in place; what happened reported as events |
| `httpasm_quic_send` | after every receive and expire, until it answers 0 | the packets due now, written as one burst of equal-sized datagrams on one path |
| `httpasm_quic_deadline` | after every call | when the connection next needs `httpasm_quic_expire` |
| `httpasm_quic_expire` | at that time | the timers due run; waiting events delivered |

Times are microseconds on one monotonic clock, the caller's. A connection's memory is sized by its
configuration (`httpasm_quic_config_init` writes `config.memory`): the connection's own structure is 9,024
octets, and the rest - packets in flight, stream slots, reassembly, datagrams - follows the configuration's
numbers. It never grows but for one thing: stream data that waits past a gap may take more, for as long as
it waits, from the source `config.room` names (see [Streams](streams.md)). A third of it is the handshake's alone.
The library's server lends that part to one connection after another (see
[Memory and threads](../memory-and-threads.md#a-servers-buffers)).

Events carry what the application needs: the handshake's end (CONNECTED, with resumption and 0-RTT's
outcome), stream data in order, resets, acknowledgments of what was written, the peer's stream credit,
datagrams, connection IDs to route, path changes, and the end (CLOSED, with the error and who closed).

## The parts

| Page | RFCs | Core files |
|---|---|---|
| [Packets and frames](packets-and-frames.md) | RFC 9000 12, 16, 17, 19; RFC 9221 | `quic_wire.asm`, `quic_packet.asm`, `quic_frame.asm`, `quic_params.asm` |
| [The handshake](handshake.md) | RFC 9000 7, 8; RFC 9001 4 | `quic_crypto.asm`, `quic_conn.asm` |
| [Streams and flow control](streams.md) | RFC 9000 2-4; RFC 9221 | `quic_stream.asm`, `quic_flow.asm`, `quic_recv.asm` |
| [Connection IDs, paths and migration](paths.md) | RFC 9000 5.1, 8.2, 9; RFC 8899 | `quic_cid.asm`, `quic_path.asm` |
| [Loss recovery](loss-recovery.md) | RFC 9002 5, 6; RFC 9000 13 | `quic_loss.asm`, `quic_ack.asm`, `quic_send.asm` |
| [Congestion control](congestion-control.md) | RFC 9002 7; RFC 9438; RFC 9406; RFC 9959 | `quic_cc.asm`, `quic_resume.asm` |
| [Packet protection](packet-protection.md) | RFC 9001 5, 6, 9.5 | `quic_protect.asm`, `quic_rekey.asm` |
| [Closing, idling and key updates](lifetime.md) | RFC 9000 10; RFC 9001 6 | `quic_conn.asm`, `quic_rekey.asm` |
| [The datapath](datapath.md) | - | the library's `udp.asm`, `quic_driver.asm`, `xdp.asm` (AF_XDP); `quic_steer.asm`, `xdp_frame.asm`, `xdp_program.asm` |
| [Versions](versions.md) | RFC 8999; RFC 9368; RFC 9369; RFC 9287 | `quic_packet.asm`, `quic_conn.asm` |

## The configuration

One `httpasm_quic_config` serves every connection made from it: the role, the TLS configuration, the
transport parameters, the versions, the connection ID length and steering, the random source, a server's
reset and token keys, the congestion controller and slow start, the packets in flight (`flight`, 256 by
default), the stream slots and buffers, Careful Resume's settings. `httpasm_quic_config_init` checks it
whole and writes the defaults it stands for, so a caller reads back what a zero meant.

## Not built

Multipath QUIC (RFC 10069) is out of this milestone. The client does not follow a server's preferred address: its
socket is connected to the server's address (see [Interop](../../proof/interop.md), where the QUIC interop runner's
connection migration case shows it).
