# Congestion control

Every congestion controller the RFCs define is built, with pacing and ECN. The default is the one that
measured best.

## The controllers

| `config.cc` | Controller | Its slow start (`config.slow_start` 0) |
|---|---|---|
| `HTTPASM_QUIC_CC_CUBIC` (the default) | CUBIC (RFC 9438): a loss cuts the window to 0.7, then a cubic climb back to where the loss came and past it, never slower than Reno's - for paths with a large bandwidth-delay product | HyStart++ (RFC 9406) |
| `HTTPASM_QUIC_CC_NEWRENO` | NewReno (RFC 9002 7): a loss halves the window | RFC 9002's: every octet acknowledged grows the window until the first loss or ECN-CE |

**HyStart++** leaves the first slow start early when a round trip's least RTT rises 4-16 ms over the last
one's, through five rounds of Conservative Slow Start (a quarter the growth) that a falling RTT undoes: less
overshoot and loss on deep buffers. A later slow start is the standard one.

Both controllers:

- **hold the octets in flight to the window,** and to `config.flight` packets (256 by default: 256 datagrams
  of 1,200 octets carry 30 Mbit/s over an 80 ms round trip at most - size it to the path's bandwidth times its
  round trip, plus the bottleneck's queue);
- **start a recovery period** on a loss or an ECN-CE count, cutting the window once per period;
- **take the window to its minimum on persistent congestion** (RFC 9002 7.6);
- **grow it only while the application keeps it full** (7.8).

Past the window go only a datagram of ACK frames, probe-timeout probes, a close, and the one datagram a
recovery period's start allows (RFC 9002 B.6).

## How the default was chosen

A deterministic network simulator ran every controller and slow start over 216 network cells - rate, round
trip, loss, queue depth, and competition from other flows - 2,592 runs in all (2026-12-07). **CUBIC with
HyStart++ reached 0.986 of each cell's best, NewReno 0.857.** The same work found the window held at 256
packets, and made the packets in flight the caller's to size.

## The pacer

A bucket of octets filled at 1.25 windows per smoothed RTT spreads each window over the round trip. A burst
is at most the initial window - except **on a path under 1 ms, where a burst may hold 1 ms of the pacing rate, a GSO
train (65,535 octets) at most**, Linux TCP's own burst size, as RFC 9002 7.7
lets a sender that knows the path can absorb it. A datagram held back names the time it may go
(`httpasm_quic_deadline`), at least 1 ms of the rate, so a fast connection wakes about a thousand times a
second, not once a packet.

The 1 ms rule was chosen from four measured options (2026-12-10). On loopback, with 1 MiB answers and four
workers, it took the server's CPU from 1.636 ns an octet to 0.861 and its throughput from 1,625 to 3,486 MB/s.
The same rule on every path took a simulated 1 Gbit/s, 20 ms path with a shallow queue from 891 Mbit/s to 231,
so wide-area paths - fast ones included - keep the initial window.

What counts is the path's **least** RTT, as in Linux's TCP since 5.18 (2026-12-23; the smoothed one before). A receiver
that has room for more than its thread has read yet holds milliseconds of octets, and the smoothed RTT takes that queue for
distance: a sender on the same host then paced its uploads 10 datagrams at a time. By the least RTT a 1 MiB upload cost the client 19%
less CPU on one core, and a fifth more of them went a second. A smoothed RTT of 20 ms closes the gate all the same: the path may have
grown long under addresses that stayed, as a tunnel's does when its outer path moves.

## ECN

Each path's first ten packets go marked ECT(0); marking goes on only once the peer's ACK_ECN counts proved
the path and the peer carry it (RFC 9000 13.4, appendix A.4). A validation that fails, or every marked packet
of the test lost, ends marking on the path. CE marks count as congestion. A caller that cannot set the ECN
field sends unmarked: the peer's counts then fail the test, and marking stops by itself.

## Careful Resume

A server with `HTTPASM_QUIC_CF_RESUME` (RFC 9959) observes what one round trip delivers to the client and
the least round trip, and seals the observation into its NEW_TOKEN tokens, bound to the client's address. A
client's next connection that brings such a token, from the same address to the same server address, within
`resume_lifetime` (five minutes by default), and the first such at a time (a shared claims register), starts
at the initial window as any does. Once that first flight is acknowledged without congestion and the round
trip still matches, the first time congestion control holds data back, the window jumps to half the
observation (paced at the window per round trip), the jump is validated by its acknowledgments, and the
window retreats below half of what was delivered at the first sign of congestion. The client needs nothing.

## Proven by

The registry's rows of RFC 9002 7, RFC 9438, RFC 9406 and RFC 9959; mutation rounds (196 mutants for 5b); the
simulator; OpenSSL 3.5.9's QUIC with the window in force.
