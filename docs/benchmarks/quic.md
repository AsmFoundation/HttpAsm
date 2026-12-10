# QUIC and HTTP/3

## The flagship goal

HTTP/3's server CPU per octet at or below HTTP/2 over TLS's, with large answers (`flagship.sh`: 4 workers on CPUs 0-3,
the load on 8-15, 1 MiB answers, GRO on).

| Measured | HTTP/3's CPU per octet over HTTP/2's |
|---|---:|
| Before milestone 4's step 10 (build 89e6b5eb): large answers | 4.8x (2.35-2.58 ns an octet against 0.49-0.54) |
| The same: small answers | 0.94-0.97x |
| `flagship.sh`, each server's own, before step 10's levers | 3.72, 3.93 |
| `flagship.sh`, after them (2026-12-10) | **1.70, 2.06** |

**Not reached yet.** What moved it (2026-12-09/10, the A/A of `flagship-ab.sh` at 1.014 and 1.023):

| Lever | Before | After |
|---|---:|---:|
| The pacer's bursts past the initial window on paths under 1 ms of RTT: server CPU, ns an octet | 1.636 | 0.861 |
| The same: MB/s | 1,625 | 3,486 |
| UDP datagrams a MiB, both ends | 131-135 | 30.5 |
| callgrind's instructions an octet (per-packet hints, the batched masks) | 6.714 | 6.379 |
| A seal's header protection, 1,445-octet packets | 4.8% of the seal | 1.0% |
| Acknowledging every 10th packet instead of every 2nd (not taken) | - | 1.008, 0.983: nothing |

The burst rule is gated by the round trip because the simulator showed the ungated one taking a 1 Gbit/s, 20 ms path
with a shallow queue from 891 Mbit/s to 231.

## Packet protection

**2026-12-06**, against OpenSSL 3.5.9 doing the same work the way QUIC stacks on libcrypto do (one EVP call a packet for
each mask, an EVP AEAD a packet), each output checked against HttpAsm's first. Masks for n packets of a GSO burst:

| Case | v3 | v1 | OpenSSL 3.5.9 | |
|---|---:|---:|---:|---|
| AES-128 mask, 1 packet | 14.3 ns | 561 ns | 17.0 ns | 1.19x |
| AES-128 masks, 64 packets | 128 ns | 3,877 ns | 1,051 ns | 8.2x |
| ChaCha20 masks, 64 packets | 1,597 ns | 3,712 ns | 8,938 ns | 5.6x |
| seal, AES-128-GCM, 1,200 octets | 237 ns | 9,752 ns | 403 ns | 1.70x |
| seal, ChaCha20-Poly1305, 1,200 octets | 1,129 ns | 1,651 ns | 1,384 ns | 1.25x |

**The length-oblivious open** (2026-12-10; the receive path's since step 10e - nothing timed by the packet number's
length, the tag checked before anything is decrypted):

| Case | step by step | length-oblivious | OpenSSL 3.5.9 |
|---|---:|---:|---:|
| AES-128-GCM, 50 octets | 117.6 ns | 132.7 ns | 173.5 ns |
| AES-128-GCM, 1,200 octets | 249.1 ns | 301.9 ns | 377.9 ns |
| ChaCha20-Poly1305, 50 octets | 365.0 ns | 385.1 ns | 556.3 ns |
| ChaCha20-Poly1305, 1,200 octets | 1,144 ns | 1,267 ns | 1,412 ns |

The ChaCha20-Poly1305 row's 1,267 is after Poly1305 four blocks a step in AVX2 (1,463 before: three processes, 1.148 to
1.158x faster). The length-oblivious open beats OpenSSL's open in both suites.

## The QUIC handshake

**2026-12-06:** a whole QUIC handshake, client and server, through `httpasm_tls13_quic_*` against OpenSSL 3.5.9's
interface for third-party QUIC stacks, each through memory:

| Case | best | v1 | OpenSSL 3.5.9 | |
|---|---:|---:|---:|---|
| X25519, ECDSA P-256 | 179 µs | 236 µs | 508 µs | 2.83x |
| X25519MLKEM768, ECDSA P-256 | 217 µs | 411 µs | 676 µs | 3.11x |
| resumption, X25519 | 105 µs | 157 µs | 318 µs | 3.03x |

## The backends

**2026-12-08** (`quic.sh`, 4 workers, 5 rounds of 10 s): the server's CPU a request, medians.

| Scenario | epoll | io_uring (two processes) |
|---|---:|---:|
| small, the load sleeping | 1.04 µs | 1.08, 1.02 µs |
| small, the load spinning | 0.83 µs | 0.84, 0.83 µs |
| 1 MiB, the load sleeping | 1,914 µs | 1,505, 1,441 µs |
| 1 MiB, the load spinning | 1,533 µs | 1,426, 1,429 µs |

epoll stays the default: small requests cost the same, and TCP stays 6-9% cheaper on epoll. Against epoll, the
sleeping load slept about three times as often (23.7 against 8.8 and 7.9 times a 1 MiB answer), each sleep a wake-up
the server's send pays for.

## AF_XDP's copy mode

**2026-12-10** (`xdp.sh`, 15 paired rounds) - on another machine than this section's others: a VM of 16 vCPUs on a
Xeon with AVX-512, Debian 13, Linux 6.12, as root. The server (4 workers) and 8 HTTP/3 loads of 4 x 16 MB, each in a
network namespace of its own over a veth pair; the server's CPU time an octet of the answers, with its AF_XDP datapath
in copy mode (the only mode veth has) and without it.

| Path | Server CPU, ns an octet (median) | MB/s (median) |
|---|---:|---:|
| The kernel's UDP | 4.32 | 496 |
| AF_XDP, copy mode | 4.98 | 415 |

The paired median: copy mode costs 1.10x the kernel's path, 14 rounds of 15 above 1 (two runs minutes before: 1.35x
and 1.24x). So copy mode stays a test switch, and the datapath is for cards with AF_XDP zero-copy alone - whose speed is
unmeasured, since no machine here has one on a spare port. Measured before the datapath was written, bare datagram
sends in copy mode cost 5.5 times the kernel's CPU an octet, GSO's trains lost; serving HTTP/3, the QUIC stack's own
work is most of an octet's cost either way.

## Congestion control

**2026-12-07:** not a timing - the deterministic simulator's 216 cells (rate 5, 20 or 100 Mbit/s; round trip 10, 40 or
160 ms; loss 0, 0.1% or 1%; a queue of 1 or 4 bandwidth-delay products; alone, in a pair, against NewReno, against
CUBIC), three seeds each, 2,592 runs. The score, fixed before the run: the geometric mean of each cell's goodput over
the cell's best.

| Configuration | Score | 1 MiB startup | Fairness in a pair | Queue delay |
|---|---:|---:|---:|---:|
| NewReno | 0.857 | 0.915 | 0.937 | 40.5 ms |
| NewReno + HyStart++ | 0.845 | 0.920 | 0.940 | 41.8 ms |
| CUBIC | 0.985 | 0.986 | 0.931 | 58.4 ms |
| **CUBIC + HyStart++** | **0.986** | **0.994** | 0.927 | 55.0 ms |

CUBIC's lead grows with the rate (1.11x at 5 Mbit/s, 1.18x at 100) and the round trip (1.07x at 10 ms, 1.28x at 160);
HyStart++ cut slow start's drops in deep queues by three quarters.
