# TLS

## In process

**2026-12-01** (`bench.sh`'s `tls` suite): the library's server and client through memory, OpenSSL's through memory
BIOs, one thread, 41 rounds. A handshake is both sides' whole work and the client's taking of two tickets; a records case
moves 64 KiB in 16 KiB records. The last column is the paired ratio against OpenSSL 3.5.9.

| Case | v3 | v1 | OpenSSL 3.5.9 | OpenSSL 3.0.13 | |
|---|---:|---:|---:|---:|---|
| handshake, X25519, ECDSA P-256 | 191 µs | 296 µs | 577 µs | 756 µs | 3.0x |
| handshake, X25519MLKEM768, ECDSA P-256 | 227 µs | 465 µs | 732 µs | - | 3.2x |
| handshake, X25519, RSA-2048 | 707 µs | 1,583 µs | 1,213 µs | 1,457 µs | 1.71x |
| resumption, X25519 | 114 µs | 200 µs | 326 µs | 377 µs | 2.9x |
| records, AES-128-GCM | 19.1 µs | 984 µs | 32.8 µs | 34.0 µs | 1.72x |
| records, AES-256-GCM | 21.7 µs | 1,160 µs | 37.3 µs | 39.6 µs | 1.72x |
| records, ChaCha20-Poly1305 | 76.5 µs | 137 µs | 89.6 µs | 90.4 µs | 1.17x |

The resumption row was corrected on 2026-12-04: its rival had never resumed (OpenSSL's sessions were freed without the
shutdown flags that make them resumable), so the first published 5.0x was 2.9x.

**TLS 1.2, 2026-12-04:**

| Case | v3 | v1 | OpenSSL 3.5.9 | OpenSSL 3.0.13 | |
|---|---:|---:|---:|---:|---|
| handshake, X25519, ECDSA P-256 | 182 µs | 238 µs | 461 µs | 626 µs | 2.5x |
| handshake, X25519, RSA-2048 | 691 µs | 1,493 µs | 1,046 µs | 1,211 µs | 1.51x |
| resumption | 23.5 µs | 50.2 µs | 105 µs | 112 µs | 4.5x |
| records, AES-128-GCM | 17.4 µs | 962 µs | 31.6 µs | 32.3 µs | 1.81x |
| records, ChaCha20-Poly1305 | 74.0 µs | 134 µs | 84.8 µs | 85.4 µs | 1.15x |

## Whole servers

`tls.sh`: one worker each, TLS 1.3 with X25519, ECDSA P-256 and AES-128-GCM - what wrk's and h2load's OpenSSL 3.0 choose.

**2026-12-29**, HttpAsm 0.1.0-prerelease1 as nuget.org gives it, on a Core i9-13900K; the medians of 5 rounds of 4 s, the load's processors kept awake ([why](method.md#conditions)):

| CPU time a request; requests a second of the one worker | HttpAsm | nginx 1.24 | h2o 2.2.5 | |
|---|---:|---:|---:|---|
| a full handshake a request | 63.1 µs; 15,700 | 228 µs; 4,370 | 256 µs; 3,890 | 3.61x less than nginx, 4.06x less than h2o |
| HTTP/1.1, keep-alive, a small page | 3.59 µs; 278,000 | 8.09 µs; 123,000 | 6.53 µs; 152,000 | 2.25x less than nginx, 1.82x less than h2o |
| HTTP/2 (h2load, 16 streams) | 0.810 µs; 1,230,000 | 4.45 µs; 225,000 | 1.09 µs; 920,000 | 5.49x less than nginx, 1.35x less than h2o |
| 1 MiB answers | 250 µs; 4,000 | 539 µs; 1,850 | 428 µs; 2,330 | 2.16x less than nginx, 1.71x less than h2o |

**2026-12-01**, the same machine when its processor ran slower (2.9 GHz, and 4.0 on 2026-12-29); 5 rounds of 10 s, the server's CPU time per request:

| Scenario | HttpAsm | nginx 1.24 | h2o 2.2.5 | |
|---|---:|---:|---:|---|
| a full handshake a request | 82.7 µs | 293.9 µs | 331.3 µs | 3.56x less than nginx |
| HTTP/1.1, keep-alive, a small page | 12.6 µs | 20.5 µs | 19.9 µs | 1.62x |
| HTTP/2 (h2load, 16 streams) | 1.81 µs | 6.88 µs | 2.12 µs | 3.80x (1.17x h2o) |
| 1 MiB answers, µs per MiB | 406.9 µs | 776.1 µs | 586.3 µs | 1.91x (1.44x h2o) |

The bulk row is after the HTTPS driver's change of that day - the engine sealing whole records straight into a send
buffer that grows to four records only while a large answer waits - which cut a MiB's CPU by 1.27x against the build
before (the earlier driver sealed records of about 2.7 KiB, each copied). A larger record room alone did not pay: a
16 KiB copy costs about 83 ns; sixteen sends a MiB instead of about sixty did.

## Where the record time went

The suite's first run had OpenSSL 1.84x faster at records, though the AEADs alone were ahead. Timing each layer of one
16 KiB record found 10.2 of a record's 11.7 µs in the open's content-type scan - octet by octet with a conditional move
each, constant time for the padding's sake. It became SSE2 at 64 octets a step, two YMM compares at v3: 0.3 µs, and a
record opens in 1.91 µs against OpenSSL's 2.84.
