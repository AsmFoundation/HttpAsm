# ChaCha20-Poly1305

RFC 8439's ChaCha20, Poly1305 and their AEAD: TLS 1.3's TLS_CHACHA20_POLY1305_SHA256 and QUIC's. The suite a
processor without AES-NI runs fastest, and the one a client may prefer for that reason.

## The pieces

- **ChaCha20** xors data with a keystream from a block counter on. Its keys are raw octets: there is no schedule.
  The 32-bit counter wraps with the nonce unchanged, so past (2^32 - counter) × 64 octets the keystream would repeat:
  the caller stays below that.
- **Poly1305** is a one-time authenticator: its key is new for every message. **Footgun:** two tags under one key
  give the key away.
- **The AEAD** derives Poly1305's key from ChaCha20's block 0 and encrypts from block 1, with Poly1305 interleaved
  in the encryption.

## Versions

| Version | Blocks at once |
|---|---|
| AVX2 (v3) | eight |
| SSSE3 (v2) | four |
| SSE2 (v1) | four |

Every one is constant time: ChaCha20 is additions, rotations and xors, and Poly1305's arithmetic is done without
branches on the data.

## QUIC

QUIC's header protection under ChaCha20 runs ChaCha20 keyed by the packet's sample over five zero octets (RFC 9001
5.4.4), and a burst's masks are made eight (AVX2) or four at a time. QUIC's length-oblivious open checks the tag in
a pass of its own before decrypting (see [Packet protection](../quic/packet-protection.md)), where Poly1305 cannot
hide under ChaCha20's rounds: there Poly1305 hashes four blocks a step in AVX2 (five 26-bit limbs a 64-bit lane,
Horner's rule split over four lanes), from 12 blocks on - 7.5 cycles a block against the scalar chain's 15.4.

## Proven by

RFC 8439's own vectors, Wycheproof's ChaCha20-Poly1305 files, RFC 8448's and RFC 9001's traces under the suite,
every tier under the tier program, and constant time under valgrind.
