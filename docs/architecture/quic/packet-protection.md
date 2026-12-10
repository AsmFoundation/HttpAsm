# Packet protection

QUIC protects each packet itself (RFC 9001 5): an AEAD over the payload, with the header as associated data
and the packet number in the nonce, then a header-protection mask over the first octet's low bits and the
packet number. The suites are TLS 1.3's: AES-128-GCM, AES-256-GCM and ChaCha20-Poly1305.

## Keys

- **Initial keys** come from the client's first Destination Connection ID under each version's salt (RFC 9001
  5.2; RFC 9369 3.3.1).
- **Every other level's** come from the TLS secrets under the version's labels (`quic key`, `quic iv`,
  `quic hp`; version 2's `quicv2 ...`).
- **A key keeps two counts:** packets sealed - an AES-GCM key seals at most 2^23 packets (RFC 9001 6.6) - and
  packets that failed to open, carried across key updates, since the integrity limit counts every key of a
  connection (2^52 under AES, 2^36 under ChaCha20-Poly1305). A key is secret: wipe it when done.

## Sealing

`httpasm_quic_seal` protects a packet in place. Since 2026-12-10 the connection seals a send call's 1-RTT
packets as it writes them and masks their headers at the call's end, a burst at a time: up to 64 packets a
pass, eight samples side by side through AES's rounds (eight, or four without AVX2, under ChaCha20).
Measured on its own, a mask per packet cost 4.8% of a 1,445-octet seal; the batched masks 1%.
`httpasm_quic_seals` gives callers the same, for bursts of their own.

The connection keeps AES-GCM's confidentiality limit itself: it updates the keys as the limit nears, and when
no update can go in time it closes with AEAD_LIMIT_REACHED - the last 64 packets under an AES-GCM key are kept
for a CONNECTION_CLOSE.

## Sending without a timing side channel

RFC 9001 9.5 also asks that constructing and protecting a packet reveal neither its number nor the number's
encoded size. A shorter number would shift the header's end, the payload's start and the AEAD's split between
associated data and ciphertext - each a difference in timing a sender could show. So every packet of the
library's connections carries its number in four octets: one length, one store, one split per path, whatever
the number. That costs 0 to 3 octets a packet against the shortest encoding, and nothing measurable in time.

## Opening without a timing side channel

RFC 9001 9.5 requires that header protection removal, packet number recovery and packet protection removal
be "applied together without timing and other side channels": the packet number's length is secret until the
packet is authenticated. The library's receive path does this in two passes:

1. **`httpasm_quic_unprotect_ct`** removes the header protection with nothing of the mask, the number's length
   or its value made public: no branch, address or loop count follows them.
2. **`httpasm_quic_open_ct`** moves the ciphertext to where a 4-octet number's payload would start, by
   fixed-offset loads realigned in registers, and checks the tag with every block count and address the
   longest number's, the uncertain blocks hashed whatever the length and kept or dropped by mask. **Only a
   packet whose tag verified is then decrypted:** no unauthenticated plaintext is ever written, and the
   AEAD drivers TLS shares stay untouched.

Measured on one core (v3), against the earlier step-by-step open, which followed the length at its 16-octet
block granularity:

| Suite | Packet | Two passes | Step by step | OpenSSL 3.5.9 |
|---|---|---|---|---|
| AES-128-GCM | 1,200 octets | 302 ns | 249 ns | 378 ns |
| AES-128-GCM | 50 octets | 133 ns | 118 ns | 173 ns |
| ChaCha20-Poly1305 | 1,200 octets | 1,267 ns | 1,144 ns | 1,412 ns |

The length-oblivious open beats OpenSSL's open in both suites. ChaCha20-Poly1305's verifier cannot hide
Poly1305 under ChaCha20's rounds, as the stitched open does, so its Poly1305 pass ran alone, bound by one
block's chain of dependent multiplications (1,466 ns at first); hashing four blocks a step in AVX2, from 12
blocks on, took the verifier from 575 ns to 403 at 1,200 octets. The step-by-step calls
(`httpasm_quic_unprotect`, `httpasm_quic_open`) remain for other callers.

**Footgun:** `httpasm_quic_open_ct` leaves the plaintext 4 octets past the packet number's start, not at the
header's end where `httpasm_quic_open` leaves it. And decide that a packet is a duplicate only after it opened,
never from its number alone.

## Tokens

- **Stateless reset tokens** are the first 16 octets of HMAC-SHA-256 over the connection ID under the
  server's static key; a datagram's last 16 octets are compared with the peer's tokens in constant time.
- **Address-validation tokens** (a Retry's, a NEW_TOKEN's) are sealed with AES-GCM under the server's token
  key with the client's address as associated data, so a token proves nothing from another address.
- **The Retry integrity tag** is computed and checked by RFC 9001 5.8, under each version's published key.

## Proven by

RFC 9001's and RFC 9369's own vectors (their appendix A), the packet-protection fuzzer, every tier under the
tier program, constant time under valgrind (see [Constant time](../../proof/constant-time.md)).
