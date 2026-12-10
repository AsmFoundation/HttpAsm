# Opening a packet without its length showing

*December 2026, milestone 4's step 10e.*

## The requirement

A QUIC packet's number is sent in 1 to 4 octets, and the length is hidden under the header protection. RFC 9001 9.5
requires that header protection removal, packet number recovery and packet protection removal be "applied together
without timing and other side channels". The step-by-step open HttpAsm had - remove the mask, then decrypt from where
the number ends - followed the length at the AEAD's 16-octet block granularity. RFC9001-9.5-1 is a MUST, so the question
was only how.

## Two shapes

1. **A length-oblivious variant of each stitched AEAD driver,** decrypting while it hashes, zeroing on a mismatch.
2. **Two passes:** move the ciphertext to where the longest number's payload would start, check the tag with every
   count and address the longest number's - the uncertain blocks hashed whatever the length, kept or dropped by mask -
   then decrypt only after the verdict, over a length now public.

The second was chosen, by measuring the parts: the AEAD drivers TLS shares stay untouched, and **no unauthenticated
plaintext is ever written**.

## Making it fast

The first form took 1,012 ns for an AES-128-GCM packet of 1,200 octets - four times the step-by-step open - and 2,069 for
ChaCha20-Poly1305. Each lever was found by timing each part alone, then kept by a three-process A/B:

| Lever | Effect |
|---|---|
| The move reloaded a block that the store before it overlapped: a store-forwarding stall a block. The carry now stays in a register | 1,012 → 454 ns (AES), 2,069 → 1,411 (ChaCha20) |
| The tag check copied the GHASH table and reduced every eight blocks in legacy SSE; now YMM pairs, sixteen blocks a reduction | 178 → 126 ns |
| The decryption was the seal's pass with a GHASH nobody read; now counter mode alone | 174 → 82 ns |
| ChaCha20's one-time key was a call of its own; now made beside block 1 | 140 ns gone |
| The move went two blocks a step in YMM | 66 → 46 ns |
| Poly1305 four blocks a step in AVX2 (five 26-bit limbs a lane, Horner's rule split over four lanes), from 12 blocks | the verifier 575 → 403 ns |

The last one matters because the verifier cannot hide Poly1305 under ChaCha20's rounds, as the stitched open does: its
scalar pass ran alone, bound by one block's chain of dependent multiplications - 15.4 cycles a block, against 7.5 in
AVX2.

## Where it ended

| Packet | step by step | length-oblivious | OpenSSL 3.5.9's open |
|---|---:|---:|---:|
| AES-128-GCM, 1,200 octets | 249 ns | 302 ns | 378 ns |
| AES-128-GCM, 50 octets | 118 ns | 133 ns | 174 ns |
| ChaCha20-Poly1305, 1,200 octets | 1,144 ns | 1,267 ns | 1,412 ns |

The side-channel-free open costs 11-21% more than the step-by-step one and **beats OpenSSL's open in both suites** -
which, like the step-by-step open, follows the length.

## On the way

The proofs, re-run on the final form, found a defect elsewhere: the connection fuzzer's corpus, replayed at every tier,
gave two tiers different answers - a frame type cut short at a packet's end had left the frame view's type unset, and
four octets of the stack went to the peer in a CONNECTION_CLOSE. A cut-short type is now reported as 0, RFC 9000 19.19's
type for an unknown frame.

See [Packet protection](../architecture/quic/packet-protection.md).
