# AES and AES-GCM

## AES

AES-128, AES-192 and AES-256 (FIPS 197) are the base of AES-GCM, of QUIC's header protection and of PBES2's CBC.

- **With AES-NI** where the processor has it.
- **Otherwise a constant-time bitsliced version** that looks nothing up by key or data - so the baseline is no
  table-based AES, whose lookups leak through the cache.
- **An expanded key (496 octets) holds both versions' round keys,** so a key made at one CPU tier works at any
  other. Every octet of the structure is written, so a structure that held another key keeps nothing of it.

## AES-GCM

NIST SP 800-38D as TLS 1.3 and QUIC use it: AES-128 or AES-256 (no TLS or QUIC suite has AES-192, and the key setup
refuses it), 12-octet nonces, 16-octet tags.

| Version | Needs | What it does |
|---|---|---|
| VAES with VPCLMULQDQ | v3 (AVX2), VAES, VPCLMULQDQ | two blocks an instruction, the encryption and GHASH stitched in one pass |
| AES-NI with PCLMULQDQ | v2, AES-NI, PCLMULQDQ | one block an instruction, stitched |
| v1 | any x86-64 | the bitsliced cipher, GHASH by integer multiplications, constant time |

A key (1,024 octets) holds the AES key, H, and GHASH's precomputed powers H^1 to H^16 with their Karatsuba halves. It
is made once and read-only afterwards, so one key serves several threads.

**Opening never hands out unauthenticated plaintext:** a tag that does not verify zeroes the output. QUIC's receive path
goes further, checking the tag before anything is decrypted (see [Packet protection](../quic/packet-protection.md)).

**Limits are kept by the protocols:** TLS 1.3 updates its keys before 2^24.5 records under one key, QUIC before 2^23
packets.

## CBC

AES-CBC (NIST SP 800-38A), both directions, whole blocks, for PKCS #12 and encrypted private keys; decryption takes
eight blocks side by side, encryption is a chain. PKCS #7's padding is checked by a separate call,
`httpasm_pkcs7_unpad`, constant time in the data: the last block's octets are all read and compared under masks, so
no branch shows how a forged padding differs. A caller treats a refused padding like any other decryption failure,
without saying which (no padding oracle). **Footgun:** CBC has no integrity of its own - PKCS #12's content is
protected by the file's MAC, which is checked first.

## QUIC's header protection

AES-ECB of a packet's 16-octet sample gives its mask (RFC 9001 5.4.3); a burst's masks are made eight samples at a
time through the rounds side by side.

## Proven by

NIST's AESAVS and GCM vectors (CAVP), Wycheproof's files, RFC 8448's TLS records, RFC 9001's QUIC packets, every tier
under the tier program, and constant time under valgrind. valgrind's processor lacks VAES, so under it AES-GCM's
AES-NI version runs; the VAES version is a straight-line sequence whose only branches are on lengths, and the tier
program proves it equal to v1.
