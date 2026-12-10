# Cryptography

`bench.sh`'s rivals, one core, against the machine's OpenSSL 3.0.13 (Ubuntu's) unless a row says otherwise; ML-KEM
against mlkem-native 2.1.0. Each figure is the case's fastest of its rounds, from 2026-11-27 unless dated; the last
column is HttpAsm's best over the rival.

## Hashes and MACs

| Case | best | v1 | OpenSSL 3.0.13 | |
|---|---:|---:|---:|---|
| SHA-256, 64 octets | 103.5 ns | 433.5 ns | 453.5 ns | 4.38x |
| SHA-256, 16 KiB | 11.78 µs | 53.1 µs | 12.16 µs | 1.03x |
| SHA-512, 64 octets | 241.5 ns | 279.2 ns | 628.3 ns | 2.60x |
| SHA-512, 16 KiB | 26.76 µs | 33.71 µs | 26.98 µs | level |
| SHA3-256, 64 octets | 305 ns | 374 ns | 421 ns | 1.41x |
| SHA3-256, 16 KiB | 35.5 µs | 44.4 µs | 38.6 µs | 1.09x |
| HMAC-SHA256, 64 octets | 253 ns | 1,086 ns | 1,524 ns | 6.0x |
| HMAC-SHA256, 1 KiB | 942 ns | 4,196 ns | 2,177 ns | 2.31x |
| HMAC-SHA384, 1 KiB | 2,607 ns | 3,191 ns | 3,909 ns | 1.50x |

## AEADs

| Case | best | the tier below | OpenSSL 3.0.13 | |
|---|---:|---:|---:|---|
| AES-128-GCM seal, 64 octets | 76.7 ns (VAES) | 88.3 ns (AES-NI) | 223.0 ns | 2.91x |
| AES-128-GCM seal, 1 KiB | 148.8 ns | 316.9 ns | 400.2 ns | 2.69x |
| AES-128-GCM seal, 16 KiB | 1,723 ns | 4,358 ns | 3,180 ns | 1.85x |
| AES-256-GCM seal, 16 KiB | 2,011 ns | 5,078 ns | 3,699 ns | 1.84x |
| ChaCha20-Poly1305 seal, 64 octets | 208.6 ns (AVX2) | 208.0 ns (SSSE3) | 443.3 ns | 2.12x |
| ChaCha20-Poly1305 seal, 16 KiB | 8,675 ns | 13,692 ns | 9,896 ns | 1.14x |
| AES-128-GCM open, 16 KiB (2026-12-01) | 1,732 ns | - | 3,227 ns | 1.86x |
| ChaCha20-Poly1305 open, 16 KiB (2026-12-01) | 8,951 ns | - | 10,339 ns | 1.16x |

**Where the tier matters:** AES-GCM with AES-NI and PCLMULQDQ alone - the tier below VAES - loses to OpenSSL at 16 KiB
(0.73x), and wins on short records; the VAES version, two blocks an instruction, wins at every size. The v1 versions are
the constant-time baselines - a bitsliced AES (120 µs for 16 KiB), not built for speed.

## Key exchange and signatures

| Case | v3 | v1 | OpenSSL 3.0.13 | |
|---|---:|---:|---:|---|
| X25519 shared secret | 33.8 µs | 40.2 µs | 40.2 µs | 1.18x |
| X25519 public key | 8.92 µs | 10.55 µs | 44.0 µs | 4.9x |
| X448 shared secret | 124.9 µs | 125.5 µs | 205.4 µs | 1.64x |
| P-256 shared secret | 52.0 µs | 54.9 µs | 72.1 µs | 1.37x |
| P-256 ECDSA signature | 15.5 µs | 20.6 µs | 26.7 µs | 1.72x |
| P-256 ECDSA verification | 55.6 µs | 58.6 µs | 85.6 µs | 1.54x |
| P-384 ECDSA signature | 47.5 µs | 57.1 µs | 838 µs | 17.6x |
| P-521 shared secret | 262.7 µs | 439.3 µs | 356.9 µs | 1.36x |
| Ed25519 signature | 10.27 µs | 12.18 µs | 43.8 µs | 4.3x |
| Ed25519 verification | 44.1 µs | 48.1 µs | 119.3 µs | 2.7x |
| Ed448 signature | 44.3 µs | 46.3 µs | 205.6 µs | 4.64x |
| RSA-2048 PKCS #1 signature | 611 µs | 1.40 ms | 693 µs | 1.13x |
| RSA-3072 PKCS #1 signature | 2.10 ms | 4.48 ms | 2.11 ms | parity |
| RSA-4096 PKCS #1 signature | 4.77 ms | 10.89 ms | 4.85 ms | parity |
| RSA-2048 verification, key kept | 15.8 µs | 37.7 µs | 20.2 µs | 1.24x |
| ffdhe2048 shared secret | 288 µs | 656 µs | 352 µs | 1.23x |

OpenSSL 3.0.13's P-384 runs generic code - hence 17.6x; its P-521 has dedicated 64-bit code, and HttpAsm's lead there is
1.36x. RSA signing at 3072 and 4096 bits is at parity with OpenSSL (0.94-1.08 across the rounds).

## ML-KEM

Against mlkem-native 2.1.0:

| Case | v3 (AVX2, four Keccak states at once) | v1 (scalar) | mlkem-native 2.1.0 |
|---|---:|---:|---:|
| ML-KEM-768 key pair | 9.92 µs | 34.5 µs | 10.91 µs |
| ML-KEM-768 encapsulation | 8.60 µs | 44.5 µs | 11.99 µs |
| ML-KEM-768 decapsulation | 11.12 µs | 61.2 µs | 15.40 µs |
| ML-KEM-1024 decapsulation | 16.63 µs | 87.9 µs | 22.06 µs |

The scalar v1 is about 3x slower than mlkem-native; the AVX2 version leads it by 1.10 to 1.39x.
