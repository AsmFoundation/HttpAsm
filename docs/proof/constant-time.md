# Constant time

A routine that branches on a secret, or reads memory at an address a secret chose, takes time or touches
cache lines that depend on the secret, and an attacker who can time it can learn it. HttpAsm's rule: no
branch, no memory address and no system call argument may depend on a secret, unless the value is public
by design. Two checks hold the code to it: one exact, one statistical.

## The exact check: valgrind

valgrind's memcheck tracks, bit by bit, whether each value is defined, and reports any branch, memory
address or system call argument that depends on an undefined one. `tests/native/ct.c` marks every secret
undefined (keys, private scalars, plaintext, passwords, the random draws) and calls the functions that
take them. Any report is a value derived from a secret reaching one of those places, and fails the check.

**What runs under it:** every function of the C ABI that takes a secret, at each tier valgrind's CPU
offers (v1, v2, v3), and the engines whole:

- the primitives: the hashes, HMAC and HKDF under secret keys, AES and its key schedule, AES-GCM and
  ChaCha20-Poly1305 with good and forged tags, X25519 and X448, the NIST curves' keys, shared secrets and
  signatures, Ed25519 and Ed448, ML-KEM with a valid and a tampered ciphertext (implicit rejection must
  not branch), FFDHE, RSA's PKCS #1 v1.5 and PSS signatures, HPKE in every mode;
- TLS 1.3's server engine through 13 whole handshakes against a client of the check's own, its key loaded
  from a secret PEM text and every octet its random source draws secret: every group, each kind of server
  key, each suite, a HelloRetryRequest, client authentication during and after the handshake, key
  updates, a forged Finished and a forged record; its client engine through 14 against the server engine;
  resumption with 0-RTT, delegated credentials, Encrypted Client Hello accepted, rejected and greased;
- TLS 1.2, both engines against each other over every ECDHE group, each suite and each kind of key;
- TLS 1.3's QUIC mode, and QUIC's packet protection: keys from a secret traffic secret, header
  protection masks, packets sealed with secret payloads and opened, forgeries refused; and QUIC's
  receive path, from the packet number's unmasking to the tag's verdict with the number and its length
  secret throughout;
- the private keys' loaders over secret key files, PKCS #12 files opened with a secret password, the
  password-based key derivations;
- HTTP's Basic and Digest with the user name and the password secret, for every hash Digest has: the sessions made, requests
  answered, the server's proofs checked, right and wrong;
- a proxy's credentials, from the call that takes them to the socket: SOCKS' messages, an upstream made with each kind's, a callback's answers,
  and whole dials and requests through a proxy, in the clear and over TLS.

**A negative control runs first:** a branch on a secret octet, which memcheck must report. A clean run
then means memcheck saw through the client requests that mark the secrets, not that it saw nothing.

CI runs it on every push (`tests/ct/run.sh`).

## Public by design

Some values computed from a secret are public by design, and are made defined where they are computed
(`HA_DECLASSIFY`, which the ConstantTime build turns into valgrind's client request and every other build
into nothing). There are 116 such sites, each commented in its source with the reason, in 34 files. They
fall into a few kinds:

- **A verdict:** whether an AEAD tag, a signature or a Finished message verified. The peer learns it
  anyway, from whether the connection goes on.
- **A refusal:** a key out of range, X25519's and X448's all-zero output, a candidate key HPKE refuses;
  RFC 6979's nonce, redrawn in the rare case that the first one is out of range; and credentials that no field or no SOCKS message may hold, one
  verdict over every octet.
- **A length, once authentic:** a record's or a packet's length after its tag verified, a decrypted
  structure's length.
- **What goes on the wire, or to its owner:** a public key, a signature, a ciphertext once made; the
  inner hello an ECH server decrypts for itself; credentials for a proxy that is spoken to in the clear, at the moment they leave.

## What memcheck cannot see

valgrind's CPU lacks some instructions, so their versions cannot run under it: the SHA extensions
(SHA-256's v1 runs instead), VAES (AES-GCM's AES-NI version runs instead) and AVX-512. Those versions are
straight-line instruction sequences whose only branches are on lengths, and `tests/native/tiers` proves
them equal to v1 at every tier.

## The statistical check: dudect

dudect measures instead of tracking: it times a routine on a fixed secret and on random ones, interleaved,
and applies Welch's t-test to the two distributions. `tests/ct/dudect.sh` runs it pinned to one core
against the Release build. A |t| past 10 fails a target. A negative control is measured first, an
early-exit compare that must fail.

It runs locally, not in CI: timing on a shared CI runner is too noisy for a verdict. Noise can only hide a
leak, never fake one, so dudect runs on a quiet performance core.
