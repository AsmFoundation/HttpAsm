# Conformance suites

Suites written by others, run against HttpAsm unchanged. Each is pinned by version and SHA-256
(`tests/tools.sh`): a release whose hash differs is refused and reviewed, never trusted silently.

## HTTP/2: h2spec

h2spec 2.6.0's 146 cases run against HttpAsm's server in cleartext and over TLS, on both I/O backends
(`Http2Tests.PassesH2spec`). CI requires all 146 to pass.

## HTTP/3 and QUIC: h3spec

h3spec is Kazu Yamamoto's conformance tester for QUIC and HTTP/3 servers. Its own QUIC stack sends what a
server must refuse: packets with reserved bits set, malformed transport parameters, frames on the wrong
streams, bad QPACK, malformed requests. Each case judges the connection or stream error that comes back.
Release 0.1.15 runs against HttpAsm's server offering HTTP/3 with 0-RTT, on both I/O backends
(`H3ServerTests.PassesH3spec`).

- **83 of its 86 cases run, and none fails.** CI requires the run, and the test pins all three counts.
- **Four cases are pending, by h3spec's own verdict.** A second control, encoder or decoder stream, or a
  client's push stream, cannot be opened against a server that gives a client the three unidirectional
  streams it needs and no more.
- **Three cases are skipped, because h3spec reads the RFCs another way:**
  - *A KeyUpdate message right after the client's Finished, in the same Handshake data.* h3spec wants
    CRYPTO_ERROR with unexpected_message. HttpAsm closes with PROTOCOL_VIOLATION, as RFC 9001 4.1.3 requires
    when TLS moves to the next keys with Handshake data left unread.
  - *A setting identifier the server does not know, repeated.* No MUST covers it. HttpAsm refuses a repeated
    identifier it knows (RFC 9114 7.2.4's MAY), and ignores unknown ones without keeping a record that would
    grow with whatever a peer sends.
  - *A GOAWAY that claims 2^30 octets and sends none.* h3spec accepts only H3_EXCESSIVE_LOAD. HttpAsm refuses
    the frame at its header with H3_FRAME_ERROR: a GOAWAY holds one varint, at most 8 octets, so anything
    longer has octets after its value (RFC 9114 7.1).
- **Its first run found two departures, both fixed:**
  - A malformed request was answered with a 400 that ended the stream. When the request had ended too, no
    error reached the client, though RFC 9114 4.1.2 makes a malformed request a stream error. It is now reset
    with H3_MESSAGE_ERROR, with no answer.
  - A CANCEL_PUSH, GOAWAY or MAX_PUSH_ID frame longer than 8 octets was held open while its payload was
    awaited. It is now refused at its header.

## TLS: BoGo

BoGo is BoringSSL's own TLS test runner (`ssl/test/runner` at a pinned commit). It drives HttpAsm through
a shim written against the C ABI (`tests/bogo/shim.c`), in both roles, over TLS 1.3 and 1.2.

- **Every test that runs must pass.** About 1,080 do: 1,079 at milestone 3's end (2026-12-05), with none
  failing.
- **What HttpAsm does not implement answers "unimplemented"** and is skipped by the runner.
- **What differs on purpose is disabled in `tests/bogo/config.json`, each entry with its reason:** RFC
  9846's own rules where BoringSSL's differ, and the places where RFC 5246 and its successors differ from
  BoringSSL's choices.

## TLS: tlsfuzzer

tlsfuzzer and tlslite-ng, at pinned commits in a virtual environment of pinned packages, run against
HttpAsm's test server (`tests/interop/serve.c`) in the sixteen configurations of
`tests/tlsfuzzer/httpasm.json`, TLS 1.2's four among them: 86 script runs, about 46,000 probes. Every
script must pass. Each expected failure and each exclusion is explained in the configuration.

## RFC 8448's traces

RFC 8448 publishes complete TLS 1.3 handshakes, every secret and record written out. The tests read the
traces from the pinned RFC text itself, so no octet is copied by hand, and hold the key schedule, the
records and the handshakes to them octet for octet (`TlsScheduleTests`, `TlsRecordTests`,
`TlsMessageTests`, `TlsServerTests`, `TlsResumptionTests`).

## The RFCs' own test vectors

Where an RFC publishes vectors, the tests use them: QUIC's Initial packets and ChaCha20 short header
packet (RFC 9001 and RFC 9369 Appendix A), ChaCha20 and Poly1305 (RFC 8439), X25519 and X448 (RFC
7748), Ed25519 and Ed448 (RFC 8032), HKDF (RFC 5869), HMAC (RFC 4231), deterministic ECDSA (RFC 6979),
HPKE (RFC 9180), RC2 (RFC 2268's eight vectors, read from the pinned RFC).

## NIST's vectors

NIST's validation programs publish known answers for each primitive. The tests read the pinned archives:

| Archive | What the tests read |
|---|---|
| CAVP SHA-1 and SHA-2 | ShortMsg, LongMsg and the Monte Carlo files |
| CAVP SHA-3 and SHAKE | SHA3-224 to SHA3-512 and SHAKE128 and 256: ShortMsg, LongMsg, VariableOut, Monte |
| CAVP HMAC | Every hash's MACs, keys shorter and longer than a block, truncated tags |
| CAVP AES (AESAVS) | ECB's known answers for AES-128 and AES-256: GFSbox, KeySbox, VarKey, VarTxt |
| CAVP GCM | 96-bit-IV encryptions and decryptions, every tag length |
| CAVP ECC CDH, ECDSA | Shared secrets and signatures on the NIST curves |
| CAVP RSA | PKCS #1 v1.5 and PSS signature verification, valid and invalid |
| CAVP TDES (TDESAVS) | CBC known answers, multi-block messages, Monte Carlo, two and three keys |
| SP 800-135 TLS | TLS 1.2's master secrets and key blocks under SHA-256 and SHA-384 |
| ACVP TLS 1.2 with EMS | The extended master secret's derivation, SHA2-256 and SHA2-384 groups |

## Wycheproof

Project Wycheproof's edge cases, at a pinned commit: 62 files, each test marked valid or invalid - tags
cut short or flipped, empty and long keys, HKDF's length limit, X448's twist points and points of small
order, Ed448's malleable and badly encoded signatures, PBKDF2 and PBES2 under each PRF, RSA and ECDSA
signatures, and more. Twenty-two test classes read them.

## X.509: x509-limbo

x509-limbo is C2SP's path validation suite. `LimboTests` runs each of its 9,807 cases through HttpAsm as a
TLS client would meet the chain: the case's trusted certificates as anchors, the peer's certificate and
intermediates as received, the validation at the case's time for its purpose, then the end entity's
key usage and the peer's name.

- **Each verdict equals limbo's,** or the case is listed in `data/limbo/deviations.tsv` with the verdict
  HttpAsm gives and why: 29 such decisions on record.
- **A listed case whose verdict now agrees with limbo's fails too,** as one whose verdict moved does:
  every difference is a decision on record, never drift.

## Real chains

`PublicChainTests` validates twenty certificate lists captured from public HTTPS servers exactly as
they sent them (Google's and Cloudflare's under ECDSA and RSA, GitHub's, Let's Encrypt's, Wikipedia's,
Mozilla's and Microsoft's among them), against Ubuntu 24.04's 112 roots, under the default rules and
under RFC 5280's profile.

## A differential against OpenSSL

On milestone 3's final library (2026-12-05), `openssl verify` judged the same chains as HttpAsm's
validation. 228 verdicts differed. Each one was triaged: OpenSSL's own deviation from limbo, or one of
HttpAsm's documented ones.

## QPACK's interop corpus

The QPACK interop corpus (qifs) holds what six encoders (f5, ls-qpack, nghttp3, proxygen, qthingey and
quinn) wrote from the same header lists - Facebook's and NetBSD's page loads - at every table capacity
(0, 256, 512 and 4,096 octets), with and without blocked streams, with acknowledgments at once or not.
`QpackInteropTests` decodes each file and must give back every header list exactly, in order, with
nothing left blocked and no octet of the encoder stream left untaken.

## The QUIC interop runner

The QUIC community's shared matrix runs HttpAsm against other implementations, judging each case by the
capture, rather than running a suite against HttpAsm, so its results are on [Interop](interop.md).
