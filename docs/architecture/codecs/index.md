# Codecs in HttpAsm

HttpAsm has three compression codecs, encoders and decoders, in assembly: zlib (DEFLATE, RFC 1950 and 1951), Brotli
(RFC 7932) and Zstandard (RFC 8878). They exist for TLS certificate compression (RFC 8879; see
[Certificate compression](../tls/certificate-compression.md)), and they are exported for any caller.

An HTTP body comes piece by piece, and may be large: it has a decoder of its own, for gzip, deflate, br and zstd (see
[Content codings](content-codings.md)). What follows is about the codecs that have a whole message before them.

## Their shape

- **One-shot over memory the caller provides:** the whole input in, the whole output out, no window apart from the
  output itself, nothing allocated.
- **Bounded output:** a decoder never writes past the capacity it is given - RFC 8879 5's bound, the capacity being
  the uncompressed length the message announced - and says so (`-2`) when a stream would pass it.
- **Strict input:** a stream that does not read, ends early, fails its check, or has octets after its end is
  refused (`-1`).
- **Deterministic encoders:** the same input always gives the same output, and each has a bound function whose
  answer always suffices.
- **Nothing secret:** a certificate is public, so the codecs make no constant-time promise.

## Held to their references

Each decoder is held by a differential fuzzer to its reference library - zlib 1.3.1, Brotli 1.1.0, zstd 1.5.7:
whatever HttpAsm's decoder takes, the reference takes with the same output, and every stream the reference writes,
HttpAsm's decoder takes. Where a reference is laxer than its RFC, HttpAsm follows the RFC.

The codecs' documents hold no requirement keyword and no grammar block, so they give the registry no rows; they are
proven by test data instead - their own and the reference implementations' (see
[The registry](../../proof/registry.md)).

| Codec | Decoder's stack | Encoder's stack |
|---|---|---|
| [DEFLATE and zlib](deflate.md) | - | about 29 KiB |
| [Brotli](brotli.md) | about 60 KiB | about 39 KiB |
| [Zstandard](zstd.md) | about 21 KiB | about 85 KiB |
