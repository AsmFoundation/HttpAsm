# Certificate compression

Certificate chains are the largest part of a TLS 1.3 handshake. RFC 8879 lets a peer send its Certificate
message compressed in an algorithm the other side lists: zlib (RFC 1950), Brotli (RFC 7932) or Zstandard (RFC
8878). HttpAsm implements all three, encoders and decoders, in assembly (see [Codecs](../codecs/index.md)).

## Sending

A configuration with any of `HTTPASM_TLS_COMPRESS_ZLIB`, `_BROTLI` and `_ZSTD`:

- **precompresses its Certificate messages at init,** in each algorithm, keeping each only where it is smaller -
  the plain chain, the delegated credential's, each stapled variant, each with the server's SCTs;
- **sends the smallest one in an algorithm the peer lists,** in place of the Certificate message - so a
  handshake compresses nothing at run time;
- **offers all of them** for the peer's chain, in its ClientHello or its CertificateRequests.

A post-handshake answer with a context of its own goes uncompressed: the messages were made for the
handshake's empty context, and RFC 8879 4 lets a sender choose.

## Receiving

A peer's compressed Certificate is decoded inside `httpasm_tls13_receive`. Its declared uncompressed length is
held to the limit a Certificate message has, and the decoder gets exactly that much room, so no input can make
it write more: a decompression bomb ends the handshake.

**Footgun:** decoding Brotli takes about 60 KiB more stack, and a configuration with compression runs the
encoders at init (about 88 KiB of stack).

## Proven by

RFC 8879's registry rows, the codecs' own test data and the reference implementations' outputs (see
[Codecs](../codecs/index.md)), the certificate-compression fuzzer, and OpenSSL 3.5.9 built with zlib, Brotli
and zstd as the peer both ways.
