# Brotli

## Decoding

`httpasm_brotli_decompress` decodes a Brotli stream (RFC 7932) whole, every part of the format:

- windows of WBITS 10 to 24 (the large-window form refused);
- empty, metadata, uncompressed and compressed meta-blocks, their fill bits zero;
- block switches, NPOSTFIX and NDIRECT, the literal context modes, both context maps (run-length zeros, the inverse
  move-to-front), every prefix code form;
- commands to MLEN exactly; distances from the ring of the last four; past the window, the static dictionary's words
  (appendix A) under their 121 transforms (appendix B);
- the last meta-block's unused bits zero, and no octet after the stream.

**Bounded memory:** a meta-block's prefix codes and context maps can need about 800 KiB (256 trees of each kind).
RFC 8879 7 asks decompression to bound its memory, and an encoder compressing a certificate uses a handful of codes,
so the decoder keeps 56 KiB of working memory on the stack and refuses a stream that needs more (`-3`).

The static dictionary, the context tables and the transforms are proven by the CRC-32 values RFC 7932 gives for them
(`specs/brotli.cs --check`, in CI).

## Encoding

`httpasm_brotli_compress` writes the smallest window that holds the input, then one compressed meta-block - one block
type of each category, one literal and one distance code, an LZ77 parse over an 8 KiB window using the ring of last
distances - or, when that is not smaller, uncompressed meta-blocks.

**No static dictionary word is referenced and no literal context is used,** so the stream's meta-blocks stay valid
after the octets the TLS layer frames before them.

## Proven by

`BrotliTests`: every stream .NET's Brotli (the reference library) writes, at every quality and window, decompressed
octet for octet, every stream HttpAsm's encoder writes decompressed by the reference, and streams built by hand at the
bit level; the `brotli` fuzzer against Brotli 1.1.0; certificate compression's handshakes against OpenSSL 3.5.9 built
with Brotli.
