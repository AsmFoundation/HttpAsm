# Zstandard

## Decoding

`httpasm_zstd_decompress` decodes Zstandard frames (RFC 8878) whole: frames back to back, skippable frames skipped.
It refuses what the RFC or zstd 1.5.7's one-shot decoder refuses - among them a descriptor's reserved bit, a window
past 2^31, a dictionary (none is defined for certificate compression), a content size other than the output, a
reserved block, any block past min(window, 128 KiB), literals or sequences that do not read, a bitstream not read to
its first bit exactly, an offset before the frame's output, and a checksum (XXH64's low 32 bits) that differs.

**Where zstd 1.5.7 is laxer than the RFC, the RFC holds here:** zstd's one-shot mode lets raw and RLE blocks pass the
block size, its FSE description reader can wrap at its buffer's end, and it reads an empty input as 0 octets.
HttpAsm refuses all three.

A block's literals are decoded into the output buffer's tail as scratch, so the output past the returned length may
be overwritten - never past the capacity.

## Encoding

`httpasm_zstd_compress` writes one frame, its content size given, no checksum, no dictionary. Blocks of 16 KiB of
input at most, each the smallest of:

- an RLE block, extended while its octet repeats;
- a compressed block: an LZ77 parse over a 16 KiB window, choosing matches by gain (4 × the length less the offset's
  bits, the decoder's three repeat offsets first) with one step of lazy matching; literals raw, RLE or Huffman-coded
  in one or four streams; each sequence table predefined, RLE or FSE-described, the cheapest by estimate;
- a raw block.

**A compressed block never references a table or tree of an earlier block,** so blocks stay valid after a raw block
the TLS layer frames before them.

**Footgun:** the bound is not 3 octets per 16 KiB: a block of short matches can end at 6 KiB, so
`httpasm_zstd_compress_bound` counts 3 per 6,144 octets.

## XXH64

The frame checksum is XXH64 (`httpasm_xxh64`), scalar on four 64-bit lanes.

## Proven by

`ZstdTests`: every frame the system's zstd writes - levels, windows, checksums, content sizes, multi-block frames,
frames back to back - decompressed octet for octet, XXH64 equal to the reference's; the `zstd` fuzzer against zstd
1.5.7; certificate compression's handshakes against OpenSSL 3.5.9 built with zstd.
