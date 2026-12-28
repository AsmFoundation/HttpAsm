# Compression

Compression (RFC 1950, 1951, 7932, 8878): the codecs of TLS certificate compression (RFC 8879, M2 step 4g) - zlib, Brotli, Zstandard - one-shot over memory the caller provides: the whole input in, the whole output out (no window apart from the output itself), nothing allocated, nothing secret (a certificate is public: no constant-time promise). Each decoder is held by a differential fuzzer to its reference library (zlib 1.3.1, Brotli 1.1.0, zstd 1.5.7): whatever it takes, the reference takes with the same output, and every stream the reference writes, it takes.

**In this section:** [`httpasm_adler32`](#httpasm_adler32) · [`httpasm_zlib_decompress`](#httpasm_zlib_decompress) · [`httpasm_zlib_compress`](#httpasm_zlib_compress) · [`httpasm_zlib_compress_bound`](#httpasm_zlib_compress_bound) · [`httpasm_brotli_decompress`](#httpasm_brotli_decompress) · [`httpasm_brotli_compress`](#httpasm_brotli_compress) · [`httpasm_brotli_compress_bound`](#httpasm_brotli_compress_bound) · [`httpasm_xxh64`](#httpasm_xxh64) · [`httpasm_zstd_decompress`](#httpasm_zstd_decompress) · [`httpasm_zstd_compress`](#httpasm_zstd_compress) · [`httpasm_zstd_compress_bound`](#httpasm_zstd_compress_bound)

> [!NOTE]
> The declarations and their comments below are `httpasm.h`'s own. A label such as `(M4 step 6a)` names the
> development step that added what follows it.

<a id="httpasm_adler32"></a>

### `httpasm_adler32`

```c
/* The Adler-32 of p[0..n) continued from adler (1 for a new checksum; a previous answer to go on
 * over more octets): zlib's adler32() in its argument order. p may be NULL when n is 0. SSE2,
 * SSSE3 or AVX2 by the CPU tier, the same answer from each. */
uint32_t httpasm_adler32(uint32_t adler, const uint8_t *p, size_t n);
```

<a id="httpasm_zlib_decompress"></a>

### `httpasm_zlib_decompress`

```c
/* Decompresses the ZLIB stream (RFC 1950) that is in[0..length) whole into out[0..capacity):
 * method 8 (DEFLATE, RFC 1951) with a window of 32 KiB or less, the header's check, no preset
 * dictionary; the DEFLATE blocks as zlib 1.3's inflate takes them (stored, fixed and dynamic
 * codes; incomplete codes only where zlib takes them; no distance before the output's start);
 * the output's Adler-32 after the final block, and no octet after that. Returns the octets
 * written; -1 for a stream that does not read, ends early, fails its check or has octets after
 * its end; -2 when its output would pass capacity (nothing is written past out + capacity: RFC
 * 8879 5's bound, capacity = the uncompressed length announced). out[returned..capacity) may be
 * overwritten (the copies write up to 15 octets past a match's end where room allows). out may
 * be NULL with a capacity of 0, in with a length of 0. */
int64_t httpasm_zlib_decompress(uint8_t *out, size_t capacity, const uint8_t *in, size_t length);
```

<a id="httpasm_zlib_compress"></a>

### `httpasm_zlib_compress`

```c
/* Compresses in[0..length) into a ZLIB stream in out[0..capacity): CMF 0x78, FLG 0x9C, one
 * DEFLATE block - dynamic codes, the fixed codes or stored octets, whichever is smallest - of an
 * LZ77 parse over an 8 KiB window (hash chains, one step of lazy matching), the Adler-32. Returns
 * the stream's octets, or -2 when capacity cannot hold it (out's octets then unspecified); a
 * capacity of httpasm_zlib_compress_bound(length) always suffices. Deterministic: the same input
 * gives the same stream. About 29 KiB of stack. in may be NULL with a length of 0. */
int64_t httpasm_zlib_compress(uint8_t *out, size_t capacity, const uint8_t *in, size_t length);
```

<a id="httpasm_zlib_compress_bound"></a>

### `httpasm_zlib_compress_bound`

```c
/* The most octets httpasm_zlib_compress writes for length octets of input: its stored form's,
 * length + 6 + 5 per stored block of 65,535 octets (one block at least), which it never passes.
 * SIZE_MAX when that would pass it. */
size_t httpasm_zlib_compress_bound(size_t length);
```

<a id="httpasm_brotli_decompress"></a>

### `httpasm_brotli_decompress`

```c
/* Decompresses the Brotli stream (RFC 7932) that is in[0..length) whole into out[0..capacity):
 * WBITS 10 to 24 (the large-window form, 0010001, refused); empty, metadata (skipped, its fill
 * bits zero), uncompressed (its fill bits zero) and compressed meta-blocks, with block switches,
 * NPOSTFIX and NDIRECT, the literal context modes, both context maps (run-length zeros, the
 * inverse move-to-front) and every prefix code form (simple: 1 to 4 distinct symbols within the
 * alphabet; complex: a complete code, or one symbol); commands to MLEN exactly; distances from
 * the ring of the last four (short codes resolving to 0 or less refused); past min(window,
 * output so far) a static dictionary word (Appendix A) under its 121 transforms (Appendix B);
 * the last meta-block's unused bits zero, and no octet after the stream. Returns the octets
 * written; -1 for a stream that does not read, ends early or has octets after its end; -2 when
 * its output would pass capacity (nothing is written past out + capacity: RFC 8879 5's bound);
 * -3 when a meta-block's prefix codes and context maps need more than the 56 KiB of working
 * memory kept on the stack (they can need ~800 KiB: 256 trees of each kind; RFC 8879 7 asks
 * decompression to bound its memory, and an encoder compressing a certificate uses a handful of
 * codes). out[returned..capacity) may be overwritten. About 60 KiB of stack. out may be NULL
 * with a capacity of 0, in with a length of 0. */
int64_t httpasm_brotli_decompress(uint8_t *out, size_t capacity, const uint8_t *in, size_t length);
```

<a id="httpasm_brotli_compress"></a>

### `httpasm_brotli_compress`

```c
/* Compresses in[0..length) into a Brotli stream in out[0..capacity): the smallest window that
 * holds the input (WBITS 10 to 24), then one compressed meta-block - one block type of each
 * category, NPOSTFIX 0, NDIRECT 0, one literal and one distance code, an LZ77 parse over an 8 KiB
 * window using the ring of last distances - or, when that is not smaller or the input passes one
 * meta-block's 2^24 octets, uncompressed meta-blocks. No static dictionary word is referenced and
 * no literal context is used, so the stream's meta-blocks stay valid after octets the TLS layer
 * frames before them. Returns the stream's octets, or -2 when capacity cannot hold it (out's
 * octets then unspecified); a capacity of httpasm_brotli_compress_bound(length) always suffices.
 * Deterministic. About 39 KiB of stack. in may be NULL with a length of 0. */
int64_t httpasm_brotli_compress(uint8_t *out, size_t capacity, const uint8_t *in, size_t length);
```

<a id="httpasm_brotli_compress_bound"></a>

### `httpasm_brotli_compress_bound`

```c
/* The most octets httpasm_brotli_compress writes for length octets of input: its uncompressed
 * form's, length + 1 + 4 per meta-block of 2^24 octets (one at least), which it never passes
 * (the compressed form goes only when it is smaller). SIZE_MAX when that would pass it. */
size_t httpasm_brotli_compress_bound(size_t length);
```

<a id="httpasm_xxh64"></a>

### `httpasm_xxh64`

```c
/* XXH64 (Collet's xxHash, 64-bit) of p[0..n) with seed: a Zstandard frame's Content_Checksum is
 * its low 32 bits with seed 0 (RFC 8878 3.1.1). Scalar (four 64-bit lanes); not a cryptographic
 * hash. p may be NULL when n is 0. */
uint64_t httpasm_xxh64(const uint8_t *p, size_t n, uint64_t seed);
```

<a id="httpasm_zstd_decompress"></a>

### `httpasm_zstd_decompress`

```c
/* Decompresses the Zstandard frames (RFC 8878) that are in[0..length) whole into
 * out[0..capacity): frames back to back (one at least), skippable frames (0x184D2A50-5F)
 * skipped. Refused, where the RFC or zstd 1.5.7's ZSTD_decompress refuses: a descriptor's
 * reserved bit; a windowLog past 31; a Dictionary_ID other than 0 (no dictionary is defined for
 * RFC 8879); a Frame_Content_Size other than the output; a Reserved block; any block past
 * Block_Maximum_Size = min(Window_Size, 128 KiB) - raw, RLE (its count), compressed (its size and
 * its output); literals that do not read (four Huffman streams need 6 literals, a jump table and
 * an octet each; Huffman weights 12 at most, the implied last one a power of two, rank 1 even and
 * 2 at least; FSE-coded weights of accuracy 6 at most, 255 at most; a treeless block with no
 * earlier tree in the frame); sequences that do not read (FSE descriptions of accuracy 9, 8 and 9
 * at most for literal lengths, offsets and match lengths, symbols within 35, 31 and 52; an RLE
 * symbol past those; Repeat with no earlier block of sequences in the frame; the modes' reserved
 * bits; octets after a count of 0); a bitstream not read to its first bit exactly (the last
 * sequence's state update is not read); a sequence's literals past those decoded, its offset
 * before the frame's output (a repeat offset resolving to 0 included); a checksum (XXH64's low
 * 32 bits) that differs. Where zstd 1.5.7 is laxer than the RFC, the RFC holds here: its one-shot
 * mode lets raw and RLE blocks pass Block_Maximum_Size, its FSE description reader can wrap at
 * its buffer's end, and it reads an empty input as 0 octets. Returns the octets written; -1 for
 * input that does not read, ends early or has octets after its last frame; -2 when its output
 * would pass capacity (nothing is written past out + capacity: RFC 8879 5's bound) and more
 * room might help: a block that passes its Block_Maximum_Size as well is -1.
 * out[returned..capacity) may hold scratch (a block's literals are decoded into the buffer's
 * tail). in and out must not overlap. About 21 KiB of stack. out may be NULL with a capacity of
 * 0 (then any frame with content is -2), in must not be NULL with a length past 0. */
int64_t httpasm_zstd_decompress(uint8_t *out, size_t capacity, const uint8_t *in, size_t length);
```

<a id="httpasm_zstd_compress"></a>

### `httpasm_zstd_compress`

```c
/* Compresses in[0..length) into one Zstandard frame in out[0..capacity): its Frame_Content_Size
 * given, a single segment up to 2^27 octets (else a 16 KiB window), no checksum, no dictionary.
 * Blocks of 16 KiB of input at most, each the smallest of an RLE block (extended while its octet
 * repeats), a compressed block (an LZ77 parse over a 16 KiB window choosing matches by gain - 4 x
 * the length less the offset's bits, the decoder's three repeat offsets first - with one step of
 * lazy matching; literals raw, RLE or Huffman-coded in one or four streams; each sequence table
 * predefined, RLE or FSE-described, the cheapest by estimate) and a raw block (joined to a raw
 * block before it while they fit 128 KiB). A compressed block never references a table or tree
 * of an earlier block, so blocks stay valid after a raw block the TLS layer frames before them.
 * Returns the frame's octets, or -2 when capacity cannot hold it (out's octets then
 * unspecified); a capacity of httpasm_zstd_compress_bound(length) always suffices.
 * Deterministic. About 85 KiB of stack. in may be NULL with a length of 0. */
int64_t httpasm_zstd_compress(uint8_t *out, size_t capacity, const uint8_t *in, size_t length);
```

<a id="httpasm_zstd_compress_bound"></a>

### `httpasm_zstd_compress_bound`

```c
/* The most octets httpasm_zstd_compress writes for length octets of input: length + 14 (the
 * frame header at most) + 3 per block, a block sent no larger than its raw form and covering
 * 6,144 octets of input at least but the last (it ends at 16 KiB, or when its 2,048 sequences -
 * each a match of 3 octets or more - run out; one block at least). Footgun: not 3 per 16 KiB -
 * a block of short matches can end at 6 KiB. SIZE_MAX when the sum would pass it. */
size_t httpasm_zstd_compress_bound(size_t length);
```
