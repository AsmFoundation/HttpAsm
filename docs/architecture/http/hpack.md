# HPACK

HPACK (RFC 7541) is HTTP/2's field compression. HttpAsm's codec works in caller memory: a table is one
block, and an HTTP/2 connection keeps two, the decoder's and the encoder's. `httpasm_hpack_size(4096)` is
9,344 octets.

## Decoding

`httpasm_hpack_decode` decodes one complete header block into the caller's field records:

- **Names and values from the static table** point at the library's constant text; all others are copied
  into the caller's space, so the records stay valid however the dynamic table changes afterwards.
- **Each record carries the field's id:** a table entry keeps the id of its name, and a literal name is
  looked up by the shared perfect hash (see [Semantics](semantics.md)).
- **No HPACK bomb.** Once the output is full - the records all used, or a field that did not fit - nothing
  more is written: the rest of the block is only measured, at a constant cost per octet. A block of
  one-octet references to a large dynamic entry costs no more than any block of its size. The call says
  the block was decoded and the table is in step, so the request is refused and the connection kept.
- **A malformed block** (an index past both tables, index 0, a bad Huffman code, a size update above the
  advertised limit) leaves the table unusable: HTTP/2 answers COMPRESSION_ERROR.
- **A smaller table** (`httpasm_hpack_decoder_limit`, not in 0.1.0-prerelease1), once the peer has acknowledged it. By RFC 9113 4.3.1 the
  peer's next block has to begin with word of it. Some clients never give that word, .NET's `HttpClient` for one, because they keep
  nothing in the table. So whoever says nothing is served as long as all that it keeps fits the smaller one, where both sides' tables are the
  same. The first entry that does not fit ends the connection: this side would forget an older one, and the client would go on naming it.

## Encoding

`httpasm_hpack_encode` writes one header block:

- **Credentials and fields flagged never-indexed** use the never-indexed literal, so they keep that form
  when forwarded and never enter a compression context (RFC 7541 7.1.3).
- **Fields that rarely repeat stay out of the table** by default (`:path`, content-length, location,
  set-cookie ...); `HTTPASM_HPACK_INDEX_ALL` indexes them too, for traffic whose values do repeat, such as
  RPC calls to a few paths.
- **Huffman coding** is a flag, used when shorter.
- **The peer's table size** is applied at once and signalled at the start of the next block - the smallest
  maximum since the last block first, as RFC 7541 4.2 requires.

## Generated

The static table and the Huffman code are generated from RFC 7541's own appendices by `specs/generate.cs`,
never typed in, and HPACK's Huffman tables are QPACK's too. String literals are scanned with SSE4.2 or AVX2
(see [CPU tiers](../cpu-tiers.md)).

## Proven by

RFC 7541's registry rows, the HPACK fuzzer and a differential one against nghttp2's decoder, h2spec's
HPACK cases, and the HTTP/2 flood suite's HPACK bomb (see [Fuzzing](../../proof/fuzzing.md)).
