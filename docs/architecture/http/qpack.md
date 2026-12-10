# QPACK

QPACK (RFC 9204) is HTTP/3's field compression. Unlike HPACK it lets streams arrive out of order: insertions
travel on an encoder stream, acknowledgments on a decoder stream, and a field section may have to wait for
entries not inserted yet. HttpAsm's decoder and encoder each live in one block of caller memory.

## The decoder

- **Sizing:** `httpasm_qpack_decoder_size(capacity, blocked)`, about 3.25 × capacity + 16 × blocked + 470
  octets, for the capacity and blocked streams this side advertises.
- **The peer's encoder stream** is fed whole instructions at a time (`httpasm_qpack_decoder_feed`); an
  instruction not yet whole is given again with what follows it, at the cost of its integers alone - its
  strings are measured, not decoded, until it is whole. An instruction whose strings could never fit the
  table is refused before they arrive.
- **A field section** (`httpasm_qpack_decode`) decodes, or reports that it waits for entries
  (`HTTPASM_QPACK_BLOCKED`), counting the stream as blocked until it is given again or cancelled.
- **What the peer's encoder must hear** - section acknowledgments, stream cancellations, insert count
  increments - is queued, and `httpasm_qpack_decoder_drain` moves it out for the caller's decoder stream
  after every call.

It refuses what no correct encoder writes:

- **a Required Insert Count larger than its section needs** (RFC 9204 2.2.1's MAY, taken), besides the
  RFC's own refusals: a Base below 0, a reference to an evicted entry or past the Required Insert Count, an
  invalid static index, a bad string, more blocked streams than promised - each leaves the decoder taking
  nothing more;
- **an integer past 62 bits in a section,** or a section of 2 GiB or more: that stream's error alone
  (`QPACK_TOO_LARGE`), so the stream is reset and the decoder goes on (RFC 9204 7.4).

A section that would be acknowledged while the decoder stream's queue is full is refused with nothing done
(`QPACK_LIMIT`): drain, then call again. So no acknowledgment is ever dropped.

## The encoder

- **By default it writes the static table alone:** every section stands by itself, never blocks a stream,
  and the encoder stream carries nothing. HttpAsm's server and client encode so.
- **`HTTPASM_QPACK_DYNAMIC`** uses a dynamic table within the peer's settings: insertions go out on the
  encoder stream, the peer's decoder stream comes in. An entry is evicted only once acknowledged and
  referenced by no outstanding section, and the sections that could block stay within the peer's
  SETTINGS_QPACK_BLOCKED_STREAMS.
- **Credentials** (authorization, proxy-authorization, a cookie shorter than 20 octets) and fields flagged
  never-indexed go as literals with the N bit and are never inserted.
- **`httpasm_qpack_encoder_drain`** moves as many whole instructions as the given room holds: give the
  stream's flow-control credit as the room, and no instruction is ever sent in part (RFC 9204 2.1.3).

## Shared with HPACK

QPACK takes HPACK's Huffman code and its string-literal reader; its static table (99 entries) is generated
from RFC 9204's appendix, as HPACK's is from RFC 7541's.

## Proven by

The registry's rows of RFC 9204, the QPACK fuzzer and a differential one against nghttp3's, and QPACK's
interop corpus: the field sections that six encoders wrote, decoded and compared (see
[Conformance](../../proof/conformance.md)).
