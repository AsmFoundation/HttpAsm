# QPACK

(M4 step 7a) QPACK (RFC 9204): HTTP/3's field compression. A decoder is one block of caller memory. The peer's encoder stream feeds it (httpasm\_qpack\_decoder\_feed), field sections are decoded against it (httpasm\_qpack\_decode), and what it must tell the peer's encoder - section acknowledgments, stream cancellations, insert count increments - is queued for the caller to write on its decoder stream (httpasm\_qpack\_decoder\_drain, after every call). Integers of up to 62 bits are read (RFC 9204 4.1.1). Nothing here checks HTTP/3's own field rules: the HTTP/3 layer does. Output records as HPACK's (httpasm\_hpack\_output): static names and values point at constant text, all others are copied into space; a literal with the 'N' bit set keeps HTTPASM\_FIELD\_FLAG\_NEVER\_INDEXED (RFC 9204 4.5.4).

**In this section:** [`httpasm_qpack_decoder`](#httpasm_qpack_decoder) · [`httpasm_qpack_decoder_size`](#httpasm_qpack_decoder_size) · [`httpasm_qpack_decoder_init`](#httpasm_qpack_decoder_init) · [`httpasm_qpack_decoder_feed`](#httpasm_qpack_decoder_feed) · [`httpasm_qpack_decode`](#httpasm_qpack_decode) · [`httpasm_qpack_decoder_cancel`](#httpasm_qpack_decoder_cancel) · [`httpasm_qpack_decoder_drain`](#httpasm_qpack_decoder_drain) · [`httpasm_qpack_decoder_table`](#httpasm_qpack_decoder_table) · [`httpasm_qpack_decoder_entry`](#httpasm_qpack_decoder_entry) · [`httpasm_qpack_encoder`](#httpasm_qpack_encoder) · [`httpasm_qpack_encoder_size`](#httpasm_qpack_encoder_size) · [`httpasm_qpack_encoder_init`](#httpasm_qpack_encoder_init) · [`httpasm_qpack_encoder_settings`](#httpasm_qpack_encoder_settings) · [`httpasm_qpack_encode_bound`](#httpasm_qpack_encode_bound) · [`httpasm_qpack_encode`](#httpasm_qpack_encode) · [`httpasm_qpack_encoder_feed`](#httpasm_qpack_encoder_feed) · [`httpasm_qpack_encoder_drain`](#httpasm_qpack_encoder_drain) · [`httpasm_qpack_encoder_table`](#httpasm_qpack_encoder_table) · [`httpasm_qpack_encoder_entry`](#httpasm_qpack_encoder_entry)

> [!NOTE]
> The declarations and their comments below are `httpasm.h`'s own. A label such as `(M4 step 6a)` names the
> development step that added what follows it.

<a id="httpasm_qpack_decoder"></a>

### `httpasm_qpack_decoder`

```c
typedef struct httpasm_qpack_decoder httpasm_qpack_decoder;     /* opaque */
```

```c
#define HTTPASM_QPACK_MAX_CAPACITY  0x1000000   /* the largest table capacity a table takes */
#define HTTPASM_QPACK_MAX_BLOCKED   0x10000     /* the most blocked streams a decoder takes */
#define HTTPASM_QPACK_BLOCKED       2           /* httpasm_qpack_decode: the section waits */
#define HTTPASM_QPACK_DRAIN_MIN     266         /* the room httpasm_qpack_decoder_drain needs */
```

<a id="httpasm_qpack_decoder_size"></a>

### `httpasm_qpack_decoder_size`

```c
/* The octets a decoder needs for this SETTINGS_QPACK_MAX_TABLE_CAPACITY and
 * SETTINGS_QPACK_BLOCKED_STREAMS (what this side advertises); 0 past either maximum. About
 * 3.25 * capacity + 16 * blocked + 470. */
size_t httpasm_qpack_decoder_size(uint32_t capacity, uint32_t blocked);
```

<a id="httpasm_qpack_decoder_init"></a>

### `httpasm_qpack_decoder_init`

```c
/* Makes memory an empty decoder: its table's capacity 0 until the peer's encoder sets one (Set
 * Dynamic Table Capacity, at most capacity). 0, or -HTTPASM_ERROR_QPACK_LIMIT (memory untouched). */
int httpasm_qpack_decoder_init(void *memory, size_t size, uint32_t capacity, uint32_t blocked);
```

<a id="httpasm_qpack_decoder_feed"></a>

### `httpasm_qpack_decoder_feed`

```c
/* Takes the peer's encoder stream: every whole instruction in in[0..length) is applied (an
 * insertion, a duplicate, a capacity), and the count of octets taken is returned - the rest, if
 * any, is an instruction not yet whole, which the caller keeps and gives again with what comes
 * after it. Giving it again costs only its integers (its strings are measured, not decoded,
 * until it is whole), and an instruction whose strings could never fit the table is refused
 * before they arrive: one is at most about 4 * capacity + 30 octets (a Huffman string may be
 * longer than what it decodes to). -HTTPASM_ERROR_QPACK_ENCODER_STREAM: an instruction refused
 * (an entry larger than the capacity, a reference to an entry evicted or never inserted, a
 * capacity past the maximum, a malformed string, an integer past 62 bits); the decoder takes
 * nothing more. Footgun: after new entries, sections that waited (HTTPASM_QPACK_BLOCKED) may be
 * decodable: give them again. */
int64_t httpasm_qpack_decoder_feed(httpasm_qpack_decoder *decoder, const uint8_t *in, size_t length);
```

<a id="httpasm_qpack_decode"></a>

### `httpasm_qpack_decode`

```c
/* Decodes one complete field section of a stream (a HEADERS frame's payload) into output. 0:
 * every field was written. 1: the section was decoded but fields or space ran out (the first
 * records are written, list_size counts all: refuse the request, keep the connection - the
 * acknowledgment is queued all the same). HTTPASM_QPACK_BLOCKED: the section needs entries not
 * inserted yet - nothing written; the stream counts as blocked (at most SETTINGS_QPACK_BLOCKED_
 * STREAMS at once) until the section is given again and decodes, or the stream is cancelled.
 * -HTTPASM_ERROR_QPACK_DECOMPRESSION: malformed (a Required Insert Count no encoder could send or
 * larger than its references need, a Base below 0, a reference to an evicted entry or past the
 * Required Insert Count, an invalid static index, a truncated or bad string, more blocked
 * streams than promised); the decoder takes nothing more. -HTTPASM_ERROR_QPACK_TOO_LARGE: an
 * integer past 62 bits, or a section of 2 GiB or more - this stream's error alone (RFC 9204 7.4):
 * reset it and cancel it, the decoder goes on. -HTTPASM_ERROR_QPACK_LIMIT: the section would be
 * acknowledged and the decoder stream's queue has no room - nothing done: drain, then call
 * again. */
int64_t httpasm_qpack_decode(httpasm_qpack_decoder *decoder, uint64_t stream,
                             const uint8_t *section, size_t length, httpasm_hpack_output *output);
```

<a id="httpasm_qpack_decoder_cancel"></a>

### `httpasm_qpack_decoder_cancel`

```c
/* The stream was reset, or its reading abandoned, before its sections were all decoded: it stops
 * counting as blocked, and (with a capacity above 0) a Stream Cancellation is queued (RFC 9204
 * 4.4.2). 0, or -HTTPASM_ERROR_QPACK_LIMIT (the queue full: the stream unblocked all the same;
 * drain, then call again). */
int httpasm_qpack_decoder_cancel(httpasm_qpack_decoder *decoder, uint64_t stream);
```

<a id="httpasm_qpack_decoder_drain"></a>

### `httpasm_qpack_decoder_drain`

```c
/* Moves the decoder stream's queued instructions into out, then an Insert Count Increment for
 * the entries inserted since the encoder was last told; returns the octets written (0: nothing
 * to say, or cap below HTTPASM_QPACK_DRAIN_MIN - nothing moved). The caller writes them on its
 * decoder stream, in order. Call after every feed, decode and cancel. */
size_t httpasm_qpack_decoder_drain(httpasm_qpack_decoder *decoder, uint8_t *out, size_t cap);
```

<a id="httpasm_qpack_decoder_table"></a>

### `httpasm_qpack_decoder_table`

```c
/* The dynamic table now (tests, diagnostics): its size (RFC 9204 3.2.1) returned; its capacity
 * (the encoder's last Set Dynamic Table Capacity), the Insert Count and the absolute index of its
 * oldest entry through the pointers, each of which may be NULL. Changes nothing. */
uint32_t httpasm_qpack_decoder_table(const httpasm_qpack_decoder *decoder, uint32_t *capacity,
                                     uint64_t *inserted, uint64_t *first);
```

<a id="httpasm_qpack_decoder_entry"></a>

### `httpasm_qpack_decoder_entry`

```c
/* The live entry at an absolute index (the first inserted is 0) into *field: name and value
 * point into the decoder's memory, valid until the next httpasm_qpack_decoder_feed. 0, or
 * -HTTPASM_ERROR_QPACK_DECOMPRESSION when none has it (evicted, or not inserted yet). */
int httpasm_qpack_decoder_entry(const httpasm_qpack_decoder *decoder, uint64_t index,
                                httpasm_field *field);
```

<a id="httpasm_qpack_encoder"></a>

### `httpasm_qpack_encoder`

```c
/* (M4 step 7a) The encoder: fields into field sections. By default the static table alone -
 * every section stands by itself, never blocks a stream, and the encoder stream carries nothing.
 * With HTTPASM_QPACK_DYNAMIC a dynamic table within the peer's settings: insertions go out on the
 * encoder stream (httpasm_qpack_encoder_drain), the peer's decoder stream comes in
 * (httpasm_qpack_encoder_feed). An entry is evicted only once acknowledged and referenced by no
 * outstanding section (RFC 9204 2.1.1); the sections that could block stay within the peer's
 * SETTINGS_QPACK_BLOCKED_STREAMS (2.1.2, counted by section: never more). Fields flagged
 * HTTPASM_FIELD_FLAG_NEVER_INDEXED, and credentials (authorization, proxy-authorization, a cookie
 * shorter than 20 octets), go as literals with the 'N' bit and are never inserted; NO_INDEX
 * fields are never inserted. The encoder does not check names and values: HTTP/3 does. */
typedef struct httpasm_qpack_encoder httpasm_qpack_encoder;     /* opaque */
```

```c
#define HTTPASM_QPACK_MAX_SECTIONS  0x10000 /* the most outstanding sections an encoder tracks */
#define HTTPASM_QPACK_HUFFMAN       0x0001  /* encoder: Huffman-code a string unless that is longer */
#define HTTPASM_QPACK_DYNAMIC       0x0002  /* encoder: use the dynamic table, within the peer's settings */
#define HTTPASM_QPACK_INDEX_ALL     0x0004  /* encoder (DYNAMIC): insert the fields that rarely repeat
                                               too - :path, age, content-length, etag, location,
                                               set-cookie, ... (HTTPASM_HPACK_INDEX_ALL's rule) */
```

<a id="httpasm_qpack_encoder_size"></a>

### `httpasm_qpack_encoder_size`

```c
/* The octets an encoder needs to use a dynamic table of up to capacity octets (0: the static
 * table alone; the peer's SETTINGS_QPACK_MAX_TABLE_CAPACITY caps it) and to track up to sections
 * outstanding field sections (with every record taken, a section references nothing dynamic);
 * 0 past either maximum. About 4.25 * capacity + 24 * sections + 260. */
size_t httpasm_qpack_encoder_size(uint32_t capacity, uint32_t sections);
```

<a id="httpasm_qpack_encoder_init"></a>

### `httpasm_qpack_encoder_init`

```c
/* Makes memory an encoder: the static table alone until httpasm_qpack_encoder_settings. flags:
 * HTTPASM_QPACK_HUFFMAN, _DYNAMIC, _INDEX_ALL (other bits ignored). 0, or
 * -HTTPASM_ERROR_QPACK_LIMIT (a size past its maximum, memory too small: memory untouched). */
int httpasm_qpack_encoder_init(void *memory, size_t size, uint32_t capacity, uint32_t sections,
                               uint32_t flags);
```

<a id="httpasm_qpack_encoder_settings"></a>

### `httpasm_qpack_encoder_settings`

```c
/* The peer's SETTINGS_QPACK_MAX_TABLE_CAPACITY and SETTINGS_QPACK_BLOCKED_STREAMS, once. With
 * HTTPASM_QPACK_DYNAMIC the table's capacity becomes the smaller of the peer's maximum and the
 * encoder's own, and a Set Dynamic Table Capacity is queued (none for 0). 0, or
 * -HTTPASM_ERROR_QPACK_LIMIT for a second call (nothing changed). */
int httpasm_qpack_encoder_settings(httpasm_qpack_encoder *encoder, uint64_t max_capacity,
                                   uint64_t blocked);
```

<a id="httpasm_qpack_encode_bound"></a>

### `httpasm_qpack_encode_bound`

```c
/* The most octets httpasm_qpack_encode writes for these fields: 20, and the name, the value and
 * 12 for each. */
size_t httpasm_qpack_encode_bound(const httpasm_field *fields, uint32_t count);
```

<a id="httpasm_qpack_encode"></a>

### `httpasm_qpack_encode`

```c
/* Encodes the fields, in order, as one field section of the stream into out; insertions are
 * queued for the encoder stream - send them (httpasm_qpack_encoder_drain) before the section.
 * Returns the section's length; 0 when cap is below httpasm_qpack_encode_bound (nothing written,
 * nothing changed); -HTTPASM_ERROR_QPACK_DECODER_STREAM once the peer's decoder stream was
 * refused. */
int64_t httpasm_qpack_encode(httpasm_qpack_encoder *encoder, uint64_t stream,
                             const httpasm_field *fields, uint32_t count, uint8_t *out, size_t cap);
```

<a id="httpasm_qpack_encoder_feed"></a>

### `httpasm_qpack_encoder_feed`

```c
/* Takes the peer's decoder stream: every whole instruction in in[0..length) is applied, and the
 * octets taken returned (the rest is given again with more). A Section Acknowledgment for a
 * stream with nothing outstanding, an Insert Count Increment of 0 or past the insertions sent,
 * an integer past 62 bits: -HTTPASM_ERROR_QPACK_DECODER_STREAM, and the encoder encodes nothing
 * more. */
int64_t httpasm_qpack_encoder_feed(httpasm_qpack_encoder *encoder, const uint8_t *in, size_t length);
```

<a id="httpasm_qpack_encoder_drain"></a>

### `httpasm_qpack_encoder_drain`

```c
/* Moves as many whole encoder-stream instructions as cap holds into out, in order (the rest stays
 * queued), and returns their octets: 0 when nothing is queued or the first does not fit. Give the
 * stream's flow-control credit as cap and no instruction is ever sent in part (RFC 9204 2.1.3); an
 * instruction is at most the table's capacity + 20 octets. */
size_t httpasm_qpack_encoder_drain(httpasm_qpack_encoder *encoder, uint8_t *out, size_t cap);
```

<a id="httpasm_qpack_encoder_table"></a>

### `httpasm_qpack_encoder_table`

```c
/* The encoder's table now (tests, diagnostics): its size returned; its capacity, the Insert Count,
 * the oldest live entry's absolute index and the Known Received Count through the pointers, each
 * of which may be NULL. Changes nothing. */
uint32_t httpasm_qpack_encoder_table(const httpasm_qpack_encoder *encoder, uint32_t *capacity,
                                     uint64_t *inserted, uint64_t *first, uint64_t *known);
```

<a id="httpasm_qpack_encoder_entry"></a>

### `httpasm_qpack_encoder_entry`

```c
/* The live entry at an absolute index, as httpasm_qpack_decoder_entry reads the decoder's. */
int httpasm_qpack_encoder_entry(const httpasm_qpack_encoder *encoder, uint64_t index,
                                httpasm_field *field);
```
