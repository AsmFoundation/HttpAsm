# HPACK

HPACK (RFC 7541): HTTP/2's field compression. A table is one block of caller memory; an HTTP/2 connection keeps two, the decoder's and the encoder's. Nothing here checks HTTP/2's own field rules (lower-case names, pseudo-fields): the HTTP/2 layer does.

**In this section:** [`httpasm_hpack`](#httpasm_hpack) · [`httpasm_hpack_size`](#httpasm_hpack_size) · [`httpasm_hpack_init`](#httpasm_hpack_init) · [`httpasm_hpack_decode`](#httpasm_hpack_decode) · [`httpasm_hpack_encode_bound`](#httpasm_hpack_encode_bound) · [`httpasm_hpack_encode`](#httpasm_hpack_encode) · [`httpasm_hpack_encoder_limit`](#httpasm_hpack_encoder_limit) · [`httpasm_hpack_decoder_limit`](#httpasm_hpack_decoder_limit) · [`httpasm_hpack_table_size`](#httpasm_hpack_table_size) · [`httpasm_hpack_entry`](#httpasm_hpack_entry)

> [!NOTE]
> The declarations and their comments below are `httpasm.h`'s own. A label such as `(M4 step 6a)` names the
> development step that added what follows it.

<a id="httpasm_hpack"></a>

### `httpasm_hpack`

```c
typedef struct httpasm_hpack httpasm_hpack;     /* opaque */
```

```c
#define HTTPASM_HPACK_HUFFMAN   0x0001          /* encoder: Huffman-code strings unless longer */
/* encoder: also index the fields that rarely repeat (:path, content-length, location,
 * set-cookie, ...), for traffic whose values do repeat, such as RPC calls to a few paths.
 * Credentials and NO_INDEX fields stay out regardless. */
#define HTTPASM_HPACK_INDEX_ALL 0x0002
#define HTTPASM_HPACK_MAX_LIMIT 0x1000000       /* the largest limit httpasm_hpack_init takes */
```

<a id="httpasm_hpack_size"></a>

### `httpasm_hpack_size`

```c
/* The octets a table with this limit needs; 0 past HTTPASM_HPACK_MAX_LIMIT. 9344 for 4096. */
size_t httpasm_hpack_size(uint32_t limit);
```

<a id="httpasm_hpack_init"></a>

### `httpasm_hpack_init`

```c
/* Makes memory an empty table. Decoder: limit is the SETTINGS_HEADER_TABLE_SIZE this side
 * advertises (size updates above it are errors). Encoder: limit is the most this side uses;
 * the peer's setting caps it (httpasm_hpack_encoder_limit). The table starts at 4096 octets, or
 * at limit when smaller. 0, or -HTTPASM_ERROR_HPACK_LIMIT. */
int httpasm_hpack_init(void *memory, size_t size, uint32_t limit, uint32_t flags);
```

<a id="httpasm_hpack_decode"></a>

### `httpasm_hpack_decode`

```c
/* Decodes one complete header block into output. 0: every field was written. 1: the block was
 * decoded (the table is in step) but fields or space ran out; the first records are written
 * and list_size counts all: refuse the request, keep the connection. Once the output is full
 * (max_fields records written, or a field that did not fit), nothing more is written to space:
 * the rest of the block is only measured, at a constant cost per octet, so a block of 1-octet
 * references to a large dynamic entry (an HPACK bomb) costs no more than any block of its size.
 * The field that finds the space too small may have written into the room left (never past
 * space_size). -HTTPASM_ERROR_HPACK_*: malformed; the table must not be used again (HTTP/2:
 * COMPRESSION_ERROR). */
int64_t httpasm_hpack_decode(httpasm_hpack *table, const uint8_t *block, size_t length,
                             httpasm_hpack_output *output);
```

<a id="httpasm_hpack_encode_bound"></a>

### `httpasm_hpack_encode_bound`

```c
/* The most octets httpasm_hpack_encode may write for these fields. */
size_t httpasm_hpack_encode_bound(const httpasm_field *fields, uint32_t count);
```

<a id="httpasm_hpack_encode"></a>

### `httpasm_hpack_encode`

```c
/* Encodes the fields as one header block. The length, or 0 when cap is below
 * httpasm_hpack_encode_bound (nothing written, the table unchanged). Credentials and fields
 * flagged NEVER_INDEXED use the never-indexed literal; NO_INDEX keeps a field out of the table. */
int64_t httpasm_hpack_encode(httpasm_hpack *table, const httpasm_field *fields, uint32_t count,
                             uint8_t *out, size_t cap);
```

<a id="httpasm_hpack_encoder_limit"></a>

### `httpasm_hpack_encoder_limit`

```c
/* The peer's SETTINGS_HEADER_TABLE_SIZE, for an encoder's table: applied now, signalled at the
 * start of the next block (the smallest maximum since the last block first). */
void httpasm_hpack_encoder_limit(httpasm_hpack *table, uint32_t limit);
```

<a id="httpasm_hpack_decoder_limit"></a>

### `httpasm_hpack_decoder_limit`

```c
/* (2027-01-01) This side's own SETTINGS_HEADER_TABLE_SIZE, once the peer has acknowledged it, for a decoder's table
 * whose limit is above it: no size update may ask for more from here on, and the table holds no more. A peer that has
 * more in it has to begin its next block with an update (RFC 9113 4.3.1); one whose entries fit may go on without one
 * for as long as they do, since some never use a table and never speak of it. Any other block is refused with
 * -HTTPASM_ERROR_HPACK_SIZE_UPDATE. Before the acknowledgment the peer fills the table as it was, so a decoder that is to
 * have less than HTTP/2's 4096 octets is made with 4096 and lowered then. A limit that is no lower than the table's
 * changes nothing. */
void httpasm_hpack_decoder_limit(httpasm_hpack *table, uint32_t limit);
```

<a id="httpasm_hpack_table_size"></a>

### `httpasm_hpack_table_size`

```c
/* The dynamic table's size (RFC 7541 4.1), and its maximum in *max_size (may be NULL). */
uint32_t httpasm_hpack_table_size(const httpasm_hpack *table, uint32_t *max_size);
```

<a id="httpasm_hpack_entry"></a>

### `httpasm_hpack_entry`

```c
/* The entry at an HPACK index (1-61 static, 62 on dynamic, newest first) into *field; valid
 * until the table changes. 0, or -HTTPASM_ERROR_HPACK_INDEX. */
int httpasm_hpack_entry(const httpasm_hpack *table, uint32_t index, httpasm_field *field);
```
