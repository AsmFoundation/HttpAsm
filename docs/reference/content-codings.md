# Content codings

Content codings (RFC 9110 8.4): gzip (RFC 1952), deflate (RFC 1950, 1951), br (RFC 7932) and zstd (RFC 8878, 9659) undone as they come (M5's client, C5). The octets of a body go in piece by piece, in pieces of any size, and the content comes out into room of any size; however both are cut, the octets and the end are the same. size\_t room = httpasm\_decoder\_room(coding); httpasm\_decoder \*d = malloc(room); httpasm\_decoder\_init(d, room, coding); httpasm\_decoder\_io io = { body, body\_length, out, out\_size }; int r = httpasm\_decoder\_decode(d, &io); One decoder for all of them, in one block of the caller's memory: nothing is allocated, and there is nothing to free but that block. gzip and deflate live in what they begin with. The windows of br and zstd are as large as the body's own header says: the decoder begins small and asks (HTTPASM\_DECODER\_ROOM), and the caller gives more, or gives the body up. That is how a caller bounds what a stranger's body can make it hold; the most each coding ever asks for stands at httpasm\_decoder\_wanted. Nothing here is secret: a body's octets are the caller's, and how long decoding takes depends on them. Footgun: a few octets can stand for millions (a "bomb"). The decoder never holds more than its block, and stops when the room is full; how much of a body to read is the caller's to bound. The other way there is no such interface: "Compression", above, makes whole bodies at once, of "deflate" (httpasm\_zlib\_compress), "br" and "zstd". Footgun: a "zstd" body may need no window of more than 8 MiB (RFC 9659 3), and the window of httpasm\_zstd\_compress's frame is its content: give it no more than 8 MiB at a time. Frames back to back are one body.

**In this section:** [`httpasm_coding`](#httpasm_coding) · [`httpasm_crc32`](#httpasm_crc32) · [`httpasm_decoder`](#httpasm_decoder) · [`httpasm_decoder_io`](#httpasm_decoder_io) · [`httpasm_decoder_room`](#httpasm_decoder_room) · [`httpasm_decoder_init`](#httpasm_decoder_init) · [`httpasm_decoder_decode`](#httpasm_decoder_decode) · [`httpasm_decoder_wanted`](#httpasm_decoder_wanted) · [`httpasm_decoder_move`](#httpasm_decoder_move)

> [!NOTE]
> The declarations and their comments below are `httpasm.h`'s own. A label such as `(M4 step 6a)` names the
> development step that added what follows it.

```c
/* The codings. */
#define HTTPASM_CODING_GZIP     1       /* "gzip", "x-gzip" */
#define HTTPASM_CODING_DEFLATE  2       /* "deflate": the ZLIB format, or raw DEFLATE */
#define HTTPASM_CODING_BR       3       /* "br" */
#define HTTPASM_CODING_ZSTD     4       /* "zstd" */
```

<a id="httpasm_coding"></a>

### `httpasm_coding`

```c
/* The coding that name[0..length) - one content-coding token of a Content-Encoding or an
 * Accept-Encoding field - stands for, in letters of either case (RFC 9110 8.4.1); "x-gzip" is
 * gzip (8.4.1.3). 0 for every other name: "identity", which is no coding, and "compress", which
 * the library does not undo, among them. A field's list is split, and its weights are read, by
 * the caller. name may be NULL with a length of 0. */
uint32_t httpasm_coding(const uint8_t *name, size_t length);
```

<a id="httpasm_crc32"></a>

### `httpasm_crc32`

```c
/* The CRC-32 of p[0..n) (ISO 3309, RFC 1952 8: gzip's check) continued from crc: 0 for a new
 * checksum, a previous answer to go on over more octets; zlib's crc32() in its argument order. By
 * carry-less multiplication where the CPU has it, else by tables; the same answer from both. p may
 * be NULL when n is 0. */
uint32_t httpasm_crc32(uint32_t crc, const uint8_t *p, size_t n);
```

<a id="httpasm_decoder"></a>

### `httpasm_decoder`

```c
/* A decoder: opaque, in memory of the caller's of httpasm_decoder_room octets or more, aligned as
 * malloc aligns. Footgun: it may not be copied or moved by memcpy (it holds addresses of its own
 * tables): httpasm_decoder_move carries it elsewhere. One thread at a time. */
typedef struct httpasm_decoder httpasm_decoder;
```

<a id="httpasm_decoder_io"></a>

### `httpasm_decoder_io`

```c
/* What one call of httpasm_decoder_decode may read and write (32 octets; struct id 106). The call
 * moves in and out on and lessens in_left and out_left by what it used, so the same structure serves
 * the next call as it is. */
typedef struct httpasm_decoder_io {
    const uint8_t *in;                  /* the next octet of the body; may be NULL with in_left 0 */
    size_t in_left;                     /* how many are there: 0 is allowed at any time */
    uint8_t *out;                       /* where the next octet of the content goes; may be NULL
                                           with out_left 0 */
    size_t out_left;                    /* how many fit: 0 is allowed at any time */
} httpasm_decoder_io;
```

```c
/* httpasm_decoder_decode's answers */
#define HTTPASM_DECODER_INPUT   0       /* every octet of the input is used, and the body goes on. At
                                           the body's end this means that it was cut short */
#define HTTPASM_DECODER_OUTPUT  1       /* the room is full, and there is more: call again with more
                                           room, with more input or without */
#define HTTPASM_DECODER_DONE    2       /* what was given is a whole body: the stream ended, and
                                           in_left octets of input behind it are not part of it */
#define HTTPASM_DECODER_ROOM    3       /* (br, zstd) the decoder needs a larger block to go on:
                                           httpasm_decoder_wanted, httpasm_decoder_move */
/* and its errors, negated: the body is broken, whatever comes after */
#define HTTPASM_ERROR_CODING_HEADER     0x4001  /* it does not begin as its format does */
#define HTTPASM_ERROR_CODING_DATA       0x4002  /* the compressed data do not read */
#define HTTPASM_ERROR_CODING_CHECK      0x4003  /* the content's checksum or its length is not the
                                                   one the body gives for it */
#define HTTPASM_ERROR_CODING_WINDOW     0x4004  /* a window larger than the coding allows: more than
                                                   16 MiB (br), more than 8 MiB (zstd, RFC 9659) */
#define HTTPASM_ERROR_CODING_DICTIONARY 0x4005  /* it was made with a dictionary: HTTP's codings
                                                   have none */
```

<a id="httpasm_decoder_room"></a>

### `httpasm_decoder_room`

```c
/* The octets of memory a decoder of coding begins with; 0 for a coding there is not. */
size_t httpasm_decoder_room(uint32_t coding);
```

<a id="httpasm_decoder_init"></a>

### `httpasm_decoder_init`

```c
/* Begins the decoding of one body in the room octets at d, whatever they held (a block may serve one
 * body after another). br and zstd use what is there beyond httpasm_decoder_room from the start: a
 * caller that keeps the larger block of an earlier body spares the next one like it the asking. 0, or
 * -EINVAL for a coding there is not or a room smaller than httpasm_decoder_room's. */
int httpasm_decoder_init(httpasm_decoder *d, size_t room, uint32_t coding);
```

<a id="httpasm_decoder_decode"></a>

### `httpasm_decoder_decode`

```c
/* Decodes what io->in has into the room at io->out, as far as both go, moves both on and answers why
 * it stopped (HTTPASM_DECODER_*); the room behind what it gave out may hold scratch then, for it writes there by
 * whole registers. Or -HTTPASM_ERROR_CODING_* for a broken body: then every octet
 * before the fault was given out (of zstd, every block before the broken one), however the input was
 * cut, and every later call answers so again.
 * What is taken:
 *   gzip     members back to back, each with its optional fields, the header's CRC-16 and the
 *            content's CRC-32 and length checked. Octets behind a member that do not begin another
 *            are not part of the body, and are left (RFC 1952 has no rule for them; other decoders
 *            pass over them as well). Of 0x1F and an octet other than 0x8B the first is used, for it
 *            may have come in a call before.
 *   deflate  the ZLIB format, its header and its Adler-32 checked; or raw DEFLATE, which some servers
 *            send under this name (RFC 9110 8.4.1.2), told apart by the first octet, whose low four
 *            bits are 8 in a ZLIB header.
 *   br       one stream, its window 16 MiB at the most.
 *   zstd     frames back to back, skippable ones passed over, each frame's window 8 MiB at the most
 *            (RFC 9659 3), its content's checksum and length checked where it gives them. Behind a
 *            whole frame an octet that can begin no other (all but 0x28 and 0x50 to 0x5F) ends the
 *            body and is left; one that can has to be another's.
 * After HTTPASM_DECODER_DONE a gzip member or a zstd frame may follow in a later call, so a caller
 * that has more input gives it; for br and deflate, whose streams are whole then, every later call
 * answers so again and uses nothing.
 * Footgun: the decoder works ahead by what its window holds, so HTTPASM_DECODER_OUTPUT with in_left 0
 * is common, and more output comes without more input. A body has ended well only with
 * HTTPASM_DECODER_DONE: one cut short answers HTTPASM_DECODER_INPUT for ever, and is no error to the
 * decoder, which cannot know that nothing more will come. */
int httpasm_decoder_decode(httpasm_decoder *d, httpasm_decoder_io *io);
```

<a id="httpasm_decoder_wanted"></a>

### `httpasm_decoder_wanted`

```c
/* The octets of memory the decoder needs in all, the least it can be moved into: after
 * HTTPASM_DECODER_ROOM more than it has, else what it has or less. What each coding begins with, and
 * the most it ever asks for:
 *   gzip, deflate   78,912 octets and no more
 *   br             119,616, and up to 23,081,792: a window of 16 MiB, and the tables of 768 prefix codes
 *   zstd           129,536, and up to  9,067,200: a window of 8 MiB, and room to gather a block
 * It asks for what the body's own header names, for content that may never come: a caller that will not
 * give a stranger so much compares, and gives the body up. */
size_t httpasm_decoder_wanted(const httpasm_decoder *d);
```

<a id="httpasm_decoder_move"></a>

### `httpasm_decoder_move`

```c
/* Carries a decoder into the room octets at to, which must not overlap the old ones; the old block is
 * then the caller's to free, and to is the decoder. After HTTPASM_DECODER_ROOM it goes on there with
 * the same input (what it had not used is still in the io); it may be moved at any other time as well. 0,
 * or -EINVAL when room is less than httpasm_decoder_wanted answers: nothing is changed then. */
int httpasm_decoder_move(httpasm_decoder *to, size_t room, httpasm_decoder *from);
```
