# Content codings

A body may travel compressed: gzip, deflate, br or zstd, as its Content-Encoding says (RFC 9110 8.4). One decoder
undoes all four (`httpasm_decoder_*`), piece by piece, as the octets come. The decoders of
[certificate compression](../tls/certificate-compression.md) stand beside it and do something else: they have the
whole input before them and the whole output for a window. This one keeps its place between two calls, has a window
of its own, and is built for speed on whole pages.

## A call

The caller hands over a piece of the body and some room, each of any size, and hears how much of both was used and
why the decoder stopped:

| Answer | What it means |
|---|---|
| `HTTPASM_DECODER_INPUT` | Every octet of the piece is used, and the body goes on |
| `HTTPASM_DECODER_OUTPUT` | The room is full, and there is more: more comes without more input |
| `HTTPASM_DECODER_DONE` | The body is whole. What is left of the piece is not part of it |
| `HTTPASM_DECODER_ROOM` | (br, zstd) It needs a larger block of memory to go on |
| an error, negated | The body is broken. Every octet before the fault was given out first; of zstd, every block before the broken one |

**However a body and the room are cut, the octets, the end and the error are the same**, down to one octet at a time.
What a piece ends inside waits in the decoder: a few bits of a symbol, or, for zstd, a block that is gathered until
it is whole.

**Footgun:** a body cut short is no error to the decoder, which cannot know that nothing more will come. It answers
`HTTPASM_DECODER_INPUT` for ever: only `HTTPASM_DECODER_DONE` means that a body ended well.

## What it holds

Nothing is allocated. A decoder lives in one block of the caller's memory, and for br and zstd that block may have to
grow, because their windows are as large as the body says:

| Coding | Begins with | Asks for at the most | What that is for |
|---|---:|---:|---|
| gzip, deflate | 78,912 octets | the same | A window of 64 KiB: the 32 a distance can reach, and what comes after them |
| br | 119,616 | 23,081,792 | A window of 16 MiB, and the tables of 768 prefix codes |
| zstd | 129,536 | 9,067,200 | A window of 8 MiB, and a block gathered beside its literals |

- **It asks when it needs more**, and the caller gives a larger block (`httpasm_decoder_move`) or gives the body up:
  that is how a caller bounds what a stranger's body can make it hold.
- **It asks for what the content needs, not for what a header allows:** a page of 60 KiB stays in the block it began
  in, whatever window its encoder named - in zstd where the frame says its content's size, as libzstd does when it is given
  the whole of it at once.
- **A block serves one body after another.** A body like the one that a block grew for asks for nothing in it. (One kind may ask once more: a
  br stream with more than 256 KiB of prefix codes, which no known encoder writes.)

**Footgun:** a few octets can stand for millions. The decoder never holds more than its block and stops when the room
is full, but how much of a body to read is the caller's to bound.

## What is taken

- **gzip** (RFC 1952): members back to back, each with its optional fields; the header's CRC-16, the content's CRC-32
  and its length checked. Octets behind the last member that do not begin another, with 0x1F 0x8B, are left, as .NET's
  `GZipStream` leaves them; the RFC has no rule for them.
- **deflate:** the ZLIB format, which the name stands for, its header and its Adler-32 checked; and raw DEFLATE, which
  some servers send under that name (RFC 9110 8.4.1.2). The first octet tells them apart: a ZLIB header's low four
  bits are 8, and a DEFLATE stream that began so would be one no encoder writes. .NET's handler decides the same way.
- **br** (RFC 7932): one stream, any window up to 16 MiB.
- **zstd** (RFC 8878): frames back to back, skippable ones passed over; windows up to 8 MiB, the most that RFC 9659
  lets the coding use; content sizes and checksums checked where a frame gives them. No dictionaries: HTTP defines
  none.

After a gzip member or a zstd frame another may follow, so `HTTPASM_DECODER_DONE` there means "whole so far": a caller
that has more input gives it.

## Why it is fast

Decoding is a chain: where a symbol ends decides where the next one begins. So its speed is that of the chain's links
and of the guesses the processor makes about them.

- **One table lookup a symbol, and everything in the entry:** for a length its extra bits, where they begin and its
  least value; for a br command both lengths and where its distance's code is. Longer codes, which are rare, take a
  second table.
- **Fewer guesses.** What a processor cannot guess costs it 15 to 20 cycles, and in a compressed page the kind of the
  next symbol is such a thing. In a longer DEFLATE block the literals' entries are therefore joined to what follows
  them, a second literal or a length, and in br no branch asks which kind of distance it is.
- **Copies of 64 octets,** whatever a match's length: no branch asks how long it is until 64.
- **Its own window.** Decoding always has room past the octet it is to stop at, so the loops look at bounds once a
  symbol. A caller's room of 32 KiB or more is decoded into directly where a gzip body allows it.
- **Four zstd literals at once,** one from each of a block's four streams.
- **zstd's tables in one pass.** A zstd block may bring three of its own, and in a small body making them is a good part of
  the work. Which symbol a cell stands for is worked out from the cell's number, so no loop ends after each symbol.

gzip's checksum folds 64 octets at a time by carry-less multiplication, in the same pass that copies them to the
caller. The loops that read bits have versions with BMI2, and long copies one with AVX2: see
[CPU tiers](../cpu-tiers.md).

## What it costs

Measured beside what .NET's own handler puts around a body, all of them called from C#, on one core: the other's CPU time over
HttpAsm's, so above 1 HttpAsm takes less. Each figure is the mean of 2 levels of the coding, 3 sizes of the reader's room and the
bodies of its row, in two runs.

**2026-12-26,** on processors with BMI2 and AVX2, beside .NET 11's classes and libzstd 1.5.5:

| Bodies | Processor | gzip, beside `GZipStream` (zlib-ng) | br, beside `BrotliStream` (Google's Brotli) | zstd, beside libzstd |
|---|---|---:|---:|---:|
| Small ones, of 1, 4 and 16 KiB | Xeon 6975P-C | 1.68 | 1.71 | 1.13 |
| | EPYC 9V45 | 1.49 | 1.91 | 1.17 |
| | EPYC 7763 | 1.37 | 1.73 | 1.07 |
| Pages, scripts, JSON and a book, 64 KB to 7 MB | Xeon 6975P-C | 1.76 | 1.74 | 1.00 |
| | EPYC 9V45 | 1.42 | 1.91 | 1.01 |
| | EPYC 7763 | 1.51 | 1.72 | 1.04 |

**2026-12-25,** on a Xeon E5-2690 v2, which has neither, beside .NET 10's classes and libzstd 1.5.7:

| Bodies | gzip, beside `GZipStream` (zlib-ng) | br, beside `BrotliStream` (Google's Brotli) | zstd, beside libzstd 1.5.7 |
|---|---:|---:|---:|
| Small ones, of 1, 4 and 16 KiB | 1.75 | 1.75 | 1.18 |
| Pages, scripts, JSON and a book, 32 KB to 7 MB | 1.41 | 1.57 | 1.15 |
| A photograph, which nothing makes smaller | 1.12 | 1.66 | 0.84 |

- .NET 10 has no zstd, so its rival is the system's library, called as directly as HttpAsm.
- In gzip the nearest file stands at 1.0 on the older processor and at 1.07 to 1.30 on the others. Most often it is JSON that repeats itself at
  length: there copying is nearly all there is to do.
- In zstd it goes by the file: libzstd is ahead with the book into one large room (0.76 to 0.97 on the newer processors), HttpAsm with
  an RFC's page and a JavaScript library (1.01 to 1.28).
- On the older processor libzstd takes half the time with octets that travel as they are, where one room holds the whole content: it copies them once,
  and HttpAsm into its window and out of it.
- BMI2 and AVX2 are worth 1 to 6% to HttpAsm's gzip, 7 to 8% to its br and 7 to 10% to its zstd, on the processors that have them.

## Proven by

`ContentCodingTests` and `Crc32Tests`: what zlib, Brotli and zstd write at every kind of setting, whole, cut at every
octet, and into rooms of every size, each piece and each room ending at an inaccessible page; streams built field by
field that no encoder writes; contents of more than 4 GiB; and every rule of the four formats broken in turn. Three fuzzers, `coding_deflate`,
`coding_brotli` and `coding_zstd`, hold the decoder to zlib 1.3.1, Brotli 1.1.0 and zstd 1.5.7: the same octets, the
same end and the same kind of fault on every input, however it is cut, carried to another block or run on another CPU
tier. See [Fuzzing](../../proof/fuzzing.md).
