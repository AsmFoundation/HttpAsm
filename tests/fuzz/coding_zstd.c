/*
 * coding_zstd.c - differential fuzzing of the content coding zstd undone piece by piece
 * (httpasm_decoder_*, M5's client, C5) against zstd 1.5.7, compiled in from its pinned release archive
 * (tests/tools.sh; never part of HttpAsm).
 *
 * The input: a configuration octet, then the octets (so the inputs of tests/fuzz/zstd.c serve here as well, though its
 * octet means something else). Bits 0-2 pick the reference encoder's level for the round trip (1, 3, 6, 9, 12, 16, 19,
 * -5), bit 3 its checksum, bits 4-5 its window (by the level, 1 KiB, 32 KiB, 8 MiB), bit 6 whether it is told the
 * content's size. Every input requires:
 *   - the octets read as a zstd body: the same end as the reference's streaming decoder (coding_compare), which goes on
 *     to another frame as httpasm.h says and is held to RFC 9659's window of 8 MiB: whole, cut short or broken, by a
 *     header, data, a check, a window or a dictionary; and the same content before it. Where they may differ, zstd_judge
 *     says;
 *   - the octets compressed by the reference come back as they were (one input in four, by its hash);
 *   - of every run what coding.h requires: the same at each CPU tier and however it is cut.
 */
#include "coding.h"

#define ZSTD_STATIC_LINKING_ONLY
#include <zstd.h>
#include <zstd_errors.h>

/* zstd_begins: whether an octet behind a whole frame begins another, as httpasm.h says. */
static int zstd_begins(uint8_t octet)
{
    return octet == 0x28 || (octet & 0xF0) == 0x50;
}

/* zstd_stream: what the zstd library's streaming decoder makes of the body in[0..n) with FUZZ_OUT_MAX of room at out; of its first frame when alone is
 * set. (Of a call that ends in an error it says nothing, though that call had decoded a hundred blocks before: its length is what the calls before it gave.) */
static coding_end zstd_stream(const uint8_t *in, size_t n, uint8_t *out, int alone)
{
    static ZSTD_DCtx *d;
    if (d == NULL)
        d = ZSTD_createDCtx();
    FUZZ_CHECK(d != NULL && !ZSTD_isError(ZSTD_DCtx_reset(d, ZSTD_reset_session_and_parameters))
               && !ZSTD_isError(ZSTD_DCtx_setParameter(d, ZSTD_d_windowLogMax, 23)), "no zstd decoder");
    ZSTD_inBuffer i = { in, n, 0 };
    ZSTD_outBuffer o = { out, FUZZ_OUT_MAX, 0 };
    coding_end end = { HTTPASM_DECODER_INPUT, 0, 0, 0 };
    while (i.pos < n) {
        size_t r = ZSTD_decompressStream(d, &o, &i);
        end.length = o.pos;
        if (ZSTD_isError(r)) {
            switch (ZSTD_getErrorCode(r)) {
            case ZSTD_error_prefix_unknown: case ZSTD_error_frameParameter_unsupported: end.answer = -HTTPASM_ERROR_CODING_HEADER; break;
            case ZSTD_error_frameParameter_windowTooLarge: end.answer = -HTTPASM_ERROR_CODING_WINDOW; break;
            case ZSTD_error_dictionary_wrong: end.answer = -HTTPASM_ERROR_CODING_DICTIONARY; break;
            case ZSTD_error_checksum_wrong: end.answer = -HTTPASM_ERROR_CODING_CHECK; break;
            default: end.answer = -HTTPASM_ERROR_CODING_DATA; break;
            }
            return end;
        }
        if (o.pos == o.size) {
            end.answer = HTTPASM_DECODER_OUTPUT;
            return end;
        }
        if (r == 0) {
            if (alone || i.pos == n || !zstd_begins(in[i.pos])) {
                end.answer = HTTPASM_DECODER_DONE;
                end.used = i.pos;
                return end;
            }
        }
    }
    return end;
}

/* zstd_end: a coding_reference: every frame of a body. */
static coding_end zstd_end(const uint8_t *in, size_t n, uint8_t *out, int gzip)
{
    (void)gzip;
    return zstd_stream(in, n, out, 0);
}

/* zstd_empty_block: whether a compressed block of no octets stands among the blocks of the frame in[0..n), before any of the reserved
 * type or cut short. */
static int zstd_empty_block(const uint8_t *in, size_t n)
{
    size_t at = ZSTD_frameHeaderSize(in, n);
    while (!ZSTD_isError(at) && at + 3 <= n) {
        uint32_t header = (uint32_t)in[at] | (uint32_t)in[at + 1] << 8 | (uint32_t)in[at + 2] << 16, type = header >> 1 & 3, size = header >> 3;
        if (type == 2 && size == 0)
            return 1;
        if (type == 3 || (header & 1) != 0)
            return 0;
        at += 3 + (type == 1 ? 1 : size);
    }
    return 0;
}

/* zstd_to_come: where the frame in[0..n) is cut short in the middle of a raw block, the octets that this block has still to bring; else 0. */
static size_t zstd_to_come(const uint8_t *in, size_t n)
{
    size_t at = ZSTD_frameHeaderSize(in, n);
    while (!ZSTD_isError(at) && at + 3 <= n) {
        uint32_t header = (uint32_t)in[at] | (uint32_t)in[at + 1] << 8 | (uint32_t)in[at + 2] << 16, type = header >> 1 & 3, size = header >> 3;
        at += 3;
        if (type == 1)
            size = 1;
        if (size > n - at)
            return type == 0 ? size - (n - at) : 0;
        if (type == 3 || (header & 1) != 0)
            return 0;
        at += size;
    }
    return 0;
}

/* zstd_unsized: what the frame in[0..n), whose header is h, holds: the reference's end of it once its header says neither a size nor a check, so that every block that reads
 * counts, whatever the frame claims. (A size that the room has would also send it another way, in one go.) The content goes to out. */
static coding_end zstd_unsized(const uint8_t *in, size_t n, const ZSTD_FrameHeader *h, uint8_t *out)
{
    static uint8_t frame[FUZZ_MAX + 16];
    size_t dictionary = (size_t)1 << (in[4] & 3) >> 1, at = 6, log = 10;
    memcpy(frame, in, 4);
    frame[4] = in[4] & 3;
    if (in[4] & 0x20) {                     /* a single segment has no window descriptor: its content's size is its window */
        while (log < 41 && (uint64_t)1 << log < h->windowSize)
            log++;
        frame[5] = (uint8_t)((log - 10) << 3);
        memcpy(frame + 6, in + 5, dictionary);
    } else {
        memcpy(frame + 5, in + 5, 1 + dictionary);
    }
    at += dictionary;
    memcpy(frame + at, in + h->headerSize, n - h->headerSize);
    return zstd_stream(frame, at + n - h->headerSize, out, 1);
}

/* The largest window that a frame may name (RFC 9659 3). HttpAsm holds every frame to it, the reference those that it streams (ZSTD_d_windowLogMax). */
enum { ZSTD_WINDOW_MOST = 8 << 20 };

/* A frame of a body: its header, its octets, the content before it, whether its header says the content's size, and what it holds (zstd_unsized). */
typedef struct zstd_place {
    ZSTD_FrameHeader h;
    const uint8_t *in;
    size_t n, before;
    int sized;
    coding_end holds;
} zstd_place;

/* zstd_frame_at: the frame of the body in[0..n) that HttpAsm stopped in, which gave length octets before; 0 when there is none that it may have stopped in. It passes no frame that is
 * broken or cut short, none that holds another number of octets than it says, none with a window that is too large, and none with an empty compressed block. */
static int zstd_frame_at(const uint8_t *in, size_t n, size_t length, zstd_place *place)
{
    static uint8_t content[FUZZ_OUT_MAX];
    for (place->before = 0; n != 0; ) {
        size_t frame = ZSTD_findFrameCompressedSize(in, n);
        int whole = !ZSTD_isError(frame);
        if (ZSTD_getFrameHeader(&place->h, in, n) != 0)
            return 0;
        if (place->h.frameType == ZSTD_frame) {
            place->in = in;
            place->n = whole ? frame : n;
            place->sized = (in[4] & 0x20) != 0 || in[4] >> 6 != 0;
            place->holds = zstd_unsized(in, place->n, &place->h, content);
            if (place->holds.answer != HTTPASM_DECODER_DONE || length < place->before + place->holds.length)
                return 1;
            if (!whole || (place->sized && place->h.frameContentSize != place->holds.length) || place->h.windowSize > ZSTD_WINDOW_MOST || zstd_empty_block(in, place->n))
                return length == place->before + place->holds.length;
            place->before += place->holds.length;
        }
        if (!whole)
            return 0;
        in += frame;
        n -= frame;
    }
    return 0;
}

/* zstd_judge: a coding_judge. What the reference does otherwise than RFC 8878 and RFC 9659, or than HttpAsm, and how HttpAsm's answer is held all the same, by the frame that it stopped in:
 *   - it looks at a frame's window and at its dictionary in another order, and at the window not at all where it decodes the frame in one go (a frame that is
 *     all there and says a size that the room has). HttpAsm refuses every window past the limit, before any octet of the frame;
 *   - it tells a content of another size than the header's as corruption, once the frame ends; when it streams, not where the last block is a raw one of no octets; and it reads a size of 8 octets that are
 *     all ones as none. HttpAsm answers HTTPASM_ERROR_CODING_CHECK: at its end for a frame that holds less than it says, and before the first block that passes the size, by that one's header where it can;
 *   - it refuses an RLE block of no octets in a single segment of none, whose blocks have none at the most;
 *   - it passes over a compressed block of no octets, as it does over any empty one, though only when it streams (3.1.1.3: such a block has two sections, an octet each at the least). What it finds wrong
 *     behind such a block, a check say, it answers without a word of the octets that the same call had given before;
 *   - it takes a raw or an RLE block past Block_Maximum_Size (3.1.1.2.4: the smaller of Window_Size and 128 KiB) where it decodes the frame in one go, and refuses it as HttpAsm does when it streams: so what it
 *     says of the frame streamed (zstd_unsized) decides, here as for any other fault that it finds that way alone;
 *   - it takes an offset past Window_Size (3.1.1.4 does not) as far as its buffer reaches, which takes a frame that is
 *     no single segment and has content before the block that HttpAsm refused. */
static int zstd_judge(const uint8_t *in, size_t n, coding_end theirs, coding_end ours)
{
    if ((ours.answer == -HTTPASM_ERROR_CODING_DICTIONARY && theirs.answer == -HTTPASM_ERROR_CODING_WINDOW)
        || (theirs.answer == -HTTPASM_ERROR_CODING_DICTIONARY && ours.answer == -HTTPASM_ERROR_CODING_WINDOW))
        return ours.length == theirs.length;
    zstd_place place;
    if (!zstd_frame_at(in, n, ours.length, &place))
        return 0;
    uint64_t size = place.h.frameContentSize;       /* (ZSTD_CONTENTSIZE_UNKNOWN is that size of all ones) */
    size_t got = ours.length - place.before;
    if (ours.answer == -HTTPASM_ERROR_CODING_WINDOW && place.h.windowSize > ZSTD_WINDOW_MOST)
        return got == 0;
    if (size == 0 && (place.in[4] & 0x20) != 0)
        return 1;
    if (ours.answer == -HTTPASM_ERROR_CODING_CHECK && place.sized) {
        if (place.holds.answer == HTTPASM_DECODER_DONE && place.holds.length <= size)
            return place.holds.length < size && got == place.holds.length;
        if (place.holds.answer == HTTPASM_DECODER_INPUT && place.holds.length + zstd_to_come(place.in, place.n) <= size)
            return 0;
        return got <= size && size - got < (128 << 10);
    }
    if (ours.answer == -HTTPASM_ERROR_CODING_DATA && place.holds.answer == ours.answer && place.holds.length <= got)
        return 1;                           /* (its length may be less: of the call that met the fault it does not say what came before) */
    if (ours.answer == -HTTPASM_ERROR_CODING_DATA && zstd_empty_block(place.in, place.n))
        return theirs.answer < 0 || theirs.length >= ours.length;
    return ours.answer == -HTTPASM_ERROR_CODING_DATA && (theirs.answer < 0 || theirs.length >= ours.length) && got > 0 && place.h.windowSize != size;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0 || size > FUZZ_MAX)
        return 0;
    static const int levels[8] = { 1, 3, 6, 9, 12, 16, 19, -5 };
    static const int windows[4] = { 0, 10, 15, 23 };
    uint8_t config = data[0];
    const uint8_t *octets = data + 1, *content;
    size_t n = size - 1;
    uint64_t hash = fuzz_hash(data, size);

    /* the octets as a body (a frame that is all there the reference does in one go, and gives nothing of it if it is broken) */
    coding_compare(HTTPASM_CODING_ZSTD, octets, n, hash, zstd_end, 0, 1, zstd_judge);

    /* the octets compressed, and back */
    if ((hash >> 20) % 4 != 0)
        return 0;
    static uint8_t body[2 * FUZZ_MAX + 1024];
    static ZSTD_CCtx *c;
    if (c == NULL)
        c = ZSTD_createCCtx();
    FUZZ_CHECK(c != NULL, "ZSTD_createCCtx failed");
    ZSTD_CCtx_reset(c, ZSTD_reset_session_and_parameters);
    ZSTD_CCtx_setParameter(c, ZSTD_c_compressionLevel, levels[config & 7]);
    ZSTD_CCtx_setParameter(c, ZSTD_c_checksumFlag, config >> 3 & 1);
    ZSTD_CCtx_setParameter(c, ZSTD_c_windowLog, windows[config >> 4 & 3]);
    if (config & 0x40)
        ZSTD_CCtx_setPledgedSrcSize(c, n);
    ZSTD_inBuffer i = { octets, n, 0 };
    ZSTD_outBuffer o = { body, sizeof body, 0 };
    /* (two pieces, so that a frame of unknown size is not made into a single segment) */
    i.size = n / 2;
    FUZZ_CHECK(!ZSTD_isError(ZSTD_compressStream2(c, &o, &i, ZSTD_e_continue)), "ZSTD_compressStream2 failed");
    i.size = n;
    size_t left = ZSTD_compressStream2(c, &o, &i, ZSTD_e_end);
    FUZZ_CHECK(left == 0, "ZSTD_compressStream2 did not end: %s", ZSTD_getErrorName(left));
    coding_end ours = coding_check(HTTPASM_CODING_ZSTD, body, o.pos, hash, &content);
    FUZZ_CHECK(ours.answer == HTTPASM_DECODER_DONE && ours.length == n && ours.used == o.pos && memcmp(content, octets, n) == 0,
               "zstd's level %d: %d after %zu of %zu octets, %zu of %zu used", levels[config & 7], ours.answer, ours.length, n, ours.used, o.pos);
    return 0;
}
