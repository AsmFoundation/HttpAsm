/*
 * coding_zstd.c - differential fuzzing of the content coding zstd undone piece by piece
 * (httpasm_decoder_*, M5's client, C5) against zstd 1.5.7, compiled in from its pinned release archive
 * (tests/tools.sh; never part of HttpAsm).
 *
 * The input: a configuration octet, then the octets (so the inputs of tests/fuzz/zstd.c serve here as well, though its
 * octet means something else). Bits 0-2 pick the reference encoder's level for the round trip (1, 3, 6, 9, 12, 16, 19,
 * -5), bit 3 its checksum, bits 4-5 its window (by the level, 1 KiB, 32 KiB, 8 MiB), bit 6 whether it is told the
 * content's size. Every input requires:
 *   - the octets read as a zstd body: the same end as zstd_walk finds (coding_compare): whole, cut short or broken, by a
 *     header, data, a check, a window or a dictionary; and exactly the same content before it. There the reference reads
 *     every frame's header and decodes every block, one at a time. What holds them together - how large a window and a
 *     block may be, how much all of a frame's blocks make, whether another frame follows - is read here, by RFC 8878,
 *     RFC 9659 and httpasm.h: the reference's own answer to it depends on how a body comes. A frame that is all there and
 *     says its size it decodes in one go, whatever its window and however long its raw blocks are, and where it finds a
 *     fault it does not say how much it had decoded. Where the two may differ all the same, zstd_judge says;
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

/* The largest window that a frame may name (RFC 9659 3), and the Window_Descriptor that names it (RFC 8878 3.1.1.1.2). */
enum { ZSTD_WINDOW_MOST = 8 << 20, ZSTD_WINDOW_MOST_NAMED = (23 - 10) << 3 };

/* What zstd_judge asks zstd_walk about a body.
 *   at      in: the content before a block.
 *   far     out: where in the body the Window_Descriptor of that block's frame stands, if it is a compressed block by whose
 *           end the frame holds more than its window: an offset in it may reach past the window. Else 0.
 *   either  out: whether the walk ended in a compressed block that may have two faults, one of them that it makes more than
 *           the size its frame says leaves. */
typedef struct zstd_asked {
    size_t at, far;
    int either;
} zstd_asked;

/* zstd_ended: a coding_end of zstd_walk's: the answer, and the content before it. */
static coding_end zstd_ended(int answer, size_t length)
{
    return (coding_end){ answer, length, 0, 0 };
}

/* zstd_give: the next n octets at in to the reference's streaming decoder d, what they make behind what stands in *o
 * -> whether it takes them. */
static int zstd_give(ZSTD_DCtx *d, const uint8_t *in, size_t n, ZSTD_outBuffer *o)
{
    ZSTD_inBuffer i = { in, n, 0 };
    while (i.pos < n)
        if (ZSTD_isError(ZSTD_decompressStream(d, o, &i)))
            return 0;
    return 1;
}

/* zstd_open: the reference's decoder d begun anew for the blocks of the frame at in, whose header is h: with its window, or for
 * a single segment, which names none, one that holds all its content; and with its checksum. The size is left out: the
 * reference could decode a frame with one in one go, and refuses other content in a way and at a place of its own. */
static void zstd_open(ZSTD_DCtx *d, const uint8_t *in, const ZSTD_FrameHeader *h, ZSTD_outBuffer *o)
{
    uint8_t header[6];
    unsigned log = 10;
    while ((uint64_t)1 << log < h->windowSize)
        log++;
    memcpy(header, in, 4);
    header[4] = in[4] & 0x04;
    header[5] = (in[4] & 0x20) != 0 ? (uint8_t)((log - 10) << 3) : in[5];
    FUZZ_CHECK(!ZSTD_isError(ZSTD_DCtx_reset(d, ZSTD_reset_session_only)) && zstd_give(d, header, sizeof header, o),
               "the reference refuses a header with nothing but a window");
}

/* The content that zstd_walk found last: FUZZ_OUT_MAX octets, and room for all of a block that begins before their end. */
static uint8_t zstd_content[FUZZ_OUT_MAX + ZSTD_BLOCKSIZE_MAX];

/* zstd_walk: how the zstd body in[0..n) ends with FUZZ_OUT_MAX of room, its content in zstd_content. Of two faults in a header it
 * tells the one that HttpAsm's decoder comes to first, and a fault that a header shows before any content behind it, so
 * that kind and place can be compared as they are. */
static coding_end zstd_walk(const uint8_t *in, size_t n, zstd_asked *asked)
{
    static ZSTD_DCtx *d;
    if (d == NULL)
        d = ZSTD_createDCtx();
    FUZZ_CHECK(d != NULL, "ZSTD_createDCtx failed");
    ZSTD_outBuffer o = { zstd_content, sizeof zstd_content, 0 };
    size_t at = 0;
    asked->far = 0;
    asked->either = 0;
    do {
        /* a frame's header (3.1.1.1), or a frame to pass over (3.1.2) */
        const uint8_t *frame = in + at;
        ZSTD_FrameHeader h;
        size_t missing = ZSTD_getFrameHeader(&h, frame, n - at);
        ZSTD_ErrorCode fault = ZSTD_getErrorCode(missing);
        if (fault != ZSTD_error_no_error && fault != ZSTD_error_frameParameter_windowTooLarge)
            return zstd_ended(-HTTPASM_ERROR_CODING_HEADER, o.pos);
        if (fault == ZSTD_error_no_error && missing != 0)
            return zstd_ended(HTTPASM_DECODER_INPUT, o.pos);
        if (fault == ZSTD_error_no_error && h.frameType == ZSTD_skippableFrame) {
            if (n - at - h.headerSize < h.frameContentSize)
                return zstd_ended(HTTPASM_DECODER_INPUT, o.pos);
            at += h.headerSize + (size_t)h.frameContentSize;
            continue;
        }
        size_t id = (frame[4] & 0x20) != 0 ? 5 : 6, id_end = id + ((size_t)1 << (frame[4] & 3) >> 1);
        for (; id < id_end; id++)
            if (frame[id] != 0)
                return zstd_ended(-HTTPASM_ERROR_CODING_DICTIONARY, o.pos);
        if (fault != ZSTD_error_no_error || h.windowSize > ZSTD_WINDOW_MOST)
            return zstd_ended(-HTTPASM_ERROR_CODING_WINDOW, o.pos);
        int sized = (frame[4] & 0x20) != 0 || frame[4] >> 6 != 0, last;     /* (2^64 - 1 is a size too, though the reference has it stand for none) */
        size_t begin = o.pos;
        zstd_open(d, frame, &h, &o);
        at += h.headerSize;
        do {
            /* a block (3.1.1.2): what its header says decides first, then what it holds */
            if (n - at < 3)
                return zstd_ended(HTTPASM_DECODER_INPUT, o.pos);
            uint32_t header = (uint32_t)in[at] | (uint32_t)in[at + 1] << 8 | (uint32_t)in[at + 2] << 16;
            uint32_t type = header >> 1 & 3, size = header >> 3;
            size_t before = o.pos, body = type == 1 ? 1 : size, there = body < n - at - 3 ? body : n - at - 3;
            uint64_t left = h.frameContentSize - (before - begin);          /* (of 2^64 - 1 where the frame says no size) */
            int tight = left < h.blockSizeMax;
            last = header & 1;
            if (size > h.blockSizeMax || type == 3 || (type == 2 && size == 0))     /* (a compressed one has two sections: 3.1.1.3) */
                return zstd_ended(-HTTPASM_ERROR_CODING_DATA, before);
            if (type != 2 && size > left && (type == 0 || there != 0))      /* (HttpAsm looks at an RLE block once its octet is there) */
                return zstd_ended(-HTTPASM_ERROR_CODING_CHECK, before);
            if (!zstd_give(d, in + at, 3 + there, &o)) {
                asked->either = tight;                      /* (it may pass the size before the place where it does not read) */
                return zstd_ended(-HTTPASM_ERROR_CODING_DATA, before);
            }
            size_t made = o.pos - before;
            int past_window = o.pos - begin > h.windowSize;
            if (type == 2 && made > (tight ? left : h.blockSizeMax)) {
                /* (it may have more literals than any block may, or an offset past the window) */
                asked->either = tight && (made > h.blockSizeMax || past_window);
                return zstd_ended(tight ? -HTTPASM_ERROR_CODING_CHECK : -HTTPASM_ERROR_CODING_DATA, before);
            }
            if (type == 2 && before == asked->at && made != 0 && past_window)
                asked->far = (size_t)(frame - in) + 5;
            if (o.pos >= FUZZ_OUT_MAX)
                return zstd_ended(HTTPASM_DECODER_OUTPUT, FUZZ_OUT_MAX);
            if (there < body)
                return zstd_ended(HTTPASM_DECODER_INPUT, o.pos);
            at += 3 + body;
        } while (!last);
        if (sized && o.pos - begin != h.frameContentSize)
            return zstd_ended(-HTTPASM_ERROR_CODING_CHECK, o.pos);
        if (h.checksumFlag != 0) {
            if (n - at < 4)
                return zstd_ended(HTTPASM_DECODER_INPUT, o.pos);
            if (!zstd_give(d, in + at, 4, &o))
                return zstd_ended(-HTTPASM_ERROR_CODING_CHECK, o.pos);
            at += 4;
        }
    } while (at < n && zstd_begins(in[at]));
    return (coding_end){ HTTPASM_DECODER_DONE, o.pos, at, 0 };
}

/* zstd_end: a coding_reference: zstd_walk's answer. */
static coding_end zstd_end(const uint8_t *in, size_t n, uint8_t *out, int gzip)
{
    (void)gzip;
    zstd_asked nothing = { SIZE_MAX, 0, 0 };
    coding_end end = zstd_walk(in, n, &nothing);
    memcpy(out, zstd_content, end.length);
    return end;
}

/* zstd_judge: a coding_judge. In a compressed block, and there alone, HttpAsm may end in another way than zstd_walk:
 *   - at an offset past Window_Size (3.1.1.4), which the reference takes as far as its buffer reaches. That needs a frame
 *     that holds more than its window by the end of the block, and the window has to be the reason: with the largest one
 *     in its header HttpAsm takes that block too;
 *   - by the other one of two faults, where a block that makes more than its frame's size leaves has another fault as well:
 *     HttpAsm tells the one it meets first, and the reference knows nothing of the size. */
static int zstd_judge(const uint8_t *in, size_t n, coding_end theirs, coding_end ours)
{
    zstd_asked asked = { ours.length, 0, 0 };
    zstd_walk(in, n, &asked);
    if (asked.far != 0 && ours.answer == -HTTPASM_ERROR_CODING_DATA) {
        static uint8_t widened[FUZZ_MAX], content[FUZZ_OUT_MAX];
        memcpy(widened, in, n);
        widened[asked.far] = ZSTD_WINDOW_MOST_NAMED;
        return coding_decode(HTTPASM_CODING_ZSTD, widened, n, content, 0, 0).length > ours.length;
    }
    return asked.either && theirs.length == ours.length
        && (theirs.answer == -HTTPASM_ERROR_CODING_DATA || theirs.answer == -HTTPASM_ERROR_CODING_CHECK)
        && (ours.answer == -HTTPASM_ERROR_CODING_DATA || ours.answer == -HTTPASM_ERROR_CODING_CHECK);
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

    /* the octets as a body */
    coding_compare(HTTPASM_CODING_ZSTD, octets, n, hash, zstd_end, 0, 0, zstd_judge);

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
