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

/* zstd_end: a coding_reference, the zstd library's streaming decoder. */
static coding_end zstd_end(const uint8_t *in, size_t n, uint8_t *out, int gzip)
{
    (void)gzip;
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
            if (i.pos == n || !zstd_begins(in[i.pos])) {
                end.answer = HTTPASM_DECODER_DONE;
                end.used = i.pos;
                return end;
            }
        }
    }
    return end;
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

/* zstd_frame_at: the frame of the body in[0..n) that a decoder stopped in which gave length octets before: its header in *h, its
 * first octet in *first and the content before it in *before; 0 when it cannot be told. A frame that the reference takes whole and that
 * ends after just so many octets has been passed, but for one with an empty compressed block, which HttpAsm never passes. */
static int zstd_frame_at(const uint8_t *in, size_t n, size_t length, ZSTD_FrameHeader *h, const uint8_t **first, size_t *before)
{
    static uint8_t content[FUZZ_OUT_MAX];
    for (*before = 0; n != 0; ) {
        size_t frame = ZSTD_findFrameCompressedSize(in, n);
        if (ZSTD_getFrameHeader(h, in, n) != 0)
            return 0;
        coding_end one = zstd_end(in, ZSTD_isError(frame) ? n : frame, content, 0);
        *first = in;
        if (length < *before + one.length || one.answer != HTTPASM_DECODER_DONE
            || (length == *before + one.length && h->frameType == ZSTD_frame && zstd_empty_block(in, frame)))
            return h->frameType == ZSTD_frame;
        *before += one.length;
        in += frame;
        n -= frame;
    }
    return 0;
}

/* zstd_judge: a coding_judge. Where the reference parts from RFC 8878 or from us, in the frame that one of the two stops in:
 *   - it looks at a frame's window and at its dictionary in another order;
 *   - it reads a content size of 8 octets that are all ones as none at all;
 *   - it refuses an RLE block of no octets in a single segment of none, whose blocks have none at the most;
 *   - it passes over a compressed block of no octets, as it does over any empty one, though only when it streams: with the frame whole
 *     before it, it refuses it as HttpAsm does (3.1.1.3: such a block has two sections, an octet each at the least). What it finds wrong
 *     behind such a block, a check say, it answers without a word of the octets that the same call had given before;
 *   - it tells a content of another size than the header's as corruption, and only at the frame's end: it gives the block that
 *     passes that size (but not the last one of a content that is too short), a raw one as it comes, which HttpAsm refuses by its
 *     header, and goes on to the next as long as there is one;
 *   - it takes an offset past Window_Size (3.1.1.4 does not) as far as its buffer reaches, which takes a frame that is
 *     no single segment and has content before the block that HttpAsm refused. */
static int zstd_judge(const uint8_t *in, size_t n, coding_end theirs, coding_end ours)
{
    if ((ours.answer == -HTTPASM_ERROR_CODING_DICTIONARY && theirs.answer == -HTTPASM_ERROR_CODING_WINDOW)
        || (theirs.answer == -HTTPASM_ERROR_CODING_DICTIONARY && ours.answer == -HTTPASM_ERROR_CODING_WINDOW))
        return ours.length == theirs.length;
    ZSTD_FrameHeader h;
    const uint8_t *first;
    size_t before;
    if (!zstd_frame_at(in, n, ours.length, &h, &first, &before))
        return 0;
    if (h.frameContentSize == ZSTD_CONTENTSIZE_UNKNOWN && first[4] >> 6 == 3)
        return 1;
    if (h.frameContentSize == 0 && (first[4] & 0x20) != 0)
        return 1;
    if (ours.answer == -HTTPASM_ERROR_CODING_CHECK && h.frameContentSize != ZSTD_CONTENTSIZE_UNKNOWN)
        return theirs.answer == -HTTPASM_ERROR_CODING_DATA ? ours.length <= theirs.length + (128 << 10) && theirs.length <= ours.length + (128 << 10)
                                                           : theirs.answer == HTTPASM_DECODER_INPUT
                                                                 && theirs.length - before + zstd_to_come(first, n - (size_t)(first - in)) > h.frameContentSize;
    if (ours.answer == -HTTPASM_ERROR_CODING_DATA && zstd_empty_block(first, n - (size_t)(first - in)))
        return theirs.answer < 0 || theirs.length >= ours.length;
    return ours.answer == -HTTPASM_ERROR_CODING_DATA && theirs.length >= ours.length && ours.length > before && h.windowSize != h.frameContentSize;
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
