/*
 * zstd.c - differential fuzzing of HttpAsm's Zstandard codec (httpasm_zstd_decompress,
 * httpasm_zstd_compress, httpasm_xxh64: M2 step 4g, TLS certificate compression's "zstd", RFC
 * 8879) against zstd 1.5.7, compiled in from its pinned release tarball (tests/tools.sh; never
 * part of HttpAsm; without legacy formats or assembly).
 *
 * The input: a configuration octet, then the octets. The configuration's bits 0-3 pick the
 * reference encoder's level for the round trip (from -5 to 19; above 9 only for inputs up to 8
 * KiB, which the high levels compress slowly), bit 4 its content checksum, bit
 * 5 a window of 2^10 (many small blocks, tables repeated across them) instead of the level's,
 * bits 6-7 the decoder's capacity: 0-2 FUZZ_OUT_MAX, 3 a capacity from the input's hash, 0 to
 * 4,095 octets. Every input requires:
 *   - the octets read as Zstandard frames, whole: what HttpAsm takes, zstd's one-shot
 *     ZSTD_decompress takes with the same octets; and against zstd's bufferless streaming
 *     decoder (ZSTD_decompressBegin/Continue, frame after frame: it checks every block against
 *     Block_Maximum_Size, as the RFC and HttpAsm do; one-shot mode does not) with room for a block
 *     more than FUZZ_OUT_MAX: when it takes them, HttpAsm gives its octets, or -2 past the
 *     capacity; when what it takes passes FUZZ_OUT_MAX, -2; when it refuses them, -1 at
 *     FUZZ_OUT_MAX, -1 or -2 below (the fault's place is not reported) - and at FUZZ_OUT_MAX too
 *     where a block that began behind FUZZ_OUT_MAX - Block_Maximum_Size is refused, for what it
 *     gives before its fault may have no room there. In every other block a fault is -1: "-2" says
 *     that more room might help. (zstd's "no room", dstSize_tooSmall, is no verdict on the octets,
 *     so it has room for any block. Until 2026-12-28 it was taken for one: where a block's
 *     bitstream is over before its sequences are, HttpAsm refuses at once, and zstd goes on with
 *     zeros until the last of them, or the room's end: seeds/zstd/bitstream-over-early.)
 *     Where zstd and the RFC part, the RFC holds and
 *     those inputs are left out of the comparison: an empty input (zstd: 0 octets; RFC 8878 3:
 *     one frame at least); a frame whose 8-octet Frame_Content_Size is all ones (zstd reads it as
 *     "unknown"); a single segment of content size 0 (Block_Maximum_Size 0: zstd's bufferless
 *     decoder measures an RLE block by its one content octet and refuses even a count of 0,
 *     which the RFC's Block_Size allows). Nothing written past the capacity (the output ends at
 *     an inaccessible page);
 *   - the round trips: the octets compressed by zstd (ZSTD_compress2 at the level, window and
 *     checksum) decompress in HttpAsm to the octets; compressed by HttpAsm (within
 *     httpasm_zstd_compress_bound: 14 + length + 3 per 6,144 octets), they decompress in zstd and
 *     in HttpAsm to the octets, and compressing again gives the same frame;
 *   - XXH64 as zstd's own (ZSTD_XXH64) over the octets, from seed 0 and a seed the hash picks.
 * The codec has no CPU tiers: it runs once.
 */
#include "fuzz.h"

#define ZSTD_STATIC_LINKING_ONLY
#define ZSTD_DISABLE_DEPRECATE_WARNINGS
#include "zstd.h"

/* zstd's XXH64, as its build names it (XXH_NAMESPACE ZSTD_). */
unsigned long long ZSTD_XXH64(const void *input, size_t length, unsigned long long seed);

/* The reference's verdict: refused; taken; taken as far as a block that passes FUZZ_OUT_MAX; refused in a block that might have
 * passed FUZZ_OUT_MAX before its fault shows, so that a decoder with that much room may as well say that it ran out of it. */
enum { REFUSED, TAKEN, OUT_OF_ROOM, REFUSED_OR_OUT_OF_ROOM };

/* The reference's room: whatever a block may give (ZSTD_BLOCKSIZE_MAX, 128 KiB) fits behind FUZZ_OUT_MAX octets. */
enum { STRICT_ROOM = FUZZ_OUT_MAX + ZSTD_BLOCKSIZE_MAX };

/* strict: zstd's bufferless streaming decoder over stream[0..n), frames back to back as
 * ZSTD_decompress walks them (fewer than 5 octets left: refused), into out, which has STRICT_ROOM
 * octets; *written its octets, FUZZ_OUT_MAX at most. Returns one of the verdicts above. */
static int strict(uint8_t *out, const uint8_t *stream, size_t n, size_t *written)
{
    static ZSTD_DCtx *dctx;
    if (dctx == NULL)
        dctx = ZSTD_createDCtx();
    FUZZ_CHECK(dctx != NULL, "ZSTD_createDCtx failed");
    size_t at = 0, total = 0;
    *written = 0;
    if (n == 0)
        return REFUSED;
    while (at < n) {
        if (n - at < 5)
            return REFUSED;
        /* (0 while the header itself does not read, and for a skippable frame: nothing is written there, so the room has no part in it) */
        ZSTD_frameHeader header;
        size_t block_max = ZSTD_getFrameHeader(&header, stream + at, n - at) == 0 ? header.blockSizeMax : 0;
        if (ZSTD_isError(ZSTD_decompressBegin(dctx)))
            return REFUSED;
        for (;;) {
            size_t need = ZSTD_nextSrcSizeToDecompress(dctx);
            if (need == 0)
                break;
            if (need > n - at)
                return REFUSED;
            size_t got = ZSTD_decompressContinue(dctx, out + total, STRICT_ROOM - total, stream + at, need);
            if (ZSTD_isError(got))      /* ("no room" here is a block that gives more than any may) */
                return FUZZ_OUT_MAX - total < block_max ? REFUSED_OR_OUT_OF_ROOM : REFUSED;
            total += got;
            if (total > FUZZ_OUT_MAX)
                return OUT_OF_ROOM;
            *written = total;
            at += need;
        }
    }
    return TAKEN;
}

/* laxer: whether a frame of stream[0..n) - walked as zstd walks them - is one where zstd and the
 * RFC part (this file's header): an 8-octet Frame_Content_Size of all ones (zstd's "unknown"), or
 * a single segment of content size 0 (written in 1, 4 or 8 octets; the 2-octet form adds 256).
 * The comparison with the bufferless decoder leaves those inputs out. */
static int laxer(const uint8_t *stream, size_t n)
{
    size_t at = 0;
    while (at + 5 <= n) {
        uint32_t magic = (uint32_t)stream[at] | (uint32_t)stream[at + 1] << 8 | (uint32_t)stream[at + 2] << 16 |
                         (uint32_t)stream[at + 3] << 24;
        if ((magic & 0xFFFFFFF0u) == 0x184D2A50u) {
            if (n - at < 8)
                return 0;
            uint32_t skip = (uint32_t)stream[at + 4] | (uint32_t)stream[at + 5] << 8 | (uint32_t)stream[at + 6] << 16 |
                            (uint32_t)stream[at + 7] << 24;
            if (skip > n - at - 8)
                return 0;
            at += 8 + skip;
            continue;
        }
        if (magic != 0xFD2FB528u)
            return 0;
        size_t size = ZSTD_findFrameCompressedSize(stream + at, n - at);
        uint8_t fhd = stream[at + 4];
        int single = fhd >> 5 & 1;
        size_t fcs = at + 5 + (single ? 0 : 1) + (size_t[]){ 0, 1, 2, 4 }[fhd & 3];
        size_t fcs_size = (size_t[]){ (size_t)single, 2, 4, 8 }[fhd >> 6];
        if (fcs + fcs_size <= n) {
            int ones = fcs_size == 8, zeros = fcs_size != 2;
            for (size_t i = 0; i < fcs_size; i++) {
                ones &= stream[fcs + i] == 0xFF;
                zeros &= stream[fcs + i] == 0;
            }
            if (ones || (single && fcs_size != 0 && zeros))
                return 1;
        }
        if (ZSTD_isError(size))
            return 0;
        at += size;
    }
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0 || size > FUZZ_MAX)
        return 0;
    static const int levels[16] = { -5, -1, 1, 2, 3, 4, 5, 6, 7, 8, 9, 11, 13, 15, 17, 19 };
    uint8_t config = data[0];
    const uint8_t *octets = data + 1;
    size_t n = size - 1;
    uint64_t hash = fuzz_hash(data, size);
    size_t capacity = (config >> 6) < 3 ? FUZZ_OUT_MAX : (size_t)(hash % 4096);

    /* the octets as frames */
    static uint8_t expected[STRICT_ROOM], back[STRICT_ROOM];
    size_t w;
    int r = strict(expected, octets, n, &w);
    uint8_t *in = fuzz_place(octets, n);
    uint8_t *out = fuzz_out(capacity);
    int64_t a = httpasm_zstd_decompress(capacity == 0 ? NULL : out, capacity, n == 0 ? NULL : in, n);
    FUZZ_CHECK(a >= -2, "an answer below -2: %lld", (long long)a);
    if (a >= 0) {
        size_t one = ZSTD_decompress(back, FUZZ_OUT_MAX, octets, n);
        FUZZ_CHECK(!ZSTD_isError(one) && one == (size_t)a && memcmp(back, out, one) == 0,
                   "HttpAsm took %zu octets to %lld, zstd's ZSTD_decompress answered %s (%zu)", n, (long long)a,
                   ZSTD_isError(one) ? ZSTD_getErrorName(one) : "other octets", one);
    }
    if (n != 0 && !laxer(octets, n)) {
        if (r == TAKEN) {
            if (w <= capacity) {
                FUZZ_CHECK(a == (int64_t)w, "zstd took %zu octets to %zu, HttpAsm answered %lld (capacity %zu)", n, w,
                           (long long)a, capacity);
                FUZZ_CHECK(memcmp(out, expected, w) == 0, "the outputs differ (%zu octets)", w);
            } else {
                FUZZ_CHECK(a == -2, "zstd's %zu octets pass the capacity %zu: HttpAsm answered %lld", w, capacity,
                           (long long)a);
            }
        } else if (r == OUT_OF_ROOM) {
            FUZZ_CHECK(a == -2, "what zstd took passes the room, HttpAsm answered %lld", (long long)a);
        } else {
            FUZZ_CHECK(a < 0, "zstd refused what HttpAsm took (%lld octets)", (long long)a);
            if (r == REFUSED && capacity == FUZZ_OUT_MAX)
                FUZZ_CHECK(a == -1, "zstd refused it within its room, HttpAsm answered %lld", (long long)a);
        }
    }

    /* zstd's frame: HttpAsm gives the octets back at exactly their length */
    static ZSTD_CCtx *cctx;
    if (cctx == NULL)
        cctx = ZSTD_createCCtx();
    FUZZ_CHECK(cctx != NULL, "ZSTD_createCCtx failed");
    ZSTD_CCtx_reset(cctx, ZSTD_reset_session_and_parameters);
    int level = levels[config & 15];
    if (level > 9 && n > 8192)
        level = 9;                      /* (the high levels are slow on large inputs) */
    ZSTD_CCtx_setParameter(cctx, ZSTD_c_compressionLevel, level);
    ZSTD_CCtx_setParameter(cctx, ZSTD_c_checksumFlag, (config >> 4) & 1);
    if (config & 0x20)
        ZSTD_CCtx_setParameter(cctx, ZSTD_c_windowLog, 10);
    static uint8_t theirs[2 * FUZZ_MAX + 1024];
    size_t theirs_n = ZSTD_compress2(cctx, theirs, sizeof theirs, octets, n);
    FUZZ_CHECK(!ZSTD_isError(theirs_n), "ZSTD_compress2 failed: %s", ZSTD_getErrorName(theirs_n));
    in = fuzz_place(theirs, theirs_n);
    out = fuzz_out(n);
    a = httpasm_zstd_decompress(n == 0 ? NULL : out, n, in, theirs_n);
    FUZZ_CHECK(a == (int64_t)n && memcmp(out, octets, n) == 0, "zstd's level-%d frame of %zu octets: HttpAsm %lld",
               level, n, (long long)a);

    /* HttpAsm's frame: zstd's decoders and HttpAsm's own, and the same frame again */
    static uint8_t ours[2 * FUZZ_MAX + 64], again[2 * FUZZ_MAX + 64];
    size_t bound = httpasm_zstd_compress_bound(n);
    in = fuzz_place(octets, n);
    int64_t c = httpasm_zstd_compress(ours, bound, n == 0 ? NULL : in, n);
    FUZZ_CHECK(c > 0 && (size_t)c <= bound, "HttpAsm's frame of %zu octets: %lld (bound %zu)", n, (long long)c, bound);
    FUZZ_CHECK(httpasm_zstd_compress(again, bound, n == 0 ? NULL : in, n) == c && memcmp(again, ours, (size_t)c) == 0,
               "compressing twice gave two frames");
    size_t one = ZSTD_decompress(back, FUZZ_OUT_MAX, ours, (size_t)c);
    FUZZ_CHECK(!ZSTD_isError(one) && one == n && memcmp(back, octets, n) == 0, "zstd read HttpAsm's frame as %s (%zu)",
               ZSTD_isError(one) ? ZSTD_getErrorName(one) : "other octets", one);
    r = strict(back, ours, (size_t)c, &w);
    FUZZ_CHECK(r == TAKEN && w == n, "zstd's bufferless decoder read HttpAsm's frame as %d, %zu octets", r, w);
    in = fuzz_place(ours, (size_t)c);
    a = httpasm_zstd_decompress(n == 0 ? NULL : out, n, in, (size_t)c);
    FUZZ_CHECK(a == (int64_t)n && memcmp(out, octets, n) == 0, "HttpAsm read its own frame as %lld", (long long)a);

    /* XXH64 */
    in = fuzz_place(octets, n);
    FUZZ_CHECK(httpasm_xxh64(n == 0 ? NULL : in, n, 0) == ZSTD_XXH64(octets, n, 0), "XXH64 differs");
    FUZZ_CHECK(httpasm_xxh64(n == 0 ? NULL : in, n, hash) == ZSTD_XXH64(octets, n, hash), "XXH64 with a seed differs");
    return 0;
}
