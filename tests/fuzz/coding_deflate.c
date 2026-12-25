/*
 * coding_deflate.c - differential fuzzing of the content codings gzip and deflate undone piece by piece
 * (httpasm_decoder_*, M5's client, C5) against zlib 1.3.1's inflate, compiled in from its pinned release
 * archive (tests/tools.sh; never part of HttpAsm).
 *
 * The input: a configuration octet, then the octets. The configuration's lowest bit picks the coding (0
 * gzip, 1 deflate), bits 1-4 zlib's level for the round trip (0 to 9; more as 9), bits 5-7 its strategy
 * (0 to 4; more as 0) - so that all three kinds of blocks occur. Every input requires:
 *   - the octets read as a body of that coding: the same end as zlib's inflate (coding_compare): whole,
 *     cut short, or broken, and by which of header, data, check or dictionary; the same content before
 *     it. gzip's members back to back, as httpasm.h says; the ZLIB format or raw DEFLATE by the first
 *     octet;
 *   - the octets compressed by zlib in that format come back as they were (one input in four, by its hash);
 *   - of every run what coding.h requires: the same at each CPU tier and however it is cut;
 *   - httpasm_crc32 over the octets, continued over three pieces, is zlib's crc32 at every tier.
 */
#include "coding.h"

#define ZLIB_CONST
#include <zlib.h>

/* zlib_end: a coding_reference, zlib's inflate. */
static coding_end zlib_end(const uint8_t *in, size_t n, uint8_t *out, int gzip)
{
    z_stream s;
    memset(&s, 0, sizeof s);
    int bits = gzip ? 15 + 16 : n != 0 && (in[0] & 15) == 8 ? 15 : -15;
    FUZZ_CHECK(inflateInit2(&s, bits) == Z_OK, "inflateInit2 failed");
    s.next_in = in;
    s.avail_in = (uInt)n;
    s.next_out = out;
    s.avail_out = FUZZ_OUT_MAX;
    coding_end end = { HTTPASM_DECODER_INPUT, 0, 0, 0 };
    for (;;) {
        int r = inflate(&s, Z_NO_FLUSH);
        end.length = FUZZ_OUT_MAX - s.avail_out;
        if (r == Z_STREAM_END) {
            end.answer = HTTPASM_DECODER_DONE;
            end.used = n - s.avail_in;
            if (!gzip || s.avail_in == 0 || *s.next_in != 0x1F)
                break;
            if (s.avail_in > 1 && s.next_in[1] != 0x8B) {                       /* (no member after all: httpasm.h) */
                end.used++;
                break;
            }
            FUZZ_CHECK(inflateReset(&s) == Z_OK, "inflateReset failed");        /* (another member) */
            end.answer = HTTPASM_DECODER_INPUT;
            end.used = 0;
        } else if (r == Z_NEED_DICT) {
            end.answer = -HTTPASM_ERROR_CODING_DICTIONARY;
            break;
        } else if (r == Z_DATA_ERROR) {
            static const char *const headers[] = { "incorrect header check", "unknown compression method", "invalid window size",
                                                   "unknown header flags set", "header crc mismatch" };
            end.answer = -HTTPASM_ERROR_CODING_DATA;
            for (size_t i = 0; i < sizeof headers / sizeof headers[0]; i++)
                if (strcmp(s.msg, headers[i]) == 0)
                    end.answer = -HTTPASM_ERROR_CODING_HEADER;
            if (strcmp(s.msg, "incorrect data check") == 0 || strcmp(s.msg, "incorrect length check") == 0)
                end.answer = -HTTPASM_ERROR_CODING_CHECK;
            break;
        } else if (s.avail_out == 0) {
            end.answer = HTTPASM_DECODER_OUTPUT;
            break;
        } else {
            FUZZ_CHECK((r == Z_OK || r == Z_BUF_ERROR) && s.avail_in == 0, "inflate answered %d with %u octets left", r, s.avail_in);
            break;
        }
    }
    inflateEnd(&s);
    return end;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0 || size > FUZZ_MAX)
        return 0;
    uint8_t config = data[0];
    int gzip = (config & 1) == 0;
    uint32_t coding = gzip ? HTTPASM_CODING_GZIP : HTTPASM_CODING_DEFLATE;
    int level = (config >> 1 & 15) > 9 ? 9 : config >> 1 & 15, strategy = config >> 5 > 4 ? 0 : config >> 5;
    const uint8_t *octets = data + 1, *content;
    size_t n = size - 1;
    uint64_t hash = fuzz_hash(data, size);

    /* the octets as a body */
    coding_compare(coding, octets, n, hash, zlib_end, gzip, 0, NULL);

    /* the check by itself */
    uint32_t crc = (uint32_t)crc32(0, octets, (uInt)n);
    size_t one = n == 0 ? 0 : hash % (n + 1), two = one + (n == one ? 0 : (hash >> 32) % (n - one + 1));
    const uint8_t *in = fuzz_place(octets, n);
    for (size_t t = 0; t < CODING_TIERS; t++) {
        httpasm_cpu_limit(fuzz_caps[t]);
        FUZZ_CHECK(httpasm_crc32(0, n == 0 ? NULL : in, n) == crc, "tier %zu: another CRC-32 of %zu octets", t, n);
        FUZZ_CHECK(httpasm_crc32(httpasm_crc32(httpasm_crc32(0, in, one), in + one, two - one), in + two, n - two) == crc,
                   "tier %zu: another CRC-32 of %zu octets cut at %zu and %zu", t, n, one, two);
    }

    /* the octets compressed, and back */
    if ((hash >> 20) % 4 != 0)
        return 0;
    static uint8_t body[2 * FUZZ_MAX + 1024];
    z_stream s;
    memset(&s, 0, sizeof s);
    FUZZ_CHECK(deflateInit2(&s, level, Z_DEFLATED, gzip ? 15 + 16 : 15, 1 + (int)(hash % 9), strategy) == Z_OK, "deflateInit2 failed");
    s.next_in = octets;
    s.avail_in = (uInt)n;
    s.next_out = body;
    s.avail_out = sizeof body;
    FUZZ_CHECK(deflate(&s, Z_FINISH) == Z_STREAM_END, "deflate failed");
    size_t length = sizeof body - s.avail_out;
    deflateEnd(&s);
    coding_end ours = coding_check(coding, body, length, hash, &content);
    FUZZ_CHECK(ours.answer == HTTPASM_DECODER_DONE && ours.length == n && ours.used == length && memcmp(content, octets, n) == 0,
               "zlib's level %d, strategy %d: %d after %zu of %zu octets, %zu of %zu used", level, strategy, ours.answer, ours.length, n, ours.used, length);
    return 0;
}
