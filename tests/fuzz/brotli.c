/*
 * brotli.c - differential fuzzing of HttpAsm's Brotli codec (httpasm_brotli_decompress,
 * httpasm_brotli_compress: M2 step 4g, TLS certificate compression's "brotli", RFC 8879 - the
 * one Chrome sends) against Brotli 1.1.0, compiled in from its pinned release archive
 * (tests/tools.sh; never part of HttpAsm).
 *
 * The input: a configuration octet, then the octets. The configuration's low nibble picks the
 * reference encoder's quality for the round trip (0-11; 12-15 as 11; 10 and 11 only for inputs
 * under 4 KiB, which they compress slowly), bits 4-5 its window (10, 16, 22 or 24 bits), bits
 * 6-7 the decoder's capacity: 0-2 FUZZ_OUT_MAX, 3 a capacity from the input's hash, 0 to 4,095
 * octets. Every input requires:
 *   - the octets read as a Brotli stream, whole, against the reference's streaming decoder with
 *     FUZZ_OUT_MAX of room (taken: BROTLI_DECODER_RESULT_SUCCESS with every octet read; out of
 *     room: NEEDS_MORE_OUTPUT; else refused - octets after the stream included: RFC 8879's
 *     message is the stream whole): when the reference takes it, HttpAsm gives its octets, or -2
 *     past the capacity; when it runs out of room, -2; when it refuses, -1, or -2 when the room
 *     ran out first - and then, with FUZZ_OUT_MAX + 2^24 octets of room, -1 (the reference
 *     decodes up to its window ahead of its output, so its fault lies within that). HttpAsm may
 *     answer -3
 *     anywhere the reference takes a stream: its codes need more than the decoder's 56 KiB of
 *     working memory (documented). Nothing written past the capacity (the output ends at an
 *     inaccessible page);
 *   - the round trips: the octets compressed by the reference (BrotliEncoderCompress at the
 *     quality and window) decompress in HttpAsm to the octets (or -3); compressed by HttpAsm
 *     (within httpasm_brotli_compress_bound: length + 1 + 4 per 2^24 octets), they decompress in
 *     the reference and in HttpAsm to the octets, and compressing again gives the same stream.
 * The codec has no CPU tiers: it runs once.
 */
#include "fuzz.h"

#include <brotli/decode.h>
#include <brotli/encode.h>

/* The reference's verdict. */
enum { REFUSED, TAKEN, OUT_OF_ROOM };

/* reference: the Brotli library's verdict on stream[0..n) with FUZZ_OUT_MAX of room, its output
 * in out and its count in *written. */
static int reference(uint8_t *out, const uint8_t *stream, size_t n, size_t *written)
{
    BrotliDecoderState *s = BrotliDecoderCreateInstance(NULL, NULL, NULL);
    FUZZ_CHECK(s != NULL, "BrotliDecoderCreateInstance failed");
    size_t in_left = n, out_left = FUZZ_OUT_MAX, total = 0;
    const uint8_t *next_in = stream;
    uint8_t *next_out = out;
    BrotliDecoderResult r = BrotliDecoderDecompressStream(s, &in_left, &next_in, &out_left, &next_out, &total);
    BrotliDecoderDestroyInstance(s);
    *written = total;
    if (r == BROTLI_DECODER_RESULT_SUCCESS)
        return in_left == 0 ? TAKEN : REFUSED;
    return r == BROTLI_DECODER_RESULT_NEEDS_MORE_OUTPUT ? OUT_OF_ROOM : REFUSED;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0 || size > FUZZ_MAX)
        return 0;
    static const int windows[4] = { 10, 16, 22, 24 };
    uint8_t config = data[0];
    const uint8_t *octets = data + 1;
    size_t n = size - 1;
    uint64_t hash = fuzz_hash(data, size);
    int quality = (config & 15) > 11 ? 11 : (config & 15);
    if (quality > 9 && n >= 4096)
        quality = 9;
    int window = windows[(config >> 4) & 3];
    size_t capacity = (config >> 6) < 3 ? FUZZ_OUT_MAX : (size_t)(hash % 4096);

    /* the octets as a stream */
    static uint8_t expected[FUZZ_OUT_MAX], back[FUZZ_OUT_MAX];
    size_t w;
    int r = reference(expected, octets, n, &w);
    uint8_t *in = fuzz_place(octets, n);
    uint8_t *out = fuzz_out(capacity);
    int64_t a = httpasm_brotli_decompress(capacity == 0 ? NULL : out, capacity, n == 0 ? NULL : in, n);
    FUZZ_CHECK(a >= -3, "an answer below -3: %lld", (long long)a);
    if (r == TAKEN && a != -3) {
        if (w <= capacity) {
            FUZZ_CHECK(a == (int64_t)w, "Brotli took %zu octets to %zu, HttpAsm answered %lld (capacity %zu)", n, w,
                       (long long)a, capacity);
            FUZZ_CHECK(memcmp(out, expected, w) == 0, "the outputs differ (%zu octets)", w);
        } else {
            FUZZ_CHECK(a == -2, "Brotli's %zu octets pass the capacity %zu: HttpAsm answered %lld", w, capacity, (long long)a);
        }
    } else if (r == OUT_OF_ROOM) {
        FUZZ_CHECK(a == -2 || a == -3, "Brotli ran out of room, HttpAsm answered %lld", (long long)a);
    } else if (r == REFUSED) {
        FUZZ_CHECK(a < 0, "Brotli refused what HttpAsm took (%lld octets)", (long long)a);
        if (a == -2) {
            /* The room ran out before HttpAsm met the fault: the fault lies past the capacity.
             * The reference decodes up to a ring buffer (its window, 2^24 octets at most) ahead
             * of the octets it hands out, so a fault it reports lies within FUZZ_OUT_MAX + 2^24:
             * with that much room HttpAsm meets it too. */
            static uint8_t big[FUZZ_OUT_MAX + (1 << 24)];
            int64_t b = httpasm_brotli_decompress(big, sizeof big, in, n);
            FUZZ_CHECK(b == -1 || b == -3, "Brotli refused it, HttpAsm answered -2 and with %zu octets of room %lld",
                       sizeof big, (long long)b);
        }
    }

    /* the reference's stream: HttpAsm gives the octets back at exactly their length (or -3) */
    static uint8_t theirs[2 * FUZZ_MAX + 1024];
    size_t theirs_n = sizeof theirs;
    FUZZ_CHECK(BrotliEncoderCompress(quality, window, BROTLI_MODE_GENERIC, n, octets, &theirs_n, theirs) == BROTLI_TRUE,
               "BrotliEncoderCompress failed");
    in = fuzz_place(theirs, theirs_n);
    out = fuzz_out(n);
    a = httpasm_brotli_decompress(n == 0 ? NULL : out, n, in, theirs_n);
    FUZZ_CHECK(a == -3 || (a == (int64_t)n && memcmp(out, octets, n) == 0),
               "Brotli's q%d w%d stream of %zu octets: HttpAsm %lld", quality, window, n, (long long)a);

    /* HttpAsm's stream: the reference's decoder and HttpAsm's own, and the same stream again */
    static uint8_t ours[2 * FUZZ_MAX + 64], again[2 * FUZZ_MAX + 64];
    size_t bound = httpasm_brotli_compress_bound(n);
    in = fuzz_place(octets, n);
    int64_t c = httpasm_brotli_compress(ours, bound, n == 0 ? NULL : in, n);
    FUZZ_CHECK(c > 0 && (size_t)c <= bound, "HttpAsm's stream of %zu octets: %lld (bound %zu)", n, (long long)c, bound);
    FUZZ_CHECK(httpasm_brotli_compress(again, bound, n == 0 ? NULL : in, n) == c && memcmp(again, ours, (size_t)c) == 0,
               "compressing twice gave two streams");
    r = reference(back, ours, (size_t)c, &w);
    FUZZ_CHECK(r == TAKEN && w == n && memcmp(back, octets, n) == 0, "Brotli read HttpAsm's stream as %d, %zu octets", r, w);
    in = fuzz_place(ours, (size_t)c);
    a = httpasm_brotli_decompress(n == 0 ? NULL : out, n, in, (size_t)c);
    FUZZ_CHECK(a == (int64_t)n && memcmp(out, octets, n) == 0, "HttpAsm read its own stream as %lld", (long long)a);
    return 0;
}
