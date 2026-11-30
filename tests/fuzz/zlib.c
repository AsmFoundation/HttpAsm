/*
 * zlib.c - differential fuzzing of HttpAsm's ZLIB codec (httpasm_zlib_decompress,
 * httpasm_zlib_compress, httpasm_adler32: M2 step 4g, TLS certificate compression's "zlib", RFC
 * 8879) against zlib 1.3.1, compiled in from its pinned release tarball (tests/tools.sh; never
 * part of HttpAsm). Two decoders that disagree on a CompressedCertificate disagree on the peer's
 * certificate chain.
 *
 * The input: a configuration octet, then the octets. The configuration's low nibble picks zlib's
 * level for the round trip (0-9; 10-15 count as 9); its high nibble the decoder's capacity: 0-11
 * FUZZ_OUT_MAX, 12-15 a capacity from the input's hash, 0 to 4,095 octets (where -2 lives).
 * Every input, at every CPU tier (Adler-32's SSE2, SSSE3 and AVX2 versions), requires:
 *   - the octets read as a ZLIB stream, whole, against zlib's uncompress2 with FUZZ_OUT_MAX of
 *     room (Z_OK and every octet read: taken; else refused after the octets it wrote, or out of
 *     room): when zlib takes it, HttpAsm gives zlib's octets, or -2 when they pass the capacity;
 *     when zlib runs out of room, -2; when zlib refuses it after writing w octets, -1 when the
 *     capacity holds w (HttpAsm meets the fault too), -2 when it does not (the room ran out
 *     first); nothing written past the capacity (the output ends at an inaccessible page);
 *   - the round trips: the octets compressed by zlib (compress2 at the level) decompress in
 *     HttpAsm to the octets; compressed by HttpAsm (within httpasm_zlib_compress_bound: length
 *     + 6 + 5 per 65,535 octets), they decompress in zlib and in HttpAsm to the octets, and
 *     compressing again gives the same stream (it is deterministic);
 *   - Adler-32 as zlib's adler32, over the octets from 1 and from a start the hash picks;
 *   - the same results at every tier.
 */
#include "fuzz.h"

#include "zlib.h"

/* The reference's verdict: taken (the output's octets), out of room, or refused after writing
 * some octets. */
typedef struct verdict {
    int status;                         /* 1 taken, 2 out of room, 0 refused */
    size_t written;                     /* the octets written (taken: the output) */
} verdict;

/* reference: zlib's verdict on stream[0..n) with FUZZ_OUT_MAX of room, its output in out. Taken
 * means Z_OK with every octet read (octets after the stream are a refusal: RFC 8879's message is
 * the stream whole); Z_BUF_ERROR with the output full is out of room (uncompress2 reports a cut
 * stream as Z_DATA_ERROR). */
static verdict reference(uint8_t *out, const uint8_t *stream, size_t n)
{
    uLongf written = FUZZ_OUT_MAX;
    uLong read = (uLong)n;
    static const uint8_t none[1];
    int status = uncompress2(out, &written, n == 0 ? none : stream, &read);
    verdict v = { 0, (size_t)written };
    if (status == Z_OK && read == n)
        v.status = 1;
    else if (status == Z_BUF_ERROR)
        v.status = 2;
    return v;
}

/* check_decoder: HttpAsm's verdict on stream[0..n) at capacity against the reference's (this
 * file's header has the rules); expected holds the reference's output. */
static void check_decoder(const uint8_t *stream, size_t n, size_t capacity, const uint8_t *expected, verdict r)
{
    uint8_t *out = fuzz_out(capacity);
    int64_t a = httpasm_zlib_decompress(capacity == 0 ? NULL : out, capacity, n == 0 ? NULL : stream, n);
    if (r.status == 1 && r.written <= capacity) {
        FUZZ_CHECK(a == (int64_t)r.written, "zlib took %zu octets to %zu, HttpAsm answered %lld (capacity %zu)", n,
                   r.written, (long long)a, capacity);
        FUZZ_CHECK(memcmp(out, expected, r.written) == 0, "the outputs differ (%zu octets)", r.written);
    } else if (r.status == 1 || r.status == 2) {
        FUZZ_CHECK(a == -2, "zlib's output passes the capacity %zu (status %d), HttpAsm answered %lld", capacity,
                   r.status, (long long)a);
    } else {
        int64_t want = r.written <= capacity ? -1 : -2;
        FUZZ_CHECK(a == want, "zlib refused it after %zu octets, HttpAsm answered %lld at capacity %zu", r.written,
                   (long long)a, capacity);
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0 || size > FUZZ_MAX)
        return 0;
    uint8_t config = data[0];
    const uint8_t *octets = data + 1;
    size_t n = size - 1;
    uint64_t hash = fuzz_hash(data, size);
    int level = (config & 15) > 9 ? 9 : (config & 15);
    size_t capacity = (config >> 4) < 12 ? FUZZ_OUT_MAX : (size_t)(hash % 4096);

    static uint8_t expected[FUZZ_OUT_MAX], back[FUZZ_OUT_MAX];
    verdict r = reference(expected, octets, n);

    /* zlib's stream of the octets, and HttpAsm's bound (length + 6 + 5 per 65,535). */
    static uint8_t theirs[2 * FUZZ_MAX + 64];
    uLongf theirs_n = sizeof theirs;
    FUZZ_CHECK(compress2(theirs, &theirs_n, octets, (uLong)n, level) == Z_OK, "compress2 failed");
    size_t bound = httpasm_zlib_compress_bound(n);

    uint64_t tier_hash[FUZZ_TIERS];
    for (size_t t = 0; t < FUZZ_TIERS; t++) {
        httpasm_cpu_limit(fuzz_caps[t]);
        uint64_t h = 0xcbf29ce484222325u;
        uint8_t *in = fuzz_place(octets, n);
        check_decoder(in, n, capacity, expected, r);

        /* zlib's stream, HttpAsm's decoder: the octets back, at exactly their length. */
        in = fuzz_place(theirs, theirs_n);
        uint8_t *out = fuzz_out(n);
        int64_t a = httpasm_zlib_decompress(n == 0 ? NULL : out, n, in, theirs_n);
        FUZZ_CHECK(a == (int64_t)n && memcmp(out, octets, n) == 0, "zlib's level-%d stream of %zu octets: HttpAsm %lld",
                   level, n, (long long)a);

        /* HttpAsm's stream: zlib's decoder and its own, and the same stream again. */
        static uint8_t ours[2 * FUZZ_MAX + 64], again[2 * FUZZ_MAX + 64];
        in = fuzz_place(octets, n);
        int64_t c = httpasm_zlib_compress(ours, bound, n == 0 ? NULL : in, n);
        FUZZ_CHECK(c > 0 && (size_t)c <= bound, "HttpAsm's stream of %zu octets: %lld (bound %zu)", n, (long long)c, bound);
        FUZZ_CHECK(httpasm_zlib_compress(again, bound, n == 0 ? NULL : in, n) == c && memcmp(again, ours, (size_t)c) == 0,
                   "compressing twice gave two streams");
        verdict z = reference(back, ours, (size_t)c);
        FUZZ_CHECK(z.status == 1 && z.written == n && memcmp(back, octets, n) == 0,
                   "zlib read HttpAsm's stream as status %d, %zu octets", z.status, z.written);
        in = fuzz_place(ours, (size_t)c);
        a = httpasm_zlib_decompress(n == 0 ? NULL : out, n, in, (size_t)c);
        FUZZ_CHECK(a == (int64_t)n && memcmp(out, octets, n) == 0, "HttpAsm read its own stream as %lld", (long long)a);
        h = (h ^ (uint64_t)c) * 0x100000001b3u;
        for (int64_t i = 0; i < c; i++)
            h = (h ^ ours[i]) * 0x100000001b3u;

        /* Adler-32, from 1 and from a start the hash picks (both halves below 65,521). */
        uint32_t start = (uint32_t)(hash >> 32) % 65521u | (uint32_t)(hash % 65521u) << 16;
        in = fuzz_place(octets, n);
        FUZZ_CHECK(httpasm_adler32(1, n == 0 ? NULL : in, n) == adler32(1, octets, (uInt)n), "Adler-32 from 1 differs");
        FUZZ_CHECK(httpasm_adler32(start, n == 0 ? NULL : in, n) == adler32(start, octets, (uInt)n),
                   "Adler-32 from %08x differs", start);
        h = (h ^ httpasm_adler32(start, n == 0 ? NULL : in, n)) * 0x100000001b3u;
        tier_hash[t] = h;
    }
    httpasm_cpu_limit(HTTPASM_CPU_ALL);
    for (size_t t = 1; t < FUZZ_TIERS; t++)
        FUZZ_CHECK(tier_hash[t] == tier_hash[0], "tier %zu's results differ from tier 0's", t);
    return 0;
}
