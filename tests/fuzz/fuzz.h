/*
 * fuzz.h - what HttpAsm's fuzzers share (tests/fuzz/<name>.c; docs/DESIGN.md section 2, "Tested from
 * every angle": coverage-guided fuzzing of every parser).
 *
 * Each fuzzer is a libFuzzer target linked with the Fuzz configuration's objects: the core's,
 * and libhttpasm.so's where it needs them. Their markers (tests/coverage/instrument.cs) sit in
 * libFuzzer's __libfuzzer_extra_counters section, so the fuzzer steers by the assembly's own
 * blocks and branch edges, not only by the harness's C code.
 *
 * Every input runs at every CPU tier (httpasm_cpu_limit), and every tier must produce the same
 * results: the fuzzers are tier-differential tests as well. Inputs sit against an inaccessible
 * page, so a read past an input is a crash, not a silent success.
 */
#ifndef HTTPASM_FUZZ_H
#define HTTPASM_FUZZ_H

#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

#include "httpasm.h"

/* The tiers every input runs at: each x86-64 level's cap. One the CPU lacks collapses to the best
 * one below it (the library's closure), which only repeats that tier. */
static const uint64_t fuzz_caps[] = { HTTPASM_CPU_CAP_V1, HTTPASM_CPU_CAP_V2, HTTPASM_CPU_CAP_V3, HTTPASM_CPU_CAP_V4 };
#define FUZZ_TIERS (sizeof fuzz_caps / sizeof fuzz_caps[0])

/* The largest input a fuzzer takes (run.sh passes -max_len of this size); a larger one is skipped. */
enum { FUZZ_MAX = 64 * 1024, FUZZ_PAGE = 4096 };

/* fuzz_place: copies an input so that its last octet is the last readable octet before an
 * inaccessible page, and returns where it starts. The mapping is made once and reused.
 *   data, n  the input; n <= FUZZ_MAX. Aborts if the pages cannot be mapped (no fuzzing then). */
static inline uint8_t *fuzz_place(const uint8_t *data, size_t n)
{
    static uint8_t *end;
    if (end == NULL) {
        size_t pages = FUZZ_MAX / FUZZ_PAGE + 1;
        uint8_t *map = mmap(NULL, (pages + 1) * FUZZ_PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (map == MAP_FAILED || mprotect(map + pages * FUZZ_PAGE, FUZZ_PAGE, PROT_NONE) != 0)
            abort();
        end = map + pages * FUZZ_PAGE;
    }
    uint8_t *p = end - n;
    if (n != 0)
        memcpy(p, data, n);
    return p;
}

/* The most a codec fuzzer lets a decoder write (tests/fuzz/zlib.c, brotli.c, zstd.c): a 64 KiB
 * stream can promise gigabytes (a Zstandard RLE block is 4 octets for 128 KiB), so the decoders
 * meet this bound, and their -2, instead. */
enum { FUZZ_OUT_MAX = 1 << 20 };

/* fuzz_out: a place for capacity octets of output whose last octet is the last writable one
 * before an inaccessible page, so a write past capacity is a crash, not a silent overrun. The
 * mapping is made once and reused: what an earlier call left there stays (a decoder's output is
 * compared over [0, its answer) only).
 *   capacity  <= FUZZ_OUT_MAX. Aborts if the pages cannot be mapped (no fuzzing then). */
static inline uint8_t *fuzz_out(size_t capacity)
{
    static uint8_t *end;
    if (end == NULL) {
        size_t pages = FUZZ_OUT_MAX / FUZZ_PAGE;
        uint8_t *map = mmap(NULL, (pages + 1) * FUZZ_PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (map == MAP_FAILED || mprotect(map + pages * FUZZ_PAGE, FUZZ_PAGE, PROT_NONE) != 0)
            abort();
        end = map + pages * FUZZ_PAGE;
    }
    return end - capacity;
}

/* FUZZ_CHECK: an invariant every input must keep. When it does not, the message goes to stderr
 * and the process aborts, which libFuzzer records as a crash with the input that caused it. */
#define FUZZ_CHECK(condition, ...)                                                                \
    do {                                                                                          \
        if (!(condition)) {                                                                       \
            fprintf(stderr, "fuzz: %s:%d: check failed: %s: ", __FILE__, __LINE__, #condition);  \
            fprintf(stderr, __VA_ARGS__);                                                         \
            fputc('\n', stderr);                                                                  \
            abort();                                                                              \
        }                                                                                         \
    } while (0)

/* fuzz_within: whether [p, p + n) lies inside [base, base + size): a pointer a parser returned
 * into its input must never point outside it. A NULL p with n == 0 is within (an absent part). */
static inline int fuzz_within(const uint8_t *p, size_t n, const uint8_t *base, size_t size)
{
    if (p == NULL)
        return n == 0;
    return p >= base && n <= size && (size_t)(p - base) <= size - n;
}

/* fuzz_hexdig: whether an octet is a hexadecimal digit, in either case. */
static inline int fuzz_hexdig(uint8_t c)
{
    return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'F') || (c >= 'a' && c <= 'f');
}

/* fuzz_raw_octet: whether an octet has no place in a URI (RFC 3986) and one in a raw target
 * (HTTPASM_H1_RAW_TARGETS): visible ASCII, and none of the unreserved characters, the reserved
 * ones and '%'. ('#' is reserved, and no target holds it.) */
static inline int fuzz_raw_octet(uint8_t c)
{
    return c != 0 && strchr("\"<>\\^`{|}", c) != NULL;
}

/* fuzz_target: what a request-target is made of, read here apart from the library, whose tables
 * the parsers, the writers and both request views share:
 *   0   a URI's characters alone, each '%' with its two digits;
 *   1   also some that only a raw target holds, or a '%' that begins no escape;
 *  -1   an octet that no target may hold: a control, SP, '#', DEL, or one beyond ASCII. */
static inline int fuzz_target(const uint8_t *p, size_t n)
{
    int kind = 0;
    for (size_t i = 0; i < n; i++) {
        if (p[i] <= ' ' || p[i] >= 0x7F || p[i] == '#')
            return -1;
        if (fuzz_raw_octet(p[i]))
            kind = 1;
        if (p[i] == '%') {
            if (n - i > 2 && fuzz_hexdig(p[i + 1]) && fuzz_hexdig(p[i + 2]))
                i += 2;
            else
                kind = 1;
        }
    }
    return kind;
}

/* fuzz_hash: FNV-1a (64-bit) over an input. It stands in for the choices an input does not
 * spell out, such as where its reads are cut: taking them from the input's first octet instead
 * pinned them to a few places (a request's first octet is nearly always a method's capital
 * letter, so every cut fell near 28% of the input), while a hash moves them with every
 * mutation, so millions of inputs cut at every offset. */
static inline uint64_t fuzz_hash(const uint8_t *data, size_t n)
{
    uint64_t h = 0xcbf29ce484222325u;
    for (size_t i = 0; i < n; i++)
        h = (h ^ data[i]) * 0x100000001b3u;
    return h;
}

/* fuzz_cuts: where an input of n octets is cut into the reads a connection would see: 1 to max
 * strictly increasing offsets in [1, n), drawn from the hash (a 64-bit LCG over it, so the same
 * input always cuts the same way and a crash reproduces). Returns how many were written to
 * cuts (0 when n < 2: nothing to cut). max must be at least 1. */
static inline size_t fuzz_cuts(uint64_t hash, size_t n, size_t *cuts, size_t max)
{
    if (n < 2)
        return 0;
    size_t want = 1 + (size_t)(hash % max), k = 0, at = 0;
    while (k < want && at + 1 < n) {
        hash = hash * 6364136223846793005u + 1442695040888963407u;
        /* The next cut lies in [at + 1, n - 1]: after the previous one, before the end. */
        size_t cut = at + 1 + (size_t)((hash >> 17) % (n - 1 - at));
        cuts[k++] = cut;
        at = cut;
    }
    return k;
}

#endif
