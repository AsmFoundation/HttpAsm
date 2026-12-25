/*
 * coding.h - what the fuzzers of the content codings' decoder share (httpasm_decoder_*, M5's client,
 * C5: tests/fuzz/coding_deflate.c, coding_brotli.c and coding_zstd.c, each beside its reference
 * library): one body through the decoder in every way a caller may take.
 *
 * coding_check decodes a body whole at every CPU tier with code of its own and then in pieces, and requires
 * of each run the same octets, the same end and, where the body ended, the same octets of input used:
 *   - the pieces of input and of room are of any size, none among them;
 *   - every piece ends at an inaccessible page, input and room alike, and so does the decoder's
 *     block: a read or a write past any of them is a crash;
 *   - between two calls the CPU tier may change, and the decoder may be carried to another block
 *     (httpasm_decoder_move), of the least octets it says or of more, as it is when it asks for a larger one;
 *   - the first block may be larger than it has to be, as one kept from another body is; and in the block that
 *     a body grew to, the same body asks for nothing - but a br one, once: tables that take more than 256 KiB behind more than a lap
 *     of its content do not fit there as they did in the block that grew;
 *   - a block holds garbage when the decoder begins in it, another at every run, so that a result
 *     that depends on what was there before differs;
 *   - every call goes on: with input and room it uses some of one or fills some of the other, or
 *     says why not; an answer is one of those httpasm.h names and is true (all input used, the room
 *     full, a larger block really needed); and a broken body's answer, and a whole one's, stay.
 *
 * coding_compare holds that to what a reference library makes of the same body.
 */
#ifndef HTTPASM_FUZZ_CODING_H
#define HTTPASM_FUZZ_CODING_H

#include "fuzz.h"

/* The largest block a decoder may ask for: httpasm.h's figure for br, and some. */
enum { CODING_BLOCK_MAX = 25 << 20 };

/* The tiers with code of their own here: the baseline, carry-less multiplication (v2), BMI2 and AVX2 (v3). */
enum { CODING_TIERS = 3 };

/* How a body's decoding ended. */
typedef struct coding_end {
    int answer;     /* HTTPASM_DECODER_DONE, _INPUT (cut short), _OUTPUT (more than FUZZ_OUT_MAX octets) or an error, negated */
    size_t length;  /* the octets of content before it */
    size_t used;    /* with HTTPASM_DECODER_DONE: the octets of the body, and of a 0x1F behind it that began no other member; else nothing */
    size_t room;    /* coding_decode's: the octets of the decoder's last block */
} coding_end;

/* coding_block: a block of room octets that ends at an inaccessible page. There are two places, so
 * that a decoder can be carried from one to the other and back; each keeps what earlier uses left.
 *   which  0 or 1;  room <= CODING_BLOCK_MAX and a multiple of 16. Aborts if it cannot be mapped. */
static inline uint8_t *coding_block(unsigned which, size_t room)
{
    static uint8_t *ends[2];
    if (ends[which] == NULL) {
        uint8_t *map = mmap(NULL, CODING_BLOCK_MAX + FUZZ_PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
        if (map == MAP_FAILED || mprotect(map + CODING_BLOCK_MAX, FUZZ_PAGE, PROT_NONE) != 0)
            abort();
        ends[which] = map + CODING_BLOCK_MAX;
    }
    return ends[which] - room;
}

/* coding_random: the next of a series of numbers that the input's hash begins (xorshift64*), so that
 * an input is always cut in the same way. */
static inline uint64_t coding_random(uint64_t *state)
{
    *state ^= *state >> 12;
    *state ^= *state << 25;
    *state ^= *state >> 27;
    return *state * 0x2545F4914F6CDD1D;
}

/* coding_piece: a size for the next piece of at most most octets: often a few octets, sometimes none,
 * sometimes a page or all there is. */
static inline size_t coding_piece(uint64_t *state, size_t most)
{
    uint64_t r = coding_random(state);
    size_t size;
    switch (r & 7) {
    case 0: size = 1; break;
    case 1: size = (r >> 8) % 4; break;
    case 2: case 3: size = (r >> 8) % 40; break;
    case 4: case 5: size = (r >> 8) % 700; break;
    case 6: size = (r >> 8) % 20000; break;
    default: size = most; break;
    }
    return size < most ? size : most;
}

/* coding_decode: in[0..n) through a decoder of coding, its content to out (FUZZ_OUT_MAX octets of room).
 *   cuts  0: the body in one piece into one room, at the CPU tier that is set; else what begins the
 *         series the pieces, the tiers and the moves come from.
 *   kept  0, or the octets of the block that this body grew to before: it begins with as many, and may not ask for more (br: once). */
static coding_end coding_decode(uint32_t coding, const uint8_t *in, size_t n, uint8_t *out, uint64_t cuts, size_t kept)
{
    size_t least = httpasm_decoder_room(coding), room = kept != 0 ? kept : least;
    FUZZ_CHECK(least != 0 && least % 16 == 0, "httpasm_decoder_room(%u) is %zu", coding, least);
    if (cuts != 0 && kept == 0 && coding_random(&cuts) % 4 == 0) {
        uint64_t r = coding_random(&cuts);
        room += (size_t)((r >> 8) % (r % 16 == 0 ? (CODING_BLOCK_MAX - room) / 16 : 40000)) * 16;
    }
    unsigned which = 0;
    static uint8_t garbage = 0x5A;
    garbage = (uint8_t)(garbage * 5 + 1);
    uint8_t *block = coding_block(which, room);
    memset(block, garbage, room < 1 << 20 ? room : 1 << 20);
    httpasm_decoder *d = (httpasm_decoder *)block;
    FUZZ_CHECK(httpasm_decoder_init(d, room, coding) == 0, "httpasm_decoder_init refused its own room");
    FUZZ_CHECK(httpasm_decoder_wanted(d) >= least && httpasm_decoder_wanted(d) <= room, "a new decoder of %zu octets wants %zu", room, httpasm_decoder_wanted(d));
    coding_end end = { 0, 0, 0, 0 };
    size_t at = 0;
    unsigned still = 0, again = 0;
    for (;;) {
        size_t give = n - at, take = FUZZ_OUT_MAX - end.length;
        if (cuts != 0) {
            give = coding_piece(&cuts, give);
            take = coding_piece(&cuts, take);
            uint64_t r = coding_random(&cuts);
            httpasm_cpu_limit(fuzz_caps[r % CODING_TIERS]);
            if ((r >> 8) % 16 == 0) {
                size_t next = httpasm_decoder_wanted(d);
                FUZZ_CHECK(next >= least && next <= room, "%zu octets wanted without having been asked for, there are %zu", next, room);
                if (kept != 0)
                    next = room;                        /* (in less it would have to ask) */
                else if ((r >> 16) % 4 == 0) {
                    next += (size_t)(r >> 24) % 20000 * 16;
                    if (next > CODING_BLOCK_MAX)
                        next = CODING_BLOCK_MAX;
                }
                uint8_t *other = coding_block(which ^ 1, next);
                FUZZ_CHECK(httpasm_decoder_move((httpasm_decoder *)other, next, d) == 0, "a move into %zu octets refused", next);
                room = next;
                memset(block, garbage, room < 4096 ? room : 4096);      /* (nothing may look back at the old block) */
                block = other;
                d = (httpasm_decoder *)block;
                which ^= 1;
            }
        }
        const uint8_t *piece = fuzz_place(in + at, give);
        uint8_t *place = fuzz_out(take);
        httpasm_decoder_io io = { give == 0 ? NULL : piece, give, take == 0 ? NULL : place, take };
        int answer = httpasm_decoder_decode(d, &io);
        FUZZ_CHECK(io.in_left <= give && io.out_left <= take, "the call used more than it had");
        size_t used = give - io.in_left, got = take - io.out_left;
        FUZZ_CHECK((give == 0 ? io.in == NULL : io.in == piece + used) && (take == 0 ? io.out == NULL : io.out == place + got),
                   "the io's pointers and counts do not go together");
        memcpy(out + end.length, place, got);
        at += used;
        end.length += got;
        end.answer = answer;
        end.room = room;
        still = used + got == 0 ? still + 1 : 0;
        FUZZ_CHECK(still < 200, "the decoder does not go on: %d with %zu octets given and room for %zu", answer, give, take);
        if (answer == HTTPASM_DECODER_INPUT) {
            FUZZ_CHECK(io.in_left == 0, "more input wanted with %zu octets left", io.in_left);
            if (at == n)
                return end;
        } else if (answer == HTTPASM_DECODER_OUTPUT) {
            FUZZ_CHECK(io.out_left == 0, "more room wanted with %zu octets left", io.out_left);
            if (end.length == FUZZ_OUT_MAX)
                return end;
        } else if (answer == HTTPASM_DECODER_ROOM) {
            size_t wanted = httpasm_decoder_wanted(d);
            FUZZ_CHECK(kept == 0 || (coding == HTTPASM_CODING_BR && again++ == 0), "%zu octets wanted in a block of %zu that the same body grew to", wanted, room);
            FUZZ_CHECK(wanted > room && wanted <= CODING_BLOCK_MAX && wanted % 16 == 0, "%zu octets wanted, there are %zu", wanted, room);
            uint8_t *larger = coding_block(which ^ 1, wanted);
            FUZZ_CHECK(httpasm_decoder_move((httpasm_decoder *)larger, wanted - 16, d) == -22, "a move into too little room");
            FUZZ_CHECK(httpasm_decoder_move((httpasm_decoder *)larger, wanted, d) == 0, "a move into what was wanted refused");
            block = larger;
            d = (httpasm_decoder *)block;
            room = wanted;
            which ^= 1;
        } else {
            FUZZ_CHECK(answer == HTTPASM_DECODER_DONE || (answer <= -HTTPASM_ERROR_CODING_HEADER && answer >= -HTTPASM_ERROR_CODING_DICTIONARY),
                       "an answer httpasm.h does not name: %d", answer);
            if (answer == HTTPASM_DECODER_DONE && at < n && io.in_left == 0)
                continue;                               /* (what follows may be another member, or frame) */
            /* it stays so, and uses nothing more */
            uint8_t octet;
            io = (httpasm_decoder_io){ in + at, n - at, &octet, 1 };
            FUZZ_CHECK(httpasm_decoder_decode(d, &io) == answer && io.in_left == n - at && io.out_left == 1, "another answer after %d", answer);
            end.used = answer == HTTPASM_DECODER_DONE ? at : 0;
            return end;
        }
    }
}

/* coding_check: the body in[0..n) decoded at every tier and in pieces, all runs alike -> how it ended, its content
 * in *content (until the next call). hash: the fuzzer's input's. */
static coding_end coding_check(uint32_t coding, const uint8_t *in, size_t n, uint64_t hash, const uint8_t **content)
{
    static uint8_t first[FUZZ_OUT_MAX], other[FUZZ_OUT_MAX];
    coding_end a = { 0, 0, 0, 0 };
    for (size_t t = 0; t < CODING_TIERS; t++) {
        httpasm_cpu_limit(fuzz_caps[t]);
        coding_end b = coding_decode(coding, in, n, t == 0 ? first : other, 0, 0);
        if (t == 0) {
            a = b;
            continue;
        }
        FUZZ_CHECK(b.answer == a.answer && b.length == a.length && b.used == a.used, "tier %zu: %d after %zu octets, %zu used; the first tier: %d after %zu, %zu",
                   t, b.answer, b.length, b.used, a.answer, a.length, a.used);
        FUZZ_CHECK(memcmp(first, other, a.length) == 0, "tier %zu gives other octets", t);
    }
    size_t kept = 0;
    for (int again = 0; again < 2; again++) {
        coding_end c = coding_decode(coding, in, n, other, hash | 1, kept);
        FUZZ_CHECK(c.answer == a.answer && c.length == a.length && c.used == a.used, "in pieces: %d after %zu octets, %zu used; whole: %d after %zu, %zu",
                   c.answer, c.length, c.used, a.answer, a.length, a.used);
        FUZZ_CHECK(memcmp(first, other, a.length) == 0, "in pieces it gives other octets");
        if (a.room == httpasm_decoder_room(coding))
            break;
        kept = a.room;
    }
    *content = first;
    return a;
}

/* What a reference library makes of the body in[0..n) with FUZZ_OUT_MAX of room, its content in out, told as our
 * decoder tells it. gzip: which of a library's two formats. */
typedef coding_end coding_reference(const uint8_t *in, size_t n, uint8_t *out, int gzip);

/* Whether a body that ends otherwise in its reference (theirs) than in our decoder (ours) does so for a reason that is known
 * and right. */
typedef int coding_judge(const uint8_t *in, size_t n, coding_end theirs, coding_end ours);

/* coding_compare: the body in[0..n) ends in our decoder as in its reference: whole, cut short or broken, by what kind of
 * fault, after the same content, and a whole one with the same octets of input used. Where they may differ:
 *   - more content than there is room for: then nothing but the room's content is compared, unless judge knows why HttpAsm stopped before;
 *   - keeps_back: a reference that reads ahead of what it hands on, and keeps the rest back when it meets a fault: its
 *     content is then the beginning of ours, and the fault may lie behind our room's end;
 *   - a body cut short inside something faulty, of which one of the two reads a part and the other waits for the whole:
 *     then the one that waits must tell the same fault once more octets are there, zeros or ones;
 *   - for reasons that judge knows (NULL: none). */
static void coding_compare(uint32_t coding, const uint8_t *in, size_t n, uint64_t hash, coding_reference *reference, int gzip, int keeps_back, coding_judge *judge)
{
    enum { PAD = 1024 };                    /* (Brotli reads all lengths of a code, 704 octets at the most, before it refuses it) */
    static uint8_t expected[FUZZ_OUT_MAX], longer[FUZZ_MAX];
    const uint8_t *content;
    coding_end theirs = reference(in, n, expected, gzip), ours = coding_check(coding, in, n, hash, &content);
    size_t both = theirs.length < ours.length ? theirs.length : ours.length;
    FUZZ_CHECK(memcmp(content, expected, both) == 0, "the contents differ (%zu octets, the reference's %zu)", ours.length, theirs.length);
    if (theirs.answer == HTTPASM_DECODER_OUTPUT) {
        FUZZ_CHECK(ours.length == FUZZ_OUT_MAX || (judge != NULL && judge(in, n, theirs, ours)), "the reference filled the room, HttpAsm answered %d after %zu octets", ours.answer, ours.length);
        return;
    }
    if (keeps_back && theirs.answer < 0 && ours.answer == HTTPASM_DECODER_OUTPUT)
        return;
    if ((theirs.answer < 0 && ours.answer == HTTPASM_DECODER_INPUT) || (ours.answer < 0 && theirs.answer == HTTPASM_DECODER_INPUT)) {
        for (int ones = 0; ones < 2 && n + PAD <= FUZZ_MAX; ones++) {
            memcpy(longer, in, n);
            memset(longer + n, ones ? 0xFF : 0, PAD);
            coding_end t = theirs.answer < 0 ? theirs : reference(longer, n + PAD, expected, gzip);
            coding_end o = ours.answer < 0 ? ours : coding_check(coding, longer, n + PAD, hash, &content);
            FUZZ_CHECK((t.answer == o.answer && (keeps_back ? t.length <= o.length : t.length == o.length)) || (judge != NULL && judge(longer, n + PAD, t, o)),
                       "with %d octets more, all %s: the reference: %d after %zu octets; HttpAsm: %d after %zu", PAD, ones ? "ones" : "zeros",
                       t.answer, t.length, o.answer, o.length);
        }
        return;
    }
    FUZZ_CHECK((ours.answer == theirs.answer && ours.used == theirs.used && (keeps_back && theirs.answer < 0 ? theirs.length <= ours.length : theirs.length == ours.length))
               || (judge != NULL && judge(in, n, theirs, ours)),
               "the reference: %d after %zu octets, %zu used; HttpAsm: %d after %zu, %zu", theirs.answer, theirs.length, theirs.used, ours.answer, ours.length, ours.used);
}

#endif
