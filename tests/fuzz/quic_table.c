/*
 * quic_table.c - (M4 step 6b) differential fuzzing of the QUIC driver's connection ID table (src/HttpAsm/quic_driver.asm:
 * every ID of every connection a worker holds, keyed by SipHash-1-3, found by linear probing, a removal shifting the
 * cluster after it back - no tombstones; (2027-01-01) twice as large whenever more than half of its slots would be taken, half as large once a sixteenth
 * is left, and where there is no memory for that an insert refused past three quarters of the slots). The table is internal -
 * the driver's alone - so this fuzzer links the library's objects and calls its hidden test entry points
 * (ha_qd_table_insert, _remove and _lookup: the System V ABI around the driver's own qd_insert, qd_remove and
 * qd_lookup), on a record laid out as the library's struc quicw is (ha_qd_table_layout: its size and the table's
 * fields' offsets), its key fixed.
 *
 * Each input: its first octet says with how many slots the table begins (8 to 1,024: a server's begins with 64, and has more once a crowd was there) and seeds the
 * pool's IDs; then operations of two octets each - insert, remove or look up, with memory for another table or without (the first octet's top bit) - on an ID
 * of a pool of POOL: IDs 0 and 1 are two 8-octet IDs whose keyed
 * hashes agree in all 32 low bits (found at the first input, under the fixed key: only the octet compare tells them
 * apart); IDs 2 and 3 a 7-octet ID and the 8-octet ID it begins, their hashes agreeing too (PREFIX_PAIR, found once
 * offline: about 2^32 draws - only the length compare tells them apart, the octet compare running over the shorter's
 * 7); the others random, of every length from 0 to 21 (so the refusals of 0 and of more than 20 octets meet too).
 * After every operation the table must agree with a model (a flag an ID): an insert refused exactly when its ID is
 * there already, its length is outside 1-20, or the table would hold more than three quarters of its slots and there is no memory; a removal of an absent ID
 * changing nothing; every ID of the pool looked up, the model's own connection answered for each one routed and none for
 * any other - so a shift or another size that loses an ID, or moves it without its connection, fails at once with the input that shows
 * it -; the count and the number of slots that the record keeps the model's. A reference SipHash-1-3 here must give the hash the table stores in
 * the slot (the collision search relies on it). The tables are the library's calloc's and free's, so one that is used behind its end, or never freed, is the sanitizer's to find.
 */
#include "fuzz.h"

enum { POOL = 64, MAX_ID = 21 };

/* quic_driver.asm's test entry points and its layout record (hidden in libhttpasm.so; linked here from the objects). */
int ha_qd_table_insert(void *w, const uint8_t *id, uint32_t length, void *conn);
void ha_qd_table_remove(void *w, const uint8_t *id, uint32_t length);
void *ha_qd_table_lookup(void *w, const uint8_t *id, uint32_t length);
/* quicw's size; the offsets of .table, .table_mask, .table_key, .table_count; QSLOT_SIZE; the slots that a table begins with, and has at the least (QD_TABLE_FIRST). */
extern const uint64_t ha_qd_table_layout[7];

/* calloc, as whatever is linked here asks for it, the library among it (the linker's --wrap: one.sh and replay.sh link this harness so): there is none while an operation is to find no memory. */
void *__real_calloc(size_t n, size_t size);
void *__wrap_calloc(size_t n, size_t size);
static int no_memory;
void *__wrap_calloc(size_t n, size_t size)
{
    return no_memory ? NULL : __real_calloc(n, size);
}

/* A slot's layout (driver.inc's struc qslot): the ID's octets, its length, the hash's low 32 bits at 24, the connection
 * at 32. */
enum { SLOT_LENGTH = 20, SLOT_HASH = 24, SLOT_CONN = 32 };

/* The fixed key the table is keyed by here (a server draws its own at each start). */
static const uint64_t KEY[2] = { 0x0706050403020100ull, 0x0f0e0d0c0b0a0908ull };

/* An 8-octet ID whose first 7 octets, as an ID of their own, hash as it does in the low 32 bits under KEY (both
 * 0x7c6d54af): pool IDs 2 (its first 7) and 3 (all 8). A probe that skipped the length compare (qd_probe's "cmp edx,
 * [rsp + QP_LENGTH]": mutation testing's T2 of step 6b) would take the 8-octet one's slot for the 7-octet one - same
 * home, same hash, the 7 octets compared equal. Found by a search of about 2^32 draws (16 threads, 7 seconds; a birthday
 * search cannot fix one side's octets): too long for the first input, so written here, and checked against this file's
 * SipHash-1-3 at the first input - a changed KEY fails there, not silently. */
static const uint8_t PREFIX_PAIR[8] = { 0x60, 0x15, 0x75, 0x5b, 0xbe, 0x3d, 0xd2, 0x75 };

static uint8_t pool[POOL][MAX_ID];
static uint32_t pool_length[POOL];
static int present[POOL];                   /* the model: whether pool ID i routes - to connection_of(i) */
static uint8_t *record;                     /* a quicw-sized record (ha_qd_table_layout[0] octets) */
static uint64_t slots;                      /* the model: how many slots its table has */
static uint8_t collision[2][8];             /* two 8-octet IDs whose keyed hashes agree in their low 32 bits */

/* connection_of: the connection the model routes pool ID i to - a distinct, never dereferenced pointer value. */
static void *connection_of(int i)
{
    return (void *)(uintptr_t)(0x1000 + 0x40 * (uintptr_t)i);
}

/* rotl: a 64-bit left rotation. */
static uint64_t rotl(uint64_t x, int b)
{
    return (x << b) | (x >> (64 - b));
}

/* siphash13: SipHash-1-3 of length octets under KEY - one compression round a block, three at the end - as qd_hash
 * computes it (its low 32 bits are what a slot keeps). */
static uint64_t siphash13(const uint8_t *in, uint32_t length)
{
    uint64_t v0 = 0x736f6d6570736575ull ^ KEY[0], v1 = 0x646f72616e646f6dull ^ KEY[1];
    uint64_t v2 = 0x6c7967656e657261ull ^ KEY[0], v3 = 0x7465646279746573ull ^ KEY[1];
#define SIPROUND                                                                                                         \
    do {                                                                                                                 \
        v0 += v1; v1 = rotl(v1, 13); v1 ^= v0; v0 = rotl(v0, 32);                                                        \
        v2 += v3; v3 = rotl(v3, 16); v3 ^= v2;                                                                           \
        v0 += v3; v3 = rotl(v3, 21); v3 ^= v0;                                                                           \
        v2 += v1; v1 = rotl(v1, 17); v1 ^= v2; v2 = rotl(v2, 32);                                                        \
    } while (0)
    uint32_t at = 0;
    for (; at + 8 <= length; at += 8) {
        uint64_t m;
        memcpy(&m, in + at, 8);
        v3 ^= m;
        SIPROUND;
        v0 ^= m;
    }
    uint64_t b = (uint64_t)length << 56;
    for (uint32_t i = 0; at + i < length; i++)
        b |= (uint64_t)in[at + i] << (8 * i);
    v3 ^= b;
    SIPROUND;
    v0 ^= b;
    v2 ^= 0xff;
    SIPROUND;
    SIPROUND;
    SIPROUND;
#undef SIPROUND
    return v0 ^ v1 ^ v2 ^ v3;
}

/* next_random: a small generator (splitmix64) for the pool's IDs and the collision search. */
static uint64_t next_random(uint64_t *state)
{
    uint64_t z = (*state += 0x9e3779b97f4a7c15ull);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ull;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebull;
    return z ^ (z >> 31);
}

/* find_collision: two distinct 8-octet IDs whose hashes under KEY agree in their low 32 bits (a birthday search: about
 * 2^16 draws), into collision[]. */
static void find_collision(void)
{
    enum { BITS = 20 };
    static uint64_t seen[1u << BITS];       /* draw + 1 by its hash's low bits (0: empty) */
    static uint32_t seen_hash[1u << BITS];
    uint64_t state = 0x6b;
    for (;;) {
        uint64_t id = next_random(&state);
        uint32_t h = (uint32_t)siphash13((const uint8_t *)&id, 8);
        uint32_t i = h & ((1u << BITS) - 1);
        while (seen[i] != 0) {
            if (seen_hash[i] == h && seen[i] - 1 != id) {
                uint64_t other = seen[i] - 1;
                memcpy(collision[0], &other, 8);
                memcpy(collision[1], &id, 8);
                return;
            }
            i = (i + 1) & ((1u << BITS) - 1);
        }
        seen[i] = id + 1;
        seen_hash[i] = h;
    }
}

/* field: a pointer to one of the record's fields by the layout's index (1 table, 2 table_mask, 3 table_key, 4 count). */
static uint8_t *field(int which)
{
    return record + ha_qd_table_layout[which];
}

/* check: every pool ID against the model, and the count (this file's header). */
static void check(void)
{
    uint32_t count = 0;
    for (int i = 0; i < POOL; i++) {
        void *found = ha_qd_table_lookup(record, pool[i], pool_length[i]);
        if (present[i]) {
            count++;
            FUZZ_CHECK(found == connection_of(i), "ID %d (%u octets) routes to %p, the model's %p", i, pool_length[i], found,
                       connection_of(i));
        } else {
            FUZZ_CHECK(found == NULL, "ID %d (%u octets) routes to %p, absent from the model", i, pool_length[i], found);
        }
    }
    uint32_t kept;
    memcpy(&kept, field(4), 4);
    FUZZ_CHECK(kept == count, "the table counts %u IDs, the model %u", kept, count);
    uint64_t mask;
    memcpy(&mask, field(2), 8);
    FUZZ_CHECK(mask == slots - 1, "the table has %llu slots for %u IDs, the model %llu", (unsigned long long)mask + 1, count, (unsigned long long)slots);
}

/* table: where the record's slots are now. */
static uint8_t *table(void)
{
    uint8_t *at;
    memcpy(&at, field(1), sizeof at);
    return at;
}

/* makes_room: the model of what an insert does before anything else: whether there is a slot for one ID more than these, in a table of twice the size if need be. */
static int makes_room(uint32_t count)
{
    if (2 * ((uint64_t)count + 1) <= slots)
        return 1;
    if (no_memory)
        return 4 * ((uint64_t)count + 1) <= 3 * slots;
    slots *= 2;
    return 1;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 1 || size > FUZZ_MAX)
        return 0;
    if (record == NULL) {
        find_collision();
        FUZZ_CHECK((uint32_t)siphash13(PREFIX_PAIR, 7) == (uint32_t)siphash13(PREFIX_PAIR, 8),
                   "PREFIX_PAIR's two IDs hash apart (%08x, %08x) - KEY changed? search the pair again",
                   (uint32_t)siphash13(PREFIX_PAIR, 7), (uint32_t)siphash13(PREFIX_PAIR, 8));
        record = calloc(1, ha_qd_table_layout[0]);
        FUZZ_CHECK(record != NULL, "no memory for the record");
    }
    const uint8_t *in = fuzz_place(data, size);
    slots = 8u << (in[0] & 7);
    memset(record, 0, ha_qd_table_layout[0]);
    uint8_t *first = calloc(slots, ha_qd_table_layout[5]);
    FUZZ_CHECK(first != NULL, "no memory for a table");
    memcpy(field(1), &first, sizeof first);
    uint64_t mask = slots - 1;
    memcpy(field(2), &mask, 8);
    memcpy(field(3), KEY, 16);
    /* the pool: the colliding pair first, the prefix pair next, then IDs of every length 0-21 from the first octet's
     * seed */
    uint64_t state = in[0] >> 3;
    for (int i = 0; i < POOL; i++) {
        present[i] = 0;
        if (i < 2) {
            memcpy(pool[i], collision[i], 8);
            pool_length[i] = 8;
            continue;
        }
        if (i < 4) {
            memcpy(pool[i], PREFIX_PAIR, 8);
            pool_length[i] = (uint32_t)(i == 2 ? 7 : 8);
            continue;
        }
        pool_length[i] = (uint32_t)(i % (MAX_ID + 1));
        for (int k = 0; k < MAX_ID; k++)
            pool[i][k] = (uint8_t)next_random(&state);
    }
    for (size_t at = 1; at + 1 < size; at += 2) {
        int op = (in[at] & 0x7f) % 3, i = in[at + 1] % POOL;
        uint32_t length = pool_length[i];
        uint32_t count;
        memcpy(&count, field(4), 4);
        no_memory = in[at] >> 7;
        if (op == 0) {
            int expected = length == 0 || length > 20 || !makes_room(count) || present[i] ? -1 : 0;
            int answer = ha_qd_table_insert(record, pool[i], length, connection_of(i));
            FUZZ_CHECK(answer == expected, "inserting ID %d (%u octets, %s, %u held in %llu slots%s) answered %d, not %d", i, length,
                       present[i] ? "present" : "absent", count, (unsigned long long)slots, no_memory ? ", no memory" : "", answer, expected);
            if (answer == 0) {
                present[i] = 1;
                /* the slot it went to keeps the hash this file's SipHash-1-3 computes */
                uint32_t hash = (uint32_t)siphash13(pool[i], length), stored = 0;
                int seen = 0;
                for (uint64_t s = 0; s < slots; s++) {
                    uint8_t *slot = table() + s * ha_qd_table_layout[5];
                    if (slot[SLOT_LENGTH] == length && memcmp(slot, pool[i], length) == 0) {
                        memcpy(&stored, slot + SLOT_HASH, 4);
                        seen = 1;
                    }
                }
                FUZZ_CHECK(seen && stored == hash, "ID %d's slot keeps hash %08x, the reference %08x", i, stored, hash);
            }
        } else if (op == 1) {
            ha_qd_table_remove(record, pool[i], length);
            if (present[i] && slots > ha_qd_table_layout[6] && 16 * ((uint64_t)count - 1) < slots && !no_memory)
                slots /= 2;
            present[i] = 0;
        }
        no_memory = 0;
        check();
    }
    free(table());
    return 0;
}
