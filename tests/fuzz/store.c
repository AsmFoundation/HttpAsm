/*
 * store.c - fuzzes asn1/store.asm (M3 step 6b): a trust store fed the input as a PEM text
 * (httpasm_trust_store_add_pem) and as one certificate's DER (httpasm_trust_store_add), then
 * searched. The input: [1 octet: the room's size, in 4 KiB pages + 1][the rest: the text] - so a
 * small room runs out mid-text and a large one holds every certificate (seeds: PEM bundles of
 * every key kind, TRUSTED CERTIFICATE and private key blocks among them,
 * TrustStoreTests.WritesTheFuzzersSeeds). For every input, at every CPU tier (fuzz.h), it requires:
 *   - add_pem's answer -1, -2 or the anchors added (count up by as many); on -1 and -2 the store
 *     exactly as before the call: its fields and the octets of its index, DER and anchors, held in
 *     a snapshot and compared;
 *   - add's answer 1 (the count one more), 0, -1 or -2 (the count unchanged);
 *   - every anchor found by a search for its own subject, and every anchor a search answers one
 *     whose subject httpasm_name_equal matches the name sought;
 *   - every tier's anchors the same (count, and each anchor's DER);
 *   - nothing read past the text: it ends against an inaccessible page (fuzz_place).
 */
#include "fuzz.h"

enum { ROOM_MAX = 256 * 4096 };                         /* the largest room: 1 MiB */

static uint8_t rooms[FUZZ_TIERS][ROOM_MAX] __attribute__((aligned(64)));
static httpasm_trust_store stores[FUZZ_TIERS];
static uint8_t snapshot[ROOM_MAX];
static httpasm_trust_store snapshot_store;
static int64_t pem_answers[FUZZ_TIERS];
static int der_answers[FUZZ_TIERS];

/* The parts of a room in use, as offsets: the index, the DER copies, the anchors. */
typedef struct { size_t index, index_length, der, der_length, anchors, anchors_length; } parts;

/* used: where a store's index, DER in use and anchors lie in its room. */
static parts used(const httpasm_trust_store *store, const uint8_t *room)
{
    size_t anchors = (size_t)store->count * sizeof(httpasm_trust_anchor);
    return (parts){ (size_t)((const uint8_t *)store->index - room), (size_t)store->buckets * 4,
                    (size_t)(store->der - room), store->der_used,
                    (size_t)(store->top - room) - anchors, anchors };
}

/* snap: the store's fields and the parts of its room in use copied (what a refused call must
 * leave as it was), at their own offsets in snapshot. */
static void snap(const httpasm_trust_store *store, const uint8_t *room)
{
    snapshot_store = *store;
    parts p = used(store, room);
    memcpy(snapshot + p.index, room + p.index, p.index_length);
    memcpy(snapshot + p.der, room + p.der, p.der_length);
    memcpy(snapshot + p.anchors, room + p.anchors, p.anchors_length);
}

/* unchanged: whether the store and the parts of its room in use are as snap left them. */
static int unchanged(const httpasm_trust_store *store, const uint8_t *room)
{
    if (memcmp(store, &snapshot_store, sizeof *store) != 0)
        return 0;
    parts p = used(store, room);
    return memcmp(room + p.index, snapshot + p.index, p.index_length) == 0
        && memcmp(room + p.der, snapshot + p.der, p.der_length) == 0
        && memcmp(room + p.anchors, snapshot + p.anchors, p.anchors_length) == 0;
}

/* searched: every anchor found by its own subject, and every anchor found matching it. */
static void searched(const httpasm_trust_store *store)
{
    for (uint32_t i = 0; i < store->count; i++) {
        const httpasm_trust_anchor *a = httpasm_trust_store_anchor(store, i);
        httpasm_trust_query query;
        FUZZ_CHECK(httpasm_trust_store_query(store, &query, a->certificate.subject, a->certificate.subject_length) == 0,
                   "anchor %u's subject is no Name", i);
        int self = 0;
        for (const httpasm_trust_anchor *f = httpasm_trust_store_next(store, &query); f != NULL; f = httpasm_trust_store_next(store, &query)) {
            self |= f == a;
            FUZZ_CHECK(httpasm_name_equal(f->certificate.subject, f->certificate.subject_length,
                                          a->certificate.subject, a->certificate.subject_length) == 1,
                       "a search for anchor %u answered another name", i);
        }
        FUZZ_CHECK(self, "anchor %u is not found by its own subject", i);
    }
    FUZZ_CHECK(httpasm_trust_store_anchor(store, store->count) == NULL, "an anchor past the count");
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 1 || size > FUZZ_MAX)
        return 0;
    size_t capacity = ((size_t)data[0] + 1) * 4096;
    const uint8_t *text = fuzz_place(data + 1, size - 1);
    size_t length = size - 1;
    for (size_t t = 0; t < FUZZ_TIERS; t++) {
        httpasm_cpu_limit(fuzz_caps[t]);
        httpasm_trust_store *store = &stores[t];
        uint8_t *room = rooms[t];
        FUZZ_CHECK(httpasm_trust_store_init(store, room, capacity) == 0, "init refused %zu octets", capacity);
        /* the text twice: the second time adds nothing new (every certificate held already) */
        for (int pass = 0; pass < 2; pass++) {
            uint32_t before = store->count;
            snap(store, room);
            int64_t r = httpasm_trust_store_add_pem(store, text, length);
            FUZZ_CHECK(r == -1 || r == -2 || r >= 0, "add_pem answered %lld", (long long)r);
            if (r < 0) {
                FUZZ_CHECK(unchanged(store, room), "a refused add_pem (%lld) changed the store", (long long)r);
            } else {
                FUZZ_CHECK(store->count == before + (uint32_t)r, "add_pem answered %lld for %u more anchors", (long long)r, store->count - before);
                FUZZ_CHECK(pass == 0 || r == 0, "the same text added %lld anchors again", (long long)r);
            }
            if (pass == 0)
                pem_answers[t] = r;
        }
        /* the text as one certificate's DER */
        uint32_t before = store->count;
        der_answers[t] = httpasm_trust_store_add(store, text, length);
        FUZZ_CHECK(der_answers[t] >= -2 && der_answers[t] <= 1, "add answered %d", der_answers[t]);
        FUZZ_CHECK(store->count == before + (der_answers[t] == 1), "add answered %d for %u more anchors", der_answers[t], store->count - before);
        searched(store);
    }
    for (size_t t = 1; t < FUZZ_TIERS; t++) {
        FUZZ_CHECK(pem_answers[t] == pem_answers[0] && der_answers[t] == der_answers[0], "tier %zu adds otherwise", t);
        FUZZ_CHECK(stores[t].count == stores[0].count && stores[t].skipped == stores[0].skipped, "tier %zu holds otherwise", t);
        for (uint32_t i = 0; i < stores[0].count; i++) {
            const httpasm_trust_anchor *a = httpasm_trust_store_anchor(&stores[0], i), *b = httpasm_trust_store_anchor(&stores[t], i);
            FUZZ_CHECK(a->der_length == b->der_length && memcmp(a->der, b->der, a->der_length) == 0 && a->key.kind == b->key.kind,
                       "tier %zu's anchor %u differs", t, i);
        }
    }
    httpasm_cpu_limit(HTTPASM_CPU_CAP_V4);
    return 0;
}
