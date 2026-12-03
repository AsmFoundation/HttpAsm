/*
 * chain.c - fuzzes asn1/chain.asm (M3 step 6d): httpasm_chain_verify over a trust store and a
 * certificate_list the input describes. As path.c, the harness signs: the input holds
 * TBSCertificates, each wrapped into a certificate signed by one fixed Ed25519 key (RFC 8032's:
 * the seed 01 02 ... 20), so every path whose names chain verifies, and the fuzzer reaches the
 * search itself - candidates of one name, loops, repeats, cross-certificates, the end entity
 * trusted as itself, the bounds - and the validations behind it.
 *
 * The input: [1 octet: options][1 octet: anchors - its low two bits + 1][items: 2 octets of length
 * (big-endian), then that many octets of a TBSCertificate's DER] - the first items the store's
 * anchors (each added; one the store refuses is simply not there), the rest the certificate_list,
 * the end entity first, at most HTTPASM_CHAIN_MAX. The options octet is path.c's: bits 0-3
 * HTTPASM_PATH_*'s four flags; bits 4-5 the purpose (none, serverAuth, clientAuth, codeSigning);
 * bit 6 a user-initial-policy-set of 1.3.6.1.4.1.55555.10.1 and .2; bit 7 the time a year later.
 * And (M3 6g) path.c's from the input's fuzz hash: HTTPASM_PATH_STRICT, HTTPASM_PATH_DEPTH with a
 * depth of 0 to 3. (ChainTests.WritesTheFuzzersSeeds writes the seeds.)
 *
 * For every input, at every CPU tier (fuzz.h), it requires:
 *   - an answer of 0 or -1 (the room is httpasm_chain_work's, the arguments well-formed);
 *   - on 0: error 0 and index -1; a path of 1 to count certificates, the end entity first, each
 *     received index once and in range; an anchor of the store; 1 to HTTPASM_CHAIN_SIGNATURES
 *     validations; a policy set inside the certificates or the user's set; and that path valid
 *     again when httpasm_path_validate is asked about it directly (the anchor as given when it is
 *     the end entity's own DER);
 *   - on -1: an error of 1 to 21 but DUPLICATE (no path is built with a certificate twice) -
 *     PROFILE under STRICT alone - and LENGTH only for a list of more than HTTPASM_PATH_MAX (a path
 *     cut there) or under DEPTH (a path past it), index -1 - the count itself is 1 to
 *     HTTPASM_CHAIN_MAX; an index from -1 to the count; at most HTTPASM_CHAIN_SIGNATURES
 *     validations; and (M3 7d) either no anchor, no order and no length, or - the verdict a path
 *     that reached an anchor gave - that path whole: never UNTRUSTED's, its anchor of the store,
 *     its order in the room from the end entity up, each received index once, and validated
 *     again directly (the anchor as given when it is the end entity's own DER) the same verdict:
 *     -1, the error, the reason, and the index at the same place (a path's place is the received
 *     certificate there, the anchor's is the count);
 *   - (7c) either way the path result's ocsp -2: no revocation is asked here, so no end entity's
 *     status is judged;
 *   - every tier's answer the same (status, error, index, validations, the path and its anchor);
 *   - the list's order irrelevant to whether a path exists: with the certificates after the
 *     first reversed, a search that found a path finds one (or stops at a bound: WORK), and one
 *     that searched everywhere without a path (no WORK) finds none.
 */
#include "fuzz.h"

enum {
    ANCHORS_MAX = 4,
    ITEMS_MAX = ANCHORS_MAX + HTTPASM_CHAIN_MAX,
    CERT_MAX = FUZZ_MAX + 128,
    STORE_ROOM = ANCHORS_MAX * 2816 + 4 * (FUZZ_MAX + 128) + 64 * 1024
};

static httpasm_ed25519_private_key signer;              /* the fixed key every certificate is signed by */
static uint8_t certificates[ITEMS_MAX][CERT_MAX];       /* the items, signed */
static size_t lengths[ITEMS_MAX];
static uint8_t store_room[STORE_ROOM] __attribute__((aligned(64)));
/* a direct validation's room: httpasm_path_work(HTTPASM_PATH_MAX) - 73,024 octets and 512 a
   certificate - and slack (LLVMFuzzerInitialize checks it holds the longest path's) */
static uint8_t path_room[(73024 + HTTPASM_PATH_MAX * 512) + 64] __attribute__((aligned(64)));
static const uint8_t ed25519_algorithm[] = { 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70 };
/* the user-initial-policy-set bit 6 asks for: 1.3.6.1.4.1.55555.10.1 and .2 */
static const uint8_t user_policies[] = { 0x06, 0x0A, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x83, 0xB2, 0x03, 0x0A, 0x01,
                                         0x06, 0x0A, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x83, 0xB2, 0x03, 0x0A, 0x02 };

/* One tier's answer, for the comparison across tiers. */
typedef struct {
    int status, error, index;
    uint32_t length, validations;
    uint32_t order[HTTPASM_CHAIN_MAX];
    const httpasm_trust_anchor *anchor;
} answer;
static answer answers[FUZZ_TIERS];

/* LLVMFuzzerInitialize: the signing key, prepared once. */
int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc;
    (void)argv;
    uint8_t seed[32];
    for (int i = 0; i < 32; i++)
        seed[i] = (uint8_t)(i + 1);
    httpasm_ed25519_private_key_init(&signer, seed);
    /* a path's work grows with the library: a room too small would fail every direct validation
       of a long path with -2, which the checks would report as the search's fault */
    if (httpasm_path_work(HTTPASM_PATH_MAX) > sizeof path_room) {
        fprintf(stderr, "chain.c: path_room holds %zu octets, httpasm_path_work(%d) wants %zu\n", sizeof path_room,
                HTTPASM_PATH_MAX, httpasm_path_work(HTTPASM_PATH_MAX));
        abort();
    }
    return 0;
}

/* wrap: tbs[0..n) as a Certificate signed by the fixed key into out (CERT_MAX octets): SEQUENCE
 * { tbs, Ed25519's AlgorithmIdentifier, BIT STRING { 0 unused bits, the signature } } - path.c's.
 * Returns the certificate's length. */
static size_t wrap(uint8_t *out, const uint8_t *tbs, size_t n)
{
    size_t body = n + sizeof ed25519_algorithm + 3 + 64, h = 0;
    out[h++] = 0x30;
    if (body < 0x80) {
        out[h++] = (uint8_t)body;
    } else if (body < 0x100) {
        out[h++] = 0x81;
        out[h++] = (uint8_t)body;
    } else if (body < 0x10000) {
        out[h++] = 0x82;
        out[h++] = (uint8_t)(body >> 8);
        out[h++] = (uint8_t)body;
    } else {
        out[h++] = 0x83;
        out[h++] = (uint8_t)(body >> 16);
        out[h++] = (uint8_t)(body >> 8);
        out[h++] = (uint8_t)body;
    }
    memcpy(out + h, tbs, n);
    h += n;
    memcpy(out + h, ed25519_algorithm, sizeof ed25519_algorithm);
    h += sizeof ed25519_algorithm;
    out[h++] = 0x03;
    out[h++] = 65;
    out[h++] = 0x00;
    httpasm_ed25519_sign(out + h, &signer, tbs, n);
    return h + 64;
}

/* inside: whether [p, p + n) lies inside one of the received certificates or the user's set (a
 * path's policies are its certificates' OIDs, or the user's). */
static int inside(const uint8_t *p, size_t n, const uint8_t *const *list, const size_t *sizes, size_t count)
{
    for (size_t i = 0; i < count; i++)
        if (fuzz_within(p, n, list[i], sizes[i]))
            return 1;
    return fuzz_within(p, n, user_policies, sizeof user_policies);
}

/* search: one httpasm_chain_verify over the list, its answer checked alone (the invariants above
 * but the tiers' and the order's), and kept in *a. Returns the status. */
static int search(answer *a, const httpasm_trust_store *store, const uint8_t *const *list, const size_t *sizes, size_t count,
                  const httpasm_path_options *options)
{
    size_t room = httpasm_chain_work(count);
    uint8_t *work = fuzz_out(room);
    httpasm_chain_result result;
    int status = httpasm_chain_verify(&result, store, list, sizes, count, options, work, room);
    FUZZ_CHECK(status == 0 || status == -1, "answer %d", status);
    FUZZ_CHECK(result.validations <= HTTPASM_CHAIN_SIGNATURES, "%u validations", result.validations);
    /* (7c) no revocation asked here: the end entity's word is never judged, path or none */
    FUZZ_CHECK(result.path.ocsp == -2, "ocsp %d without revocation", result.path.ocsp);
    memset(a, 0, sizeof *a);
    a->status = status;
    a->error = result.path.error;
    a->index = result.path.index;
    a->length = result.length;
    a->validations = result.validations;
    a->anchor = result.anchor;
    if (status == 0) {
        FUZZ_CHECK(result.path.error == 0 && result.path.index == -1, "valid with error %d index %d", result.path.error,
                   result.path.index);
        FUZZ_CHECK(result.length >= 1 && result.length <= count && result.length <= HTTPASM_PATH_MAX && result.order != NULL
                       && result.anchor != NULL && result.validations >= 1,
                   "a path of %u of %zu, order %p, anchor %p, %u validations", result.length, count, (const void *)result.order,
                   (const void *)result.anchor, result.validations);
        FUZZ_CHECK(fuzz_within((const uint8_t *)result.order, 4 * (size_t)result.length, work, room), "the order outside the room");
        FUZZ_CHECK(result.order[0] == 0, "the path starts at %u", result.order[0]);
        uint64_t seen[1] = { 0 };
        for (uint32_t k = 0; k < result.length; k++) {
            uint32_t i = result.order[k];
            FUZZ_CHECK(i < count && !(seen[0] >> i & 1), "the path's %u-th certificate %u", k, i);
            seen[0] |= (uint64_t)1 << i;
            a->order[k] = i;
        }
        int anchored = 0;
        for (size_t j = 0; j < store->count; j++)
            anchored |= httpasm_trust_store_anchor(store, j) == result.anchor;
        FUZZ_CHECK(anchored, "the anchor is none of the store's");
        for (uint32_t i = 0; i < result.path.policy_count; i++) {
            const httpasm_path_policy *p = &result.path.policies[i];
            FUZZ_CHECK(p->id_length > 0 && inside(p->id, p->id_length, list, sizes, count), "policy %u outside the certificates", i);
        }
        /* the path, validated again directly: the builder's answer is a valid path */
        const uint8_t *path[HTTPASM_CHAIN_MAX];
        size_t path_sizes[HTTPASM_CHAIN_MAX];
        for (uint32_t k = 0; k < result.length; k++) {
            path[k] = list[result.order[k]];
            path_sizes[k] = sizes[result.order[k]];
        }
        httpasm_path_options again = *options;
        if (result.length == 1 && result.anchor->der_length == sizes[0] && memcmp(result.anchor->der, list[0], sizes[0]) == 0)
            again.flags |= HTTPASM_PATH_ANCHOR_AS_GIVEN;        /* the end entity trusted as itself */
        httpasm_path_result direct;
        int status2 = httpasm_path_validate(&direct, result.anchor, path, path_sizes, result.length, &again, path_room,
                                            sizeof path_room);
        FUZZ_CHECK(status2 == 0, "the path found does not validate: error %d index %d", direct.error, direct.index);
    } else {
        /* LENGTH only for a list that can make a path past HTTPASM_PATH_MAX (a cut), or (6g) a
           path past the depth asked - the path's, index -1; PROFILE only under STRICT */
        FUZZ_CHECK(result.path.error >= 1 && result.path.error <= HTTPASM_PATH_ERROR_PROFILE
                       && result.path.error != HTTPASM_PATH_ERROR_DUPLICATE
                       && (result.path.error != HTTPASM_PATH_ERROR_PROFILE || (options->flags & HTTPASM_PATH_STRICT))
                       && (result.path.error != HTTPASM_PATH_ERROR_LENGTH
                           || ((count > HTTPASM_PATH_MAX || (options->flags & HTTPASM_PATH_DEPTH)) && result.path.index == -1)),
                   "error %d index %d of %zu", result.path.error, result.path.index, count);
        FUZZ_CHECK(result.path.index >= -1 && result.path.index <= (int)count, "index %d of %zu", result.path.index, count);
        if (result.order == NULL) {
            FUZZ_CHECK(result.anchor == NULL && result.length == 0, "a refusal with part of a path: anchor %p, length %u",
                       (const void *)result.anchor, result.length);
        } else {
            /* (7d) the verdict a path that reached an anchor gave, with that path: UNTRUSTED says no path
               reached one, so it never carries one */
            FUZZ_CHECK(result.path.error != HTTPASM_PATH_ERROR_UNTRUSTED && result.anchor != NULL && result.length >= 1
                           && result.length <= count && result.length <= HTTPASM_PATH_MAX,
                       "a kept path of %u of %zu, anchor %p, error %d", result.length, count, (const void *)result.anchor,
                       result.path.error);
            FUZZ_CHECK(fuzz_within((const uint8_t *)result.order, 4 * (size_t)result.length, work, room),
                       "the kept order outside the room");
            FUZZ_CHECK(result.order[0] == 0, "the kept path starts at %u", result.order[0]);
            uint64_t seen = 0;
            for (uint32_t k = 0; k < result.length; k++) {
                uint32_t i = result.order[k];
                FUZZ_CHECK(i < count && !(seen >> i & 1), "the kept path's %u-th certificate %u", k, i);
                seen |= (uint64_t)1 << i;
                a->order[k] = i;                        /* (compared across the tiers as a found path is) */
            }
            int anchored = 0;
            for (size_t j = 0; j < store->count; j++)
                anchored |= httpasm_trust_store_anchor(store, j) == result.anchor;
            FUZZ_CHECK(anchored, "the kept anchor is none of the store's");
            /* the verdict is that path's own: validated again directly - under the options the search
               gave it, the anchor as given for the end entity's own DER - the same refusal, at the same
               place in certificate_list's terms */
            const uint8_t *path[HTTPASM_CHAIN_MAX];
            size_t path_sizes[HTTPASM_CHAIN_MAX];
            for (uint32_t k = 0; k < result.length; k++) {
                path[k] = list[result.order[k]];
                path_sizes[k] = sizes[result.order[k]];
            }
            httpasm_path_options again = *options;
            if (result.length == 1 && result.anchor->der_length == sizes[0] && memcmp(result.anchor->der, list[0], sizes[0]) == 0)
                again.flags |= HTTPASM_PATH_ANCHOR_AS_GIVEN;
            httpasm_path_result direct;
            int status2 = httpasm_path_validate(&direct, result.anchor, path, path_sizes, result.length, &again, path_room,
                                                sizeof path_room);
            int place = direct.index < 0 ? -1 : direct.index >= (int)result.length ? (int)count : (int)result.order[direct.index];
            FUZZ_CHECK(status2 == -1 && direct.error == result.path.error && direct.reason == result.path.reason
                           && place == result.path.index,
                       "the kept path validated directly: %d, error %d reason %u at %d (place %d); the search's error %d reason %u "
                       "at %d",
                       status2, direct.error, direct.reason, direct.index, place, result.path.error, result.path.reason,
                       result.path.index);
        }
    }
    return status;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t n)
{
    if (n < 2 || n > FUZZ_MAX)
        return 0;
    uint8_t options_octet = data[0];
    size_t anchors = (size_t)(data[1] & 3) + 1, items = 0, at = 2;
    /* the anchors, then HTTPASM_CHAIN_MAX certificates at most (the library's LENGTH past it is
     * RefusesWhatTheCallerOwes'; the arrays below hold that many) */
    while (at + 2 <= n && items < anchors + HTTPASM_CHAIN_MAX) {
        size_t l = (size_t)data[at] << 8 | data[at + 1];
        at += 2;
        if (l > n - at)
            break;
        lengths[items] = wrap(certificates[items], data + at, l);
        items++;
        at += l;
    }
    if (items < anchors + 1)
        return 0;                                       /* the anchors and an end entity at least */
    httpasm_trust_store store;
    if (httpasm_trust_store_init(&store, store_room, sizeof store_room) != 0)
        return 0;
    for (size_t i = 0; i < anchors; i++)
        (void)httpasm_trust_store_add(&store, certificates[i], lengths[i]);   /* refused or repeated: not there */
    const uint8_t *list[HTTPASM_CHAIN_MAX], *reversed[HTTPASM_CHAIN_MAX];
    size_t sizes[HTTPASM_CHAIN_MAX], reversed_sizes[HTTPASM_CHAIN_MAX], count = items - anchors;
    for (size_t i = 0; i < count; i++) {
        list[i] = certificates[anchors + i];
        sizes[i] = lengths[anchors + i];
    }
    reversed[0] = list[0];
    reversed_sizes[0] = sizes[0];
    for (size_t i = 1; i < count; i++) {
        reversed[i] = list[count - i];
        reversed_sizes[i] = sizes[count - i];
    }
    static const uint32_t purposes[] = { 0, 1u << 1, 1u << 2, 1u << 3 };
    httpasm_path_options options;
    memset(&options, 0, sizeof options);
    options.time = 1780272000 + ((options_octet & 0x80) ? 365 * 86400 : 0);    /* 2026-06-01 (+ a year) */
    options.flags = options_octet & 0x0F;
    options.purpose = purposes[(options_octet >> 4) & 3];
    if (options_octet & 0x40) {
        options.policies = user_policies;
        options.policies_length = sizeof user_policies;
    }
    /* (M3 6g) path.c's choice from the input's hash: HTTPASM_PATH_STRICT (bit 0), and
       HTTPASM_PATH_DEPTH with a depth of 0 to 3 (bits 1-3) */
    uint64_t h = fuzz_hash(data, n);
    if (h & 1)
        options.flags |= HTTPASM_PATH_STRICT;
    if (h & 2) {
        options.flags |= HTTPASM_PATH_DEPTH;
        options.depth = (uint32_t)(h >> 2) & 3;
    }

    for (size_t tier = 0; tier < FUZZ_TIERS; tier++) {
        httpasm_cpu_limit(fuzz_caps[tier]);
        answer *a = &answers[tier];
        search(a, &store, list, sizes, count, &options);
        if (tier > 0) {
            const answer *w = &answers[0];
            FUZZ_CHECK(a->status == w->status && a->error == w->error && a->index == w->index && a->length == w->length
                           && a->validations == w->validations && a->anchor == w->anchor
                           && memcmp(a->order, w->order, sizeof a->order) == 0,
                       "tier %zu: %d/%d/%d/%u, v1: %d/%d/%d/%u", tier, a->status, a->error, a->index, a->validations, w->status,
                       w->error, w->index, w->validations);
        }
    }
    httpasm_cpu_limit(HTTPASM_CPU_ALL);

    /* the order of the certificates after the first changes which path is found, never whether one is */
    answer other;
    search(&other, &store, reversed, reversed_sizes, count, &options);
    const answer *first = &answers[0];
    if (first->status == 0)
        FUZZ_CHECK(other.status == 0 || other.error == HTTPASM_PATH_ERROR_WORK, "found in order, not reversed: error %d",
                   other.error);
    else if (first->error != HTTPASM_PATH_ERROR_WORK)
        FUZZ_CHECK(other.status == -1, "found reversed only: in order error %d", first->error);
    return 0;
}
