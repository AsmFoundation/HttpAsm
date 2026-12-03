/*
 * path.c - fuzzes asn1/path.asm (M3 step 6c): httpasm_path_validate over paths the input
 * describes. A random certificate would almost never carry a signature its issuer's key made,
 * and validation stops at the first one that does not verify - so the harness signs: the input
 * holds TBSCertificates, and each is wrapped into a certificate signed by one fixed Ed25519 key
 * (RFC 8032's: the seed 01 02 ... 20). The seeds' certificates all carry that key, so every
 * mutation that keeps it chains, and the fuzzer reaches the names, constraints, path lengths and
 * policies behind the signatures.
 *
 * The input: [1 octet: options][items: 2 octets of length (big-endian), then that many octets of
 * a TBSCertificate's DER] - the first item the anchor's (self-signed by the same key, added to a
 * trust store of its own), the next ones the path, the end entity first (TLS's order), at most
 * HTTPASM_PATH_MAX. The options octet: bits 0-3 HTTPASM_PATH_*'s four flags; bits 4-5 the
 * purpose (none, serverAuth, clientAuth, codeSigning); bit 6 a user-initial-policy-set of
 * 1.3.6.1.4.1.55555.10.1 and .2 (PathTests' P1 and P2); bit 7 the time a year later. And (M3 6g)
 * the input's fuzz hash: bit 0 HTTPASM_PATH_STRICT, bit 1 HTTPASM_PATH_DEPTH with a depth of bits
 * 2-3 (the octet's bits are all taken; the hash keeps the committed corpus's meaning).
 * (PathTests.WritesTheFuzzersSeeds writes the seeds: chains under every rule of RFC 5280 6.1.)
 *
 * For every input, at every CPU tier (fuzz.h), it requires:
 *   - an answer of 0 or -1 (the room is always httpasm_path_work's, the arguments well-formed):
 *     0 with error 0 and index -1; -1 with an error of 1 to 19 or PROFILE (21, under STRICT
 *     alone) - LENGTH only under DEPTH, the path's (index -1): the count is 1 to
 *     HTTPASM_PATH_MAX - and an index from -1 to the count (the anchor); (7c) either way ocsp -2,
 *     no revocation being asked;
 *   - a policy set of at most HTTPASM_PATH_POLICY_NODES entries, NULL when empty, every entry an
 *     OID's octets inside one of the certificates or the user's set;
 *   - every tier's verdict the same (answer, error, index, the set's OIDs and flag);
 *   - a valid path still valid when the anchor is taken as its name and key alone
 *     (HTTPASM_PATH_ANCHOR_AS_GIVEN only removes rules), and (6g) without STRICT and DEPTH
 *     (they only add rules).
 */
#include "fuzz.h"

enum { ITEMS_MAX = HTTPASM_PATH_MAX + 1, CERT_MAX = FUZZ_MAX + 128, STORE_ROOM = 64 * 1024 + 8192 };

static httpasm_ed25519_private_key signer;              /* the fixed key every certificate is signed by */
static uint8_t certificates[ITEMS_MAX][CERT_MAX];       /* the items, signed */
static size_t lengths[ITEMS_MAX];
static uint8_t store_room[STORE_ROOM] __attribute__((aligned(64)));
static const uint8_t ed25519_algorithm[] = { 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70 };
/* the user-initial-policy-set bit 6 asks for: 1.3.6.1.4.1.55555.10.1 and .2 */
static const uint8_t user_policies[] = { 0x06, 0x0A, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x83, 0xB2, 0x03, 0x0A, 0x01,
                                         0x06, 0x0A, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x83, 0xB2, 0x03, 0x0A, 0x02 };

/* One tier's verdict, for the comparison across tiers. */
typedef struct {
    int status, error, index, any;
    uint32_t count;
    uint8_t set[HTTPASM_PATH_POLICY_NODES][24];         /* each OID's contents (16 octets kept), length first */
} verdict;
static verdict verdicts[FUZZ_TIERS];

/* LLVMFuzzerInitialize: the signing key, prepared once. */
int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc;
    (void)argv;
    uint8_t seed[32];
    for (int i = 0; i < 32; i++)
        seed[i] = (uint8_t)(i + 1);
    httpasm_ed25519_private_key_init(&signer, seed);
    return 0;
}

/* wrap: tbs[0..n) as a Certificate signed by the fixed key into out (CERT_MAX octets): SEQUENCE
 * { tbs, Ed25519's AlgorithmIdentifier, BIT STRING { 0 unused bits, the signature } }.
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

/* inside: whether [p, p + n) lies inside one of the certificates or the user's set. */
static int inside(const uint8_t *p, size_t n, size_t items)
{
    for (size_t i = 0; i < items; i++)
        if (fuzz_within(p, n, certificates[i], lengths[i]))
            return 1;
    return fuzz_within(p, n, user_policies, sizeof user_policies);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t n)
{
    if (n < 1 || n > FUZZ_MAX)
        return 0;
    uint8_t options_octet = data[0];
    size_t items = 0, at = 1;
    while (at + 2 <= n && items < ITEMS_MAX) {
        size_t l = (size_t)data[at] << 8 | data[at + 1];
        at += 2;
        if (l > n - at)
            break;
        lengths[items] = wrap(certificates[items], data + at, l);
        items++;
        at += l;
    }
    if (items < 2)
        return 0;                                       /* an anchor and one certificate at least */
    httpasm_trust_store store;
    if (httpasm_trust_store_init(&store, store_room, sizeof store_room) != 0
        || httpasm_trust_store_add(&store, certificates[0], lengths[0]) != 1)
        return 0;                                       /* no anchor: nothing to validate from */
    const httpasm_trust_anchor *anchor = httpasm_trust_store_anchor(&store, 0);
    const uint8_t *path[HTTPASM_PATH_MAX];
    size_t sizes[HTTPASM_PATH_MAX], count = items - 1;
    for (size_t i = 0; i < count; i++) {
        path[i] = certificates[i + 1];
        sizes[i] = lengths[i + 1];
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
    /* (M3 6g) the input's hash picks HTTPASM_PATH_STRICT (bit 0) and HTTPASM_PATH_DEPTH with a
       depth of 0 to 3 (bits 1-3): the options octet's bits are all taken, and drawing from the
       hash keeps every committed input's meaning */
    uint64_t h = fuzz_hash(data, n);
    if (h & 1)
        options.flags |= HTTPASM_PATH_STRICT;
    if (h & 2) {
        options.flags |= HTTPASM_PATH_DEPTH;
        options.depth = (uint32_t)(h >> 2) & 3;
    }
    size_t room = httpasm_path_work(count);
    uint8_t *work = fuzz_out(room);

    for (size_t tier = 0; tier < FUZZ_TIERS; tier++) {
        httpasm_cpu_limit(fuzz_caps[tier]);
        httpasm_path_result result;
        int status = httpasm_path_validate(&result, anchor, path, sizes, count, &options, work, room);
        verdict *v = &verdicts[tier];
        FUZZ_CHECK(status == 0 || status == -1, "answer %d", status);
        /* (7c) no revocation asked: the end entity's status never judged */
        FUZZ_CHECK(result.ocsp == -2, "ocsp %d without revocation", result.ocsp);
        if (status == 0) {
            FUZZ_CHECK(result.error == 0 && result.index == -1, "valid with error %d index %d", result.error, result.index);
        } else {
            /* 1 to 19 and (6g) PROFILE - that one under STRICT alone; LENGTH only past the depth
               asked (the count is 1 to HTTPASM_PATH_MAX), the path's: index -1 */
            FUZZ_CHECK(result.error >= 1 && result.error <= HTTPASM_PATH_ERROR_PROFILE && result.error != HTTPASM_PATH_ERROR_UNTRUSTED
                           && (result.error != HTTPASM_PATH_ERROR_PROFILE || (options.flags & HTTPASM_PATH_STRICT))
                           && (result.error != HTTPASM_PATH_ERROR_LENGTH || ((options.flags & HTTPASM_PATH_DEPTH) && result.index == -1)),
                       "error %d index %d", result.error, result.index);
            FUZZ_CHECK(result.index >= -1 && result.index <= (int)count, "index %d of %zu", result.index, count);
        }
        FUZZ_CHECK(result.policy_count <= HTTPASM_PATH_POLICY_NODES, "%u policies", result.policy_count);
        FUZZ_CHECK((result.policy_count == 0) == (result.policies == NULL) || status != 0, "set %p of %u",
                   (const void *)result.policies, result.policy_count);
        v->status = status;
        v->error = result.error;
        v->index = result.index;
        v->any = status == 0 ? (int)(result.flags & HTTPASM_PATH_ANY_POLICY) : 0;
        v->count = status == 0 ? result.policy_count : 0;
        for (uint32_t i = 0; i < v->count; i++) {
            const httpasm_path_policy *p = &result.policies[i];
            FUZZ_CHECK(p->id_length > 0 && inside(p->id, p->id_length, items), "policy %u outside the certificates", i);
            size_t keep = p->id_length < 16 ? p->id_length : 16;
            memset(v->set[i], 0, sizeof v->set[i]);
            v->set[i][0] = (uint8_t)p->id_length;
            memcpy(v->set[i] + 8, p->id, keep);
        }
        if (tier > 0) {
            verdict *w = &verdicts[0];
            FUZZ_CHECK(v->status == w->status && v->error == w->error && v->index == w->index && v->any == w->any
                           && v->count == w->count && memcmp(v->set, w->set, sizeof v->set[0] * v->count) == 0,
                       "tier %zu: %d/%d/%d, v1: %d/%d/%d", tier, v->status, v->error, v->index, w->status, w->error, w->index);
        }
        if (status == 0 && !(options.flags & HTTPASM_PATH_ANCHOR_AS_GIVEN)) {
            httpasm_path_options relaxed = options;
            relaxed.flags |= HTTPASM_PATH_ANCHOR_AS_GIVEN;
            httpasm_path_result again;
            FUZZ_CHECK(httpasm_path_validate(&again, anchor, path, sizes, count, &relaxed, work, room) == 0,
                       "valid, but not with the anchor as given: error %d index %d", again.error, again.index);
        }
        /* (6g) STRICT and DEPTH only add rules: a path valid under them is valid without them */
        if (status == 0 && (options.flags & (HTTPASM_PATH_STRICT | HTTPASM_PATH_DEPTH))) {
            httpasm_path_options plain = options;
            plain.flags &= ~(uint32_t)(HTTPASM_PATH_STRICT | HTTPASM_PATH_DEPTH);
            httpasm_path_result again;
            FUZZ_CHECK(httpasm_path_validate(&again, anchor, path, sizes, count, &plain, work, room) == 0,
                       "valid under STRICT or DEPTH, not without them: error %d index %d", again.error, again.index);
        }
    }
    httpasm_cpu_limit(HTTPASM_CPU_ALL);
    return 0;
}
