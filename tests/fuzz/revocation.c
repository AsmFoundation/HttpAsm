/*
 * revocation.c - fuzzes asn1/revocation.asm and asn1/crlstore.asm (M3 step 7a): path validation
 * with its certificates' revocation judged by CRLs the input describes. A random CRL would never
 * carry a signature its issuer's key made, and validation passes over a CRL whose signature does
 * not verify - so the harness signs, as path.c does: the input holds TBSCertificates and
 * TBSCertLists, and each is wrapped into a certificate or a CRL signed by one fixed Ed25519 key
 * (RFC 8032's: the seed 01 02 ... 20; a CertificateList has a Certificate's shape: SEQUENCE { tbs,
 * algorithm, BIT STRING }). The seeds' certificates all carry that key, so every CRL their CAs
 * "issue" verifies, and the fuzzer reaches the scopes, the names, the deltas, the indirect CRLs and
 * the listings behind the signatures.
 *
 * The input: [1 octet: options][items: 2 octets of length (big-endian), then that many octets of a
 * TBSCertificate's or a TBSCertList's DER] - the first item the anchor's (self-signed by the same
 * key, added to a trust store of its own), the last k items CRLs (k: the options' bits 4-7), the
 * ones between the path, the end entity first (TLS's order), 1 to HTTPASM_PATH_MAX of them. The
 * options octet: bit 0 HTTPASM_REVOCATION_END_ENTITY, bit 1 HTTPASM_REVOCATION_SOFT, bit 2
 * HTTPASM_PATH_ANCHOR_AS_GIVEN, bit 3 HTTPASM_PATH_STRICT. The input's fuzz hash picks the time:
 * 2026-06-01 (inside the seeds' validities and CRLs), 2026-01-02, 2026-06-30 or 2026-12-18.
 * (RevocationTests.WritesTheFuzzersSeeds writes the seeds: direct, partitioned, delta, indirect,
 * stale and listing CRLs.)
 *
 * For every input, at every CPU tier (fuzz.h), it requires:
 *   - each CRL's add 1, 0, -1 or -3 (the room is httpasm_crl_store_room's for them: never -2),
 *     the same at every tier;
 *   - the validation's answer 0 or -1: 0 with error 0 and index -1; -1 with an error of 1 to 23
 *     but UNTRUSTED (20), LENGTH (no depth asked, at most HTTPASM_PATH_MAX certificates) and PROFILE
 *     unless STRICT; REVOKED (22) with a CRLReason of 0 to 10 but 7, REVOCATION_UNKNOWN (23) never
 *     soft and with a WHY_ of 0 to 8; either at index 0 alone under END_ENTITY, at a certificate of
 *     the path otherwise (never the anchor: it is not judged); the index -1 to the count;
 *   - (7c) the result's ocsp -1 (the end entity judged: no response here, so none answered) or -2
 *     (not judged);
 *   - every tier's verdict the same (answer, error, index, reason, ocsp);
 *   - revocation only refuses: a path valid with it is valid without it (options.revocation NULL;
 *     ocsp -2 then); valid hard, it is valid soft; valid with every certificate judged, it is valid
 *     with the end entity alone - in both, ocsp the same;
 *   - the order the CRLs were added in decides nothing unless two of them share a thisUpdate (a
 *     tie alone is broken by it): added last to first, they give the same answer, error and index,
 *     and the same reason but for REVOKED's (two listings of one certificate may carry different
 *     CRLReasons, and the first met answers) - every CRL of an issuer is searched for the listing,
 *     and the current ones are taken newest thisUpdate first (v1 alone: the order is no tier's);
 *   - (7d) the two stores answer as one: the CRLs split at a point the input's hash picks - the first ones in crls,
 *     the rest in more_crls, which the walk takes as added after - give the one store's verdict exactly (answer,
 *     error, index, reason, ocsp: the order kept, REVOKED's reason too), unless a CRL's octets are in both halves (one
 *     store keeps the first such add, two keep both: a tie among them may then break otherwise; v1 alone).
 */
#include "fuzz.h"

enum { ITEMS_MAX = HTTPASM_PATH_MAX + 1 + 15, CERT_MAX = FUZZ_MAX + 128, STORE_ROOM = 64 * 1024 + 8192 };

static httpasm_ed25519_private_key signer;              /* the fixed key every item is signed by */
static uint8_t items_der[ITEMS_MAX][CERT_MAX];          /* the items, signed */
static size_t lengths[ITEMS_MAX];
static uint8_t store_room[STORE_ROOM] __attribute__((aligned(64)));
static const uint8_t ed25519_algorithm[] = { 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70 };

/* One tier's verdict, for the comparison across tiers. */
typedef struct {
    int status, error, index, ocsp;     /* (7c) ocsp: the end entity's word, -1 or -2 here */
    uint32_t reason;
    int added[15];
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

/* wrap: tbs[0..n) as a Certificate (or CertificateList: the same shape) signed by the fixed key
 * into out (CERT_MAX octets): SEQUENCE { tbs, Ed25519's AlgorithmIdentifier, BIT STRING { 0
 * unused bits, the signature } }. Returns its length. */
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

/* validate: one validation of the path under the anchor, with revocation (or without: NULL). */
static int validate(httpasm_path_result *result, const httpasm_trust_anchor *anchor, const uint8_t *const *path,
                    const size_t *sizes, size_t count, httpasm_path_options options, const httpasm_revocation *revocation,
                    uint8_t *work, size_t room)
{
    options.revocation = revocation;
    return httpasm_path_validate(result, anchor, path, sizes, count, &options, work, room);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t n)
{
    if (n < 1 || n > FUZZ_MAX)
        return 0;
    uint8_t options_octet = data[0];
    size_t crl_count = options_octet >> 4, items = 0, at = 1;
    while (at + 2 <= n && items < ITEMS_MAX) {
        size_t l = (size_t)data[at] << 8 | data[at + 1];
        at += 2;
        if (l > n - at)
            break;
        lengths[items] = wrap(items_der[items], data + at, l);
        items++;
        at += l;
    }
    if (items < 2 + crl_count || items - crl_count - 1 > HTTPASM_PATH_MAX)
        return 0;                                       /* an anchor and a certificate at least, then the CRLs */
    size_t count = items - crl_count - 1;
    httpasm_trust_store trust;
    if (httpasm_trust_store_init(&trust, store_room, sizeof store_room) != 0
        || httpasm_trust_store_add(&trust, items_der[0], lengths[0]) != 1)
        return 0;                                       /* no anchor: nothing to validate from */
    const httpasm_trust_anchor *anchor = httpasm_trust_store_anchor(&trust, 0);
    const uint8_t *path[HTTPASM_PATH_MAX];
    size_t sizes[HTTPASM_PATH_MAX];
    for (size_t i = 0; i < count; i++) {
        path[i] = items_der[i + 1];
        sizes[i] = lengths[i + 1];
    }
    /* the CRL store's room: httpasm_crl_store_room for the CRLs' own counts (a CRL that does not read
       counts no entry: add refuses it before its index); and whether the CRLs that read have their
       thisUpdates all apart (the add-order oracle's condition: a tie is the one thing the order breaks) */
    size_t entries = 0, octets = 0, readable = 0;
    int64_t updates[15];
    int apart = 1;
    for (size_t i = 0; i < crl_count; i++) {
        httpasm_crl crl;
        size_t k = count + 1 + i;
        octets += lengths[k];
        if (httpasm_crl_read(&crl, items_der[k], lengths[k]) != 0)
            continue;
        entries += crl.entries;
        for (size_t j = 0; j < readable; j++)
            apart &= updates[j] != crl.this_update;
        updates[readable++] = crl.this_update;
    }
    size_t crl_room = httpasm_crl_store_room(crl_count, entries, octets);
    uint8_t *crl_memory = malloc(crl_room);
    if (crl_memory == NULL)
        abort();
    httpasm_path_options options;
    memset(&options, 0, sizeof options);
    static const int64_t times[] = { 1780272000, 1767312000, 1782777600, 1797552000 };  /* 06-01, 01-02, 06-30, 12-18 */
    options.time = times[fuzz_hash(data, n) & 3];
    options.flags = ((options_octet & 4) ? HTTPASM_PATH_ANCHOR_AS_GIVEN : 0) | ((options_octet & 8) ? HTTPASM_PATH_STRICT : 0);
    httpasm_revocation revocation, soft, end_entity;
    memset(&revocation, 0, sizeof revocation);
    revocation.flags = options_octet & 3;
    size_t room = httpasm_path_work(count);
    uint8_t *work = fuzz_out(room);

    for (size_t tier = 0; tier < FUZZ_TIERS; tier++) {
        httpasm_cpu_limit(fuzz_caps[tier]);
        verdict *v = &verdicts[tier];
        httpasm_crl_store crls;
        FUZZ_CHECK(httpasm_crl_store_init(&crls, crl_memory, crl_room) == 0, "the CRL store refused its room");
        for (size_t i = 0; i < crl_count; i++) {
            size_t k = count + 1 + i;
            v->added[i] = httpasm_crl_store_add(&crls, items_der[k], lengths[k]);
            FUZZ_CHECK(v->added[i] == 1 || v->added[i] == 0 || v->added[i] == -1 || v->added[i] == -3, "CRL %zu added %d", i,
                       v->added[i]);
        }
        revocation.crls = &crls;
        httpasm_path_result result;
        int status = validate(&result, anchor, path, sizes, count, options, &revocation, work, room);
        FUZZ_CHECK(status == 0 || status == -1, "answer %d", status);
        if (status == 0) {
            FUZZ_CHECK(result.error == 0 && result.index == -1 && result.reason == 0, "valid with error %d index %d reason %u",
                       result.error, result.index, result.reason);
        } else {
            int e = result.error;
            FUZZ_CHECK(e >= 1 && e <= HTTPASM_PATH_ERROR_REVOCATION_UNKNOWN && e != HTTPASM_PATH_ERROR_UNTRUSTED
                           && e != HTTPASM_PATH_ERROR_LENGTH && (e != HTTPASM_PATH_ERROR_PROFILE || (options.flags & HTTPASM_PATH_STRICT)),
                       "error %d index %d", e, result.index);
            FUZZ_CHECK(result.index >= -1 && result.index <= (int)count, "index %d of %zu", result.index, count);
            if (e == HTTPASM_PATH_ERROR_REVOKED)
                FUZZ_CHECK(result.reason <= 10 && result.reason != 7, "revoked for reason %u", result.reason);
            else if (e == HTTPASM_PATH_ERROR_REVOCATION_UNKNOWN)
                FUZZ_CHECK(!(revocation.flags & HTTPASM_REVOCATION_SOFT) && result.reason <= HTTPASM_REVOCATION_WHY_SIGNATURE,
                           "undetermined (why %u) under flags %x", result.reason, revocation.flags);
            else
                FUZZ_CHECK(result.reason == 0, "error %d with reason %u", e, result.reason);
            if (e == HTTPASM_PATH_ERROR_REVOKED || e == HTTPASM_PATH_ERROR_REVOCATION_UNKNOWN)
                FUZZ_CHECK(result.index >= 0 && result.index < (int)count
                               && (!(revocation.flags & HTTPASM_REVOCATION_END_ENTITY) || result.index == 0),
                           "revocation's error %d at index %d of %zu (flags %x)", e, result.index, count, revocation.flags);
        }
        /* (7c) no response here: the end entity judged by the CRLs alone (-1), or not judged (-2) */
        FUZZ_CHECK(result.ocsp == -1 || result.ocsp == -2, "ocsp %d without responses", result.ocsp);
        v->status = status;
        v->error = result.error;
        v->index = result.index;
        v->ocsp = result.ocsp;
        v->reason = result.reason;
        if (tier > 0) {
            verdict *w = &verdicts[0];
            FUZZ_CHECK(v->status == w->status && v->error == w->error && v->index == w->index && v->reason == w->reason
                           && v->ocsp == w->ocsp && memcmp(v->added, w->added, sizeof v->added[0] * crl_count) == 0,
                       "tier %zu: %d/%d/%d/%u/%d, v1: %d/%d/%d/%u/%d", tier, v->status, v->error, v->index, v->reason, v->ocsp,
                       w->status, w->error, w->index, w->reason, w->ocsp);
        }
        if (status == 0) {
            /* revocation only refuses: valid without it; valid soft when valid hard; valid for the end
               entity alone when valid for every certificate - (7c) the end entity's ocsp -2 without
               revocation, and the same soft or alone (whether it was judged is its own) */
            httpasm_path_result again;
            FUZZ_CHECK(validate(&again, anchor, path, sizes, count, options, NULL, work, room) == 0,
                       "valid with revocation, %d without it", again.error);
            FUZZ_CHECK(again.ocsp == -2, "no revocation asked, yet ocsp %d", again.ocsp);
            soft = revocation;
            soft.flags |= HTTPASM_REVOCATION_SOFT;
            FUZZ_CHECK(validate(&again, anchor, path, sizes, count, options, &soft, work, room) == 0, "valid hard, %d soft",
                       again.error);
            FUZZ_CHECK(again.ocsp == result.ocsp, "ocsp %d hard, %d soft", result.ocsp, again.ocsp);
            end_entity = revocation;
            end_entity.flags |= HTTPASM_REVOCATION_END_ENTITY;
            FUZZ_CHECK(validate(&again, anchor, path, sizes, count, options, &end_entity, work, room) == 0,
                       "valid for every certificate, %d for the end entity alone", again.error);
            FUZZ_CHECK(again.ocsp == result.ocsp, "ocsp %d with every certificate judged, %d alone", result.ocsp, again.ocsp);
        }
    }
    if (apart) {
        /* the CRLs added last to first, at v1 (the forward store's room reused: it is done with) */
        httpasm_cpu_limit(fuzz_caps[0]);
        httpasm_crl_store reversed;
        FUZZ_CHECK(httpasm_crl_store_init(&reversed, crl_memory, crl_room) == 0, "the CRL store refused its room");
        for (size_t i = crl_count; i-- > 0;) {
            size_t k = count + 1 + i;
            int added = httpasm_crl_store_add(&reversed, items_der[k], lengths[k]);
            FUZZ_CHECK(added == 1 || added == 0 || added == -1 || added == -3, "CRL %zu added %d in reverse", i, added);
        }
        httpasm_revocation backwards = revocation;
        backwards.crls = &reversed;
        httpasm_path_result result;
        int status = validate(&result, anchor, path, sizes, count, options, &backwards, work, room);
        const verdict *w = &verdicts[0];
        FUZZ_CHECK(status == w->status && result.error == w->error && result.index == w->index
                       && (result.error == HTTPASM_PATH_ERROR_REVOKED || result.reason == w->reason),
                   "CRLs added in reverse: %d/%d/%d/%u, in order: %d/%d/%d/%u", status, result.error, result.index, result.reason,
                   w->status, w->error, w->index, w->reason);
    }
    {
        /* (7d) the two stores: split at the hash's point, the order kept (this file's header) */
        httpasm_cpu_limit(fuzz_caps[0]);
        size_t split = (size_t)((fuzz_hash(data, n) >> 8) % (crl_count + 1));
        int twice = 0;
        for (size_t i = 0; i < split && !twice; i++)
            for (size_t j = split; j < crl_count && !twice; j++)
                twice = lengths[count + 1 + i] == lengths[count + 1 + j]
                        && memcmp(items_der[count + 1 + i], items_der[count + 1 + j], lengths[count + 1 + i]) == 0;
        if (!twice) {
            uint8_t *more_memory = malloc(crl_room);
            if (more_memory == NULL)
                abort();
            httpasm_crl_store first, second;
            FUZZ_CHECK(httpasm_crl_store_init(&first, crl_memory, crl_room) == 0 && httpasm_crl_store_init(&second, more_memory, crl_room) == 0,
                       "a CRL store refused its room");
            for (size_t i = 0; i < crl_count; i++) {
                size_t k = count + 1 + i;
                int added = httpasm_crl_store_add(i < split ? &first : &second, items_der[k], lengths[k]);
                FUZZ_CHECK(added == 1 || added == 0 || added == -1 || added == -3, "CRL %zu added %d split", i, added);
            }
            httpasm_revocation both = revocation;
            both.crls = &first;
            both.more_crls = &second;
            httpasm_path_result result;
            int status = validate(&result, anchor, path, sizes, count, options, &both, work, room);
            const verdict *w = &verdicts[0];
            FUZZ_CHECK(status == w->status && result.error == w->error && result.index == w->index && result.reason == w->reason
                           && result.ocsp == w->ocsp,
                       "CRLs split at %zu of %zu: %d/%d/%d/%u/%d, in one store: %d/%d/%d/%u/%d", split, crl_count, status, result.error,
                       result.index, result.reason, result.ocsp, w->status, w->error, w->index, w->reason, w->ocsp);
            free(more_memory);
        }
    }
    free(crl_memory);
    return 0;
}
