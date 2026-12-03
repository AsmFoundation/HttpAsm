/*
 * ocsp_path.c - fuzzes asn1/revocation.asm's OCSP judgment (M3 step 7b): path validation with its
 * certificates' revocation judged by OCSP responses (and CRLs) the input describes. A random response
 * would never carry a signature an authorized key made, and validation passes over one whose
 * signature does not verify - so the harness signs, as revocation.c does: the input holds
 * TBSCertificates, ResponseDatas and TBSCertLists, each wrapped into a certificate, a response or a
 * CRL signed by one fixed Ed25519 key (RFC 8032's: the seed 01 02 ... 20). The seeds' certificates
 * all carry that key, so every response verifies under every issuer - byKey names the issuer itself
 * (SHA-1 of the one key's bits) - and a response byName of another name sends the judgment through
 * the delegated responders: the input's responder certificates, carried in every response's certs.
 *
 * The input: [2 octets: options][items: 2 octets of length (big-endian), then that many octets of a
 * TBSCertificate's, a ResponseData's or a TBSCertList's DER] - the first item the anchor's
 * (self-signed by the same key, added to a trust store of its own), then the path (the end entity
 * first, 1 to HTTPASM_PATH_MAX), then r responder certificates, k responses, c CRLs. The first
 * options octet: bit 0 HTTPASM_REVOCATION_END_ENTITY, bit 1 HTTPASM_REVOCATION_SOFT, bit 2
 * HTTPASM_PATH_ANCHOR_AS_GIVEN, bit 3 HTTPASM_PATH_STRICT, bits 4-7 k; the second: bits 0-3 r, bits
 * 4-7 c. A response is OCSPResponse { successful, responseBytes { id-pkix-ocsp-basic, OCTET STRING {
 * BasicOCSPResponse { the ResponseData, Ed25519, its signature, certs [0] { the r certificates }
 * when r > 0 } } } }. The input's fuzz hash picks the time: 2026-06-01 (inside the seeds'
 * validities, responses and CRLs), 2026-01-02, 2026-06-30 or 2026-12-18.
 * (OcspValidationTests.WritesTheFuzzersSeeds writes the seeds.)
 *
 * For every input, at every CPU tier (fuzz.h), it requires:
 *   - each response read by httpasm_ocsp_response_read: 0 or -1, the same at every tier;
 *   - each CRL's add 1, 0, -1 or -3, the same at every tier;
 *   - the validation's answer 0 or -1: 0 with error 0 and index -1; -1 with an error of 1 to 23 but
 *     UNTRUSTED (20), LENGTH and PROFILE unless STRICT; REVOKED (22) with a CRLReason of 0 to 10 but
 *     7, REVOCATION_UNKNOWN (23) never soft and with a WHY_ of 0 to 9; either at index 0 alone under
 *     END_ENTITY, at a certificate of the path otherwise; the index -1 to the count;
 *   - (7c) the result's ocsp - the response whose word the end entity's status took - one of the
 *     list's that read, or -1 (judged, no response's word) or -2 (not judged);
 *   - every tier's verdict the same (answer, error, index, reason, ocsp);
 *   - revocation only refuses: a path valid with it is valid without it (and then ocsp -2); valid
 *     hard, it is valid soft; valid with every certificate judged, it is valid with the end entity
 *     alone - in both, ocsp the same response (the end entity's word is its own);
 *   - the order of the responses decides nothing: reversed, they give the same answer, error and
 *     index, and the same reason but for REVOKED's (two authentic permanent revocations may carry
 *     different reasons, and the first met answers) - every response is read, a permanent
 *     revocation counts wherever it is, and of the current ones the newest thisUpdate has the word,
 *     a tie broken by the status, never by the order; and ocsp the same kind (a response, -1 or -2:
 *     which response among equals may differ).
 */
#include "fuzz.h"

enum {
    ITEMS_MAX = 1 + HTTPASM_PATH_MAX + 15 + 15 + 15,
    CERT_MAX = FUZZ_MAX + 128,
    RESPONSE_MAX = 2 * FUZZ_MAX + 512,
    STORE_ROOM = 64 * 1024 + 8192,
};

static httpasm_ed25519_private_key signer;              /* the fixed key every item is signed by */
static uint8_t items_der[ITEMS_MAX][CERT_MAX];          /* certificates and CRLs, signed */
static size_t lengths[ITEMS_MAX];
static uint8_t responses_der[15][RESPONSE_MAX];         /* the responses, signed and wrapped */
static size_t response_lengths[15];
static uint8_t certs_der[FUZZ_MAX + 128 * 15];          /* the responder certificates, one after another (each
                                                           wrap adds 79 octets at most to its TBS) */
static size_t certs_length;
static uint8_t store_room[STORE_ROOM] __attribute__((aligned(64)));
static const uint8_t ed25519_algorithm[] = { 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70 };
static const uint8_t basic_oid[] = { 0x06, 0x09, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01 };

/* One tier's verdict, for the comparison across tiers (7c: with the end entity's word, ocsp). */
typedef struct {
    int status, error, index, ocsp;
    uint32_t reason;
    int added[15], read[15];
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

/* header: an element's identifier and DER length (n octets of contents) at out; returns its octets. */
static size_t header(uint8_t *out, uint8_t tag, size_t n)
{
    size_t h = 0;
    out[h++] = tag;
    if (n < 0x80) {
        out[h++] = (uint8_t)n;
    } else if (n < 0x100) {
        out[h++] = 0x81;
        out[h++] = (uint8_t)n;
    } else if (n < 0x10000) {
        out[h++] = 0x82;
        out[h++] = (uint8_t)(n >> 8);
        out[h++] = (uint8_t)n;
    } else {
        out[h++] = 0x83;
        out[h++] = (uint8_t)(n >> 16);
        out[h++] = (uint8_t)(n >> 8);
        out[h++] = (uint8_t)n;
    }
    return h;
}

/* header_size: header's octets for n octets of contents. */
static size_t header_size(size_t n)
{
    return n < 0x80 ? 2 : n < 0x100 ? 3 : n < 0x10000 ? 4 : 5;
}

/* wrap: tbs[0..n) as a Certificate (or CertificateList: the same shape) signed by the fixed key
 * into out (CERT_MAX octets): SEQUENCE { tbs, Ed25519, BIT STRING { 0 unused bits, the signature } }.
 * Returns its length. */
static size_t wrap(uint8_t *out, const uint8_t *tbs, size_t n)
{
    size_t body = n + sizeof ed25519_algorithm + 3 + 64;
    size_t h = header(out, 0x30, body);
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

/* respond: the ResponseData tbs[0..n) signed by the fixed key and wrapped into an OCSPResponse at
 * out (RESPONSE_MAX octets), the responder certificates (certs_der) in certs when there are any.
 * Returns its length. */
static size_t respond(uint8_t *out, const uint8_t *tbs, size_t n)
{
    /* BasicOCSPResponse's contents: tbs, Ed25519, BIT STRING, [0] { SEQUENCE { certs } } */
    size_t certs_seq = certs_length ? header_size(certs_length) + certs_length : 0;
    size_t certs_tag = certs_length ? header_size(certs_seq) + certs_seq : 0;
    size_t basic_body = n + sizeof ed25519_algorithm + 3 + 64 + certs_tag;
    size_t basic = header_size(basic_body) + basic_body;
    size_t octets = header_size(basic) + basic;                 /* response OCTET STRING */
    size_t bytes_body = sizeof basic_oid + octets;
    size_t bytes = header_size(bytes_body) + bytes_body;        /* ResponseBytes SEQUENCE */
    size_t explicit_ = header_size(bytes) + bytes;              /* [0] EXPLICIT */
    size_t outer_body = 3 + explicit_;                          /* ENUMERATED 0, [0] */
    size_t h = header(out, 0x30, outer_body);
    out[h++] = 0x0A;
    out[h++] = 0x01;
    out[h++] = 0x00;
    h += header(out + h, 0xA0, bytes);
    h += header(out + h, 0x30, bytes_body);
    memcpy(out + h, basic_oid, sizeof basic_oid);
    h += sizeof basic_oid;
    h += header(out + h, 0x04, basic);
    h += header(out + h, 0x30, basic_body);
    memcpy(out + h, tbs, n);
    h += n;
    memcpy(out + h, ed25519_algorithm, sizeof ed25519_algorithm);
    h += sizeof ed25519_algorithm;
    out[h++] = 0x03;
    out[h++] = 65;
    out[h++] = 0x00;
    httpasm_ed25519_sign(out + h, &signer, tbs, n);
    h += 64;
    if (certs_length) {
        h += header(out + h, 0xA0, certs_seq);
        h += header(out + h, 0x30, certs_length);
        memcpy(out + h, certs_der, certs_length);
        h += certs_length;
    }
    return h;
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
    if (n < 2 || n > FUZZ_MAX)
        return 0;
    uint8_t first = data[0], second = data[1];
    size_t response_count = first >> 4, responder_count = second & 15, crl_count = second >> 4;
    /* the items, raw: where each lies in the input */
    const uint8_t *raw[ITEMS_MAX];
    size_t raw_lengths[ITEMS_MAX], items = 0, at = 2;
    while (at + 2 <= n && items < ITEMS_MAX) {
        size_t l = (size_t)data[at] << 8 | data[at + 1];
        at += 2;
        if (l > n - at)
            break;
        raw[items] = data + at;
        raw_lengths[items] = l;
        items++;
        at += l;
    }
    size_t tail = responder_count + response_count + crl_count;
    if (items < 2 + tail || items - tail - 1 > HTTPASM_PATH_MAX)
        return 0;                                       /* an anchor and a certificate at least, then the rest */
    size_t count = items - tail - 1;
    /* certificates (the anchor, the path, the responders) and CRLs signed; the responders' DER one
       after another for every response's certs; the responses signed and wrapped */
    certs_length = 0;
    for (size_t i = 0; i < items; i++) {
        size_t first_response = 1 + count + responder_count;
        if (i >= first_response && i < first_response + response_count)
            continue;
        size_t k = i < first_response ? i : i - response_count;     /* items_der: certificates, then CRLs */
        lengths[k] = wrap(items_der[k], raw[i], raw_lengths[i]);
        if (i > count && i < first_response) {
            memcpy(certs_der + certs_length, items_der[k], lengths[k]);
            certs_length += lengths[k];
        }
    }
    for (size_t j = 0; j < response_count; j++) {
        size_t i = 1 + count + responder_count + j;
        response_lengths[j] = respond(responses_der[j], raw[i], raw_lengths[i]);
    }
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
    /* the CRLs: after the anchor, the path and the responders in items_der */
    size_t crl_base = 1 + count + responder_count, entries = 0, octets = 0;
    for (size_t i = 0; i < crl_count; i++) {
        httpasm_crl crl;
        octets += lengths[crl_base + i];
        if (httpasm_crl_read(&crl, items_der[crl_base + i], lengths[crl_base + i]) == 0)
            entries += crl.entries;
    }
    size_t crl_room = httpasm_crl_store_room(crl_count, entries, octets);
    uint8_t *crl_memory = malloc(crl_room);
    if (crl_memory == NULL)
        abort();
    const uint8_t *forward[15], *backward[15];
    size_t forward_lengths[15], backward_lengths[15];
    for (size_t j = 0; j < response_count; j++) {
        forward[j] = responses_der[j];
        forward_lengths[j] = response_lengths[j];
        backward[response_count - 1 - j] = responses_der[j];
        backward_lengths[response_count - 1 - j] = response_lengths[j];
    }
    httpasm_path_options options;
    memset(&options, 0, sizeof options);
    static const int64_t times[] = { 1780272000, 1767312000, 1782777600, 1797552000 };  /* 06-01, 01-02, 06-30, 12-18 */
    options.time = times[fuzz_hash(data, n) & 3];
    options.flags = ((first & 4) ? HTTPASM_PATH_ANCHOR_AS_GIVEN : 0) | ((first & 8) ? HTTPASM_PATH_STRICT : 0);
    httpasm_revocation revocation, soft, end_entity;
    memset(&revocation, 0, sizeof revocation);
    revocation.flags = first & 3;
    revocation.ocsp = response_count ? forward : NULL;
    revocation.ocsp_lengths = response_count ? forward_lengths : NULL;
    revocation.ocsp_count = response_count;
    size_t room = httpasm_path_work(count);
    uint8_t *work = fuzz_out(room);
    httpasm_crl_store crls;

    for (size_t tier = 0; tier < FUZZ_TIERS; tier++) {
        httpasm_cpu_limit(fuzz_caps[tier]);
        verdict *v = &verdicts[tier];
        for (size_t j = 0; j < response_count; j++) {
            httpasm_ocsp_response read;
            v->read[j] = httpasm_ocsp_response_read(&read, responses_der[j], response_lengths[j]);
            FUZZ_CHECK(v->read[j] == 0 || v->read[j] == -1, "response %zu read %d", j, v->read[j]);
        }
        FUZZ_CHECK(httpasm_crl_store_init(&crls, crl_memory, crl_room) == 0, "the CRL store refused its room");
        for (size_t i = 0; i < crl_count; i++) {
            v->added[i] = httpasm_crl_store_add(&crls, items_der[crl_base + i], lengths[crl_base + i]);
            FUZZ_CHECK(v->added[i] == 1 || v->added[i] == 0 || v->added[i] == -1 || v->added[i] == -3, "CRL %zu added %d", i,
                       v->added[i]);
        }
        revocation.crls = crl_count ? &crls : NULL;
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
                FUZZ_CHECK(!(revocation.flags & HTTPASM_REVOCATION_SOFT) && result.reason <= HTTPASM_REVOCATION_WHY_UNKNOWN,
                           "undetermined (why %u) under flags %x", result.reason, revocation.flags);
            else
                FUZZ_CHECK(result.reason == 0, "error %d with reason %u", e, result.reason);
            if (e == HTTPASM_PATH_ERROR_REVOKED || e == HTTPASM_PATH_ERROR_REVOCATION_UNKNOWN)
                FUZZ_CHECK(result.index >= 0 && result.index < (int)count
                               && (!(revocation.flags & HTTPASM_REVOCATION_END_ENTITY) || result.index == 0),
                           "revocation's error %d at index %d of %zu (flags %x)", e, result.index, count, revocation.flags);
        }
        /* (7c) the end entity's word: a response of the list that read, -1 (judged, no response's
           word) or -2 (not judged) - what a TLS client holds the leaf's staple to */
        FUZZ_CHECK(result.ocsp >= -2 && result.ocsp < (int)response_count && (result.ocsp < 0 || v->read[result.ocsp] == 0),
                   "ocsp %d of %zu responses", result.ocsp, response_count);
        v->status = status;
        v->error = result.error;
        v->index = result.index;
        v->ocsp = result.ocsp;
        v->reason = result.reason;
        if (tier > 0) {
            verdict *w = &verdicts[0];
            FUZZ_CHECK(v->status == w->status && v->error == w->error && v->index == w->index && v->reason == w->reason
                           && v->ocsp == w->ocsp && memcmp(v->added, w->added, sizeof v->added[0] * crl_count) == 0
                           && memcmp(v->read, w->read, sizeof v->read[0] * response_count) == 0,
                       "tier %zu: %d/%d/%d/%u/%d, v1: %d/%d/%d/%u/%d", tier, v->status, v->error, v->index, v->reason, v->ocsp,
                       w->status, w->error, w->index, w->reason, w->ocsp);
        }
        if (status == 0) {
            /* revocation only refuses: valid without it; valid soft when valid hard; valid for the end
               entity alone when valid for every certificate - and (7c) the end entity's word is its
               own: not judged without revocation, the same response soft or for the end entity alone
               (neither the policy nor the CAs' judgment changes which response answered for it) */
            httpasm_path_result again;
            FUZZ_CHECK(validate(&again, anchor, path, sizes, count, options, NULL, work, room) == 0,
                       "valid with revocation, %d without it", again.error);
            FUZZ_CHECK(again.ocsp == -2, "no revocation asked, yet the end entity's word is %d", again.ocsp);
            soft = revocation;
            soft.flags |= HTTPASM_REVOCATION_SOFT;
            FUZZ_CHECK(validate(&again, anchor, path, sizes, count, options, &soft, work, room) == 0, "valid hard, %d soft",
                       again.error);
            FUZZ_CHECK(again.ocsp == result.ocsp, "the end entity's word %d hard, %d soft", result.ocsp, again.ocsp);
            end_entity = revocation;
            end_entity.flags |= HTTPASM_REVOCATION_END_ENTITY;
            FUZZ_CHECK(validate(&again, anchor, path, sizes, count, options, &end_entity, work, room) == 0,
                       "valid for every certificate, %d for the end entity alone", again.error);
            FUZZ_CHECK(again.ocsp == result.ocsp, "the end entity's word %d with every certificate judged, %d alone", result.ocsp,
                       again.ocsp);
        }
    }
    if (response_count > 1) {
        /* the responses last to first, at v1 (the store as the last tier left it: the same CRLs) */
        httpasm_cpu_limit(fuzz_caps[0]);
        httpasm_revocation backwards = revocation;
        backwards.ocsp = backward;
        backwards.ocsp_lengths = backward_lengths;
        httpasm_path_result result;
        int status = validate(&result, anchor, path, sizes, count, options, &backwards, work, room);
        const verdict *w = &verdicts[0];
        FUZZ_CHECK(status == w->status && result.error == w->error && result.index == w->index
                       && (result.error == HTTPASM_PATH_ERROR_REVOKED || result.reason == w->reason),
                   "responses in reverse: %d/%d/%d/%u, in order: %d/%d/%d/%u", status, result.error, result.index, result.reason,
                   w->status, w->error, w->index, w->reason);
        /* (7c) whether a response answered for the end entity, or none, or it was not judged, does
           not depend on the order either (which response, among equals, may) */
        FUZZ_CHECK((result.ocsp >= 0) == (w->ocsp >= 0) && (result.ocsp == -2) == (w->ocsp == -2),
                   "the end entity's word %d in reverse, %d in order", result.ocsp, w->ocsp);
    }
    free(crl_memory);
    return 0;
}
