/*
 * ocsp.c - fuzzes asn1/ocsp.asm (M3 step 7b): httpasm_ocsp_response_read on the input, then a full
 * walk of its single responses with httpasm_ocsp_cursor_init/httpasm_ocsp_next, a cursor over the
 * raw input, and httpasm_ocsp_request_write for the first certificate the response carries. For
 * every input, at every CPU tier (fuzz.h), it requires:
 *   - the read's answer 0 or -1, the same at every tier with the same struct; on 0: the status one
 *     of OCSPResponseStatus' (0-3, 5, 6); an error status with every other field zero; a successful
 *     one with every pointer inside the input, the responder byName or byKey (then 20 octets), the
 *     flags known and the nonce present exactly with HTTPASM_OCSP_NONCE (1 to 128 octets: RFC 9654),
 *     the critical unknown among the unknown, the certificates' count what a walk of certs reads;
 *   - the walk: exactly the single responses the read counted, each 1 until the end's 0 (never -1 on
 *     a response that read), every pointer inside the input, the hash one the library names (0, 1,
 *     3, 4, 5), the status good, revoked or unknown, a reason only for revoked (0-10 but 7), nextUpdate
 *     0 exactly without its flag, the critical unknown among the unknown - their sum the response's
 *     single_unknown_critical;
 *   - a cursor over the raw input: 1, 0 or -1, pointers inside the input, stopping at -1 or 0;
 *   - the request for the response's first certificate (as the certificate and its own issuer),
 *     under SHA-256 and SHA-1, with a nonce of the input's last octets (1 to 128): a length that
 *     reads back as one DER SEQUENCE, the same at every tier; its CertID's hashes those of
 *     httpasm_sha256 / httpasm_sha1 over the issuer field and the key's bits; -2 for a capacity one
 *     short of it - or -1 when the certificate's spki is no SEQUENCE { SEQUENCE, BIT STRING } (the
 *     certificate reader checks it a SEQUENCE alone);
 *   - no read past the input: it sits against an inaccessible page.
 */
#include "fuzz.h"

enum { REQUEST_ROOM = FUZZ_MAX + 1024 };             /* a request: its serial (the input's at most) and 400 more */

static httpasm_ocsp_response responses[FUZZ_TIERS];
static int reads[FUZZ_TIERS];
static int64_t requests[2];                             /* v1's requests (SHA-1, SHA-256), the others compared */
static uint8_t request_bytes[2][REQUEST_ROOM];

/* walk: every single response of a response that read, checked; returns their count and the sum
 * of their critical unknown extensions. */
static uint64_t walk(const httpasm_ocsp_response *r, const uint8_t *in, size_t len, uint64_t *critical)
{
    httpasm_ocsp_cursor cursor;
    httpasm_ocsp_single s;
    uint64_t n = 0;
    *critical = 0;
    httpasm_ocsp_cursor_init(&cursor, r);
    for (;;) {
        int got = httpasm_ocsp_next(&cursor, &s);
        if (got == 0)
            break;
        FUZZ_CHECK(got == 1, "a response that read walks to %d at single %llu", got, (unsigned long long)n);
        FUZZ_CHECK(fuzz_within(s.name_hash, s.name_hash_length, in, len) && fuzz_within(s.key_hash, s.key_hash_length, in, len),
                   "a hash outside");
        FUZZ_CHECK(fuzz_within(s.serial, s.serial_length, in, len) && s.serial_length > 0, "a serial outside");
        FUZZ_CHECK(s.hash == 0 || s.hash == HTTPASM_HASH_SHA1 || s.hash == HTTPASM_HASH_SHA256 || s.hash == HTTPASM_HASH_SHA384
                       || s.hash == HTTPASM_HASH_SHA512,
                   "hash %u", s.hash);
        FUZZ_CHECK(s.status <= HTTPASM_OCSP_UNKNOWN, "status %u", s.status);
        FUZZ_CHECK((s.flags & ~(HTTPASM_OCSP_NEXT_UPDATE | HTTPASM_OCSP_REASON)) == 0, "flags %x", s.flags);
        if (s.flags & HTTPASM_OCSP_REASON)
            FUZZ_CHECK(s.status == HTTPASM_OCSP_REVOKED && s.reason <= 10 && s.reason != 7, "reason %u of status %u", s.reason,
                       s.status);
        else
            FUZZ_CHECK(s.reason == 0, "a reason %u without its flag", s.reason);
        if (s.status != HTTPASM_OCSP_REVOKED)
            FUZZ_CHECK(s.revocation_time == 0, "a revocation time of status %u", s.status);
        if (!(s.flags & HTTPASM_OCSP_NEXT_UPDATE))
            FUZZ_CHECK(s.next_update == 0, "a nextUpdate without its flag");
        FUZZ_CHECK(s.unknown_critical <= s.unknown && s.unknown <= 16, "unknown %u, critical %u", s.unknown, s.unknown_critical);
        *critical += s.unknown_critical;
        n++;
    }
    FUZZ_CHECK(httpasm_ocsp_next(&cursor, &s) == 0, "a walk at its end goes on");
    return n;
}

/* count_certificates: the Certificates in certs' contents, each read whole (-1 when one does not
 * read: a response that read never holds one). */
static int64_t count_certificates(const uint8_t *p, size_t n, httpasm_certificate *first)
{
    int64_t count = 0;
    while (n > 0) {
        httpasm_asn1 e;
        if (httpasm_asn1_read(&e, p, n, HTTPASM_ASN1_DER) != 0 || e.length > n)
            return -1;
        httpasm_certificate c;
        if (httpasm_certificate_read(&c, p, e.length) != 0)
            return -1;
        if (count == 0)
            *first = c;
        count++;
        p += e.length;
        n -= e.length;
    }
    return count;
}

/* key_bits: the certificate's subjectPublicKey bits when its spki is SEQUENCE { SEQUENCE, BIT STRING }
 * exactly (the reader checks the spki a SEQUENCE alone: its inside is httpasm_public_key_read's), as
 * the writer's ha_key_bits judges it; 0 with *bits, *length set, else -1. */
static int key_bits(const httpasm_certificate *c, const uint8_t **bits, size_t *length)
{
    httpasm_asn1 spki, alg, key;
    if (httpasm_asn1_read(&spki, c->spki, c->spki_length, HTTPASM_ASN1_DER) != 0 || spki.length != c->spki_length
        || spki.tag != HTTPASM_ASN1_SEQUENCE)
        return -1;
    if (httpasm_asn1_read(&alg, spki.content, spki.content_length, HTTPASM_ASN1_DER) != 0 || alg.tag != HTTPASM_ASN1_SEQUENCE)
        return -1;
    if (httpasm_asn1_read(&key, spki.content + alg.length, spki.content_length - alg.length, HTTPASM_ASN1_DER) != 0
        || key.tag != HTTPASM_ASN1_BIT_STRING || alg.length + key.length != spki.content_length)
        return -1;
    *bits = key.content + 1;
    *length = key.content_length - 1;
    return 0;
}

/* check_request: the request's octets read back as one SEQUENCE exactly, holding TBSRequest {
 * requestList { Request { CertID } } ...}, the CertID's two hashes as computed here. */
static void check_request(const uint8_t *q, int64_t length, const httpasm_certificate *c, int sha256)
{
    httpasm_asn1 e[6];
    FUZZ_CHECK(httpasm_asn1_read(&e[0], q, (size_t)length, HTTPASM_ASN1_DER) == 0 && e[0].length == (size_t)length
                   && e[0].tag == HTTPASM_ASN1_SEQUENCE,
               "the request is no SEQUENCE");
    /* OCSPRequest > TBSRequest > requestList > Request > CertID */
    const uint8_t *p = e[0].content;
    size_t n = e[0].content_length;
    for (int depth = 1; depth <= 4; depth++) {
        FUZZ_CHECK(httpasm_asn1_read(&e[depth], p, n, HTTPASM_ASN1_DER) == 0 && e[depth].tag == HTTPASM_ASN1_SEQUENCE,
                   "the request's level %d", depth);
        p = e[depth].content;
        n = e[depth].content_length;
    }
    /* CertID: hashAlgorithm, issuerNameHash, issuerKeyHash */
    httpasm_asn1 f;
    FUZZ_CHECK(httpasm_asn1_read(&f, p, n, HTTPASM_ASN1_DER) == 0, "no hashAlgorithm");
    p += f.length;
    n -= f.length;
    uint8_t expected[32];
    size_t digest = sha256 ? 32 : 20;
    FUZZ_CHECK(httpasm_asn1_read(&f, p, n, HTTPASM_ASN1_DER) == 0 && f.tag == HTTPASM_ASN1_OCTET_STRING && f.content_length == digest,
               "issuerNameHash");
    if (sha256)
        httpasm_sha256(c->issuer, c->issuer_length, expected);
    else
        httpasm_sha1(c->issuer, c->issuer_length, expected);
    FUZZ_CHECK(memcmp(f.content, expected, digest) == 0, "issuerNameHash is not the issuer field's hash");
    p += f.length;
    n -= f.length;
    /* the key's bits: the spki's BIT STRING past its unused-bits octet */
    const uint8_t *bits;
    size_t bits_length;
    FUZZ_CHECK(key_bits(c, &bits, &bits_length) == 0, "a request written for a key of no SubjectPublicKeyInfo's shape");
    if (sha256)
        httpasm_sha256(bits, bits_length, expected);
    else
        httpasm_sha1(bits, bits_length, expected);
    FUZZ_CHECK(httpasm_asn1_read(&f, p, n, HTTPASM_ASN1_DER) == 0 && f.tag == HTTPASM_ASN1_OCTET_STRING && f.content_length == digest
                   && memcmp(f.content, expected, digest) == 0,
               "issuerKeyHash is not the key bits' hash");
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t n)
{
    if (n > FUZZ_MAX)
        return 0;
    const uint8_t *in = fuzz_place(data, n);
    httpasm_certificate first;
    int64_t certificates = -2;
    for (size_t tier = 0; tier < FUZZ_TIERS; tier++) {
        httpasm_cpu_limit(fuzz_caps[tier]);
        httpasm_ocsp_response *r = &responses[tier];
        reads[tier] = httpasm_ocsp_response_read(r, in, n);
        FUZZ_CHECK(reads[tier] == 0 || reads[tier] == -1, "read answered %d", reads[tier]);
        if (tier > 0)
            FUZZ_CHECK(reads[tier] == reads[0] && (reads[0] != 0 || memcmp(r, &responses[0], sizeof *r) == 0),
                       "tier %zu reads %d, v1 %d (or another struct)", tier, reads[tier], reads[0]);
        if (reads[tier] == 0) {
            FUZZ_CHECK(r->status <= HTTPASM_OCSP_UNAUTHORIZED && r->status != 4, "status %u", r->status);
            if (r->status != HTTPASM_OCSP_SUCCESSFUL) {
                const uint8_t *raw = (const uint8_t *)r;
                for (size_t i = 4; i < sizeof *r; i++)
                    FUZZ_CHECK(raw[i] == 0, "an error status with octet %zu set", i);
            } else {
                FUZZ_CHECK(fuzz_within(r->tbs, r->tbs_length, in, n) && r->tbs_length > 0, "tbs outside");
                FUZZ_CHECK(fuzz_within(r->responder, r->responder_length, in, n), "responder outside");
                FUZZ_CHECK(r->responder_kind == HTTPASM_OCSP_BY_NAME
                               || (r->responder_kind == HTTPASM_OCSP_BY_KEY && r->responder_length == 20),
                           "responder %u of %zu octets", r->responder_kind, r->responder_length);
                FUZZ_CHECK(fuzz_within(r->responses, r->responses_length, in, n), "responses outside");
                FUZZ_CHECK(fuzz_within(r->signature_algorithm, r->signature_algorithm_length, in, n)
                               && fuzz_within(r->signature, r->signature_length, in, n),
                           "the signature outside");
                FUZZ_CHECK(fuzz_within(r->certs, r->certs_length, in, n), "certs outside");
                FUZZ_CHECK((r->flags & ~HTTPASM_OCSP_NONCE) == 0, "flags %x", r->flags);
                if (r->flags & HTTPASM_OCSP_NONCE)
                    FUZZ_CHECK(fuzz_within(r->nonce, r->nonce_length, in, n) && r->nonce_length >= 1 && r->nonce_length <= 128,
                               "a nonce of %zu octets", r->nonce_length);
                else
                    FUZZ_CHECK(r->nonce == NULL && r->nonce_length == 0, "a nonce without its flag");
                FUZZ_CHECK(r->unknown_critical <= r->unknown && r->unknown <= 16, "unknown %u, critical %u", r->unknown,
                           r->unknown_critical);
                FUZZ_CHECK(r->reserved == 0, "reserved %u", r->reserved);
                uint64_t critical;
                FUZZ_CHECK(walk(r, in, n, &critical) == r->single_responses, "the walk met another count than %llu",
                           (unsigned long long)r->single_responses);
                FUZZ_CHECK(critical == r->single_unknown_critical, "single critical %llu, the response says %u",
                           (unsigned long long)critical, r->single_unknown_critical);
                int64_t counted = count_certificates(r->certs, r->certs_length, &first);
                FUZZ_CHECK(counted == r->certificates, "certs hold %lld certificates, the response says %u", (long long)counted,
                           r->certificates);
                if (tier == 0)
                    certificates = counted;
            }
        }
        /* a cursor over the raw input, as over octets no response read */
        httpasm_ocsp_cursor raw = { in, in + n };
        httpasm_ocsp_single s;
        for (int steps = 0; steps < 4096; steps++) {
            int got = httpasm_ocsp_next(&raw, &s);
            FUZZ_CHECK(got == 1 || got == 0 || got == -1, "a raw walk answered %d", got);
            if (got != 1)
                break;
            FUZZ_CHECK(fuzz_within(s.serial, s.serial_length, in, n), "a raw single's serial outside");
            FUZZ_CHECK(raw.next <= in + n, "a raw walk past the input");
        }
        /* the request for the first certificate the response carries (its own issuer) */
        if (certificates > 0) {
            size_t nonce = 1 + fuzz_hash(data, n) % 128;
            if (nonce > n)
                nonce = n;
            const uint8_t *bits;
            size_t bits_length;
            int shaped = key_bits(&first, &bits, &bits_length) == 0;
            for (int sha256 = 0; sha256 <= 1; sha256++) {
                uint8_t *out = fuzz_out(REQUEST_ROOM);
                int64_t got = httpasm_ocsp_request_write(out, REQUEST_ROOM, &first, &first,
                                                         sha256 ? HTTPASM_HASH_SHA256 : HTTPASM_HASH_SHA1, in + n - nonce, nonce);
                if (!shaped) {
                    FUZZ_CHECK(got == -1, "a key of no SubjectPublicKeyInfo's shape answered %lld", (long long)got);
                    continue;
                }
                FUZZ_CHECK(got > 0 && got <= REQUEST_ROOM, "the request answered %lld", (long long)got);
                check_request(out, got, &first, sha256);
                if (tier == 0) {
                    requests[sha256] = got;
                    memcpy(request_bytes[sha256], out, (size_t)got);
                } else {
                    FUZZ_CHECK(got == requests[sha256] && memcmp(out, request_bytes[sha256], (size_t)got) == 0,
                               "tier %zu's request differs", tier);
                }
                uint8_t *short_out = fuzz_out((size_t)got - 1);
                FUZZ_CHECK(httpasm_ocsp_request_write(short_out, (size_t)got - 1, &first, &first,
                                                      sha256 ? HTTPASM_HASH_SHA256 : HTTPASM_HASH_SHA1, in + n - nonce, nonce)
                               == -2,
                           "a capacity one short was not -2");
            }
        }
    }
    return 0;
}
