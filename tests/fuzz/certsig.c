/*
 * certsig.c - fuzzes asn1/certsig.asm (M3 step 6a): httpasm_signature_verify and
 * httpasm_certificate_verify. The input carries its own key, algorithm, signature and signed data:
 *   [2 octets: n1][n1 octets: a SubjectPublicKeyInfo][2: n2][n2: an AlgorithmIdentifier]
 *   [2: n3][n3: a signature's octets][the rest: the data signed]
 * (each length big-endian, clamped to what remains), so seeds of real signatures - Wycheproof's
 * and .NET's certificates (CertificateVerifyTests.WritesTheFuzzersSeeds) - verify, and mutations
 * explore around them. For every input, at every CPU tier (fuzz.h), it requires:
 *   - httpasm_public_key_read's answer the same at every tier;
 *   - with a key: httpasm_signature_verify's answer 0, -1 or -4, the same at every tier;
 *   - when the data reads as a certificate: httpasm_certificate_verify's answer under the key 0, -1
 *     or -4, the same at every tier - and -1 for an RFC 9925 unsigned one;
 *   - no read past any part: the key, the algorithm, the signature and the data each end against an
 *     inaccessible page of their own.
 */
#include "fuzz.h"

/* The parts' places: each in its own mapping, its last octet before an inaccessible page. */
enum { PART_KEY, PART_ALGORITHM, PART_SIGNATURE, PARTS };

static httpasm_public_key keys[FUZZ_TIERS];
static int kinds[FUZZ_TIERS], answers[FUZZ_TIERS], certificate_answers[FUZZ_TIERS];

/* place: a part copied so that its last octet is the last readable one before an inaccessible
 * page (fuzz_place's scheme, one mapping per part, made once and reused). Aborts when the pages
 * cannot be mapped (no fuzzing then). */
static const uint8_t *place(int part, const uint8_t *data, size_t n)
{
    static uint8_t *ends[PARTS];
    if (ends[part] == NULL) {
        size_t pages = FUZZ_MAX / FUZZ_PAGE + 1;
        uint8_t *map = mmap(NULL, (pages + 1) * FUZZ_PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (map == MAP_FAILED || mprotect(map + pages * FUZZ_PAGE, FUZZ_PAGE, PROT_NONE) != 0)
            abort();
        ends[part] = map + pages * FUZZ_PAGE;
    }
    uint8_t *p = ends[part] - n;
    if (n != 0)
        memcpy(p, data, n);
    return p;
}

/* take: the next length-prefixed part of the input (two octets of length, clamped to what is
 * left); *at moves past it. */
static const uint8_t *take(const uint8_t *data, size_t size, size_t *at, size_t *length)
{
    size_t n = 0;
    if (*at + 2 <= size) {
        n = ((size_t)data[*at] << 8) | data[*at + 1];
        *at += 2;
    } else {
        *at = size;
    }
    if (n > size - *at)
        n = size - *at;
    const uint8_t *p = data + *at;
    *at += n;
    *length = n;
    return p;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size > FUZZ_MAX)
        return 0;
    size_t at = 0, key_length, algorithm_length, signature_length;
    const uint8_t *key_part = take(data, size, &at, &key_length);
    const uint8_t *algorithm_part = take(data, size, &at, &algorithm_length);
    const uint8_t *signature_part = take(data, size, &at, &signature_length);
    const uint8_t *spki = place(PART_KEY, key_part, key_length);
    const uint8_t *algorithm = place(PART_ALGORITHM, algorithm_part, algorithm_length);
    const uint8_t *signature = place(PART_SIGNATURE, signature_part, signature_length);
    const uint8_t *signed_data = fuzz_place(data + at, size - at);
    size_t signed_length = size - at;
    httpasm_certificate certificate;
    int is_certificate = httpasm_certificate_read(&certificate, signed_data, signed_length) == 0;
    for (size_t t = 0; t < FUZZ_TIERS; t++) {
        httpasm_cpu_limit(fuzz_caps[t]);
        memset(&keys[t], 0, sizeof keys[t]);
        kinds[t] = httpasm_public_key_read(&keys[t], spki, key_length);
        answers[t] = certificate_answers[t] = 1;            /* (no key: neither verification runs) */
        if (kinds[t] <= 0)
            continue;
        answers[t] = httpasm_signature_verify(&keys[t], algorithm, algorithm_length, signed_data, signed_length, signature, signature_length);
        FUZZ_CHECK(answers[t] == 0 || answers[t] == -1 || answers[t] == -4, "signature_verify answered %d", answers[t]);
        if (is_certificate) {
            certificate_answers[t] = httpasm_certificate_verify(&certificate, &keys[t]);
            FUZZ_CHECK(certificate_answers[t] == 0 || certificate_answers[t] == -1 || certificate_answers[t] == -4,
                       "certificate_verify answered %d", certificate_answers[t]);
            FUZZ_CHECK(!(certificate.flags & HTTPASM_CERTIFICATE_UNSIGNED) || certificate_answers[t] == -1, "an unsigned certificate verified");
        }
    }
    for (size_t t = 1; t < FUZZ_TIERS; t++) {
        FUZZ_CHECK(kinds[t] == kinds[0], "tier %zu reads the key otherwise", t);
        FUZZ_CHECK(answers[t] == answers[0] && certificate_answers[t] == certificate_answers[0], "tier %zu verifies otherwise", t);
    }
    httpasm_cpu_limit(HTTPASM_CPU_CAP_V4);
    return 0;
}
