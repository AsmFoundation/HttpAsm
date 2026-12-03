/*
 * pkcs7.c - fuzzes httpasm_pkcs7_certificates (asn1/pkcs7.asm, M3 step 7d): a certs-only CMS message's certificates,
 * what an authority information access's caIssuers may publish (a ".p7c"), read under BER as its sender chose.
 *
 * The input is a message. For every input, at every CPU tier (fuzz.h), it requires:
 *   - the same answer at every tier, and with no room (NULL arrays, capacity 0) the same count as with room for all:
 *     the count never depends on where the certificates go;
 *   - on -1: nothing written (canaries fill the arrays first);
 *   - on a count: the first ROOM certificates written, each inside the message, after the one before it (the set's
 *     order: no overlap, nothing out of order), reading whole as one DER Certificate (httpasm_certificate_read), and
 *     nothing past the room touched; with room for one, that one is the first, and nothing past it written;
 *   - no read past the message: it sits against an inaccessible page.
 */
#include "fuzz.h"

/* ROOM: the arrays' room in the full call; a message holding more is counted past it. */
enum { ROOM = 64 };

/* CANARY_LENGTH: what lengths[] hold before each call, a value no certificate's length is. */
#define CANARY_LENGTH ((size_t)0xC0FFEE11C0FFEE11ull)

/* canaries: certificates[] and lengths[] filled with what no answer writes. */
static void canaries(const uint8_t **certificates, size_t *lengths, size_t count)
{
    for (size_t i = 0; i < count; i++) {
        certificates[i] = (const uint8_t *)1;
        lengths[i] = CANARY_LENGTH;
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t n)
{
    if (n > FUZZ_MAX)
        return 0;
    static const uint8_t *certificates[ROOM + 1];
    static size_t lengths[ROOM + 1];
    int64_t first = 0;
    for (size_t tier = 0; tier < FUZZ_TIERS; tier++) {
        httpasm_cpu_limit(fuzz_caps[tier]);
        const uint8_t *m = fuzz_place(data, n);
        int64_t counted = httpasm_pkcs7_certificates(m, n, NULL, NULL, 0);
        canaries(certificates, lengths, ROOM + 1);
        int64_t r = httpasm_pkcs7_certificates(m, n, certificates, lengths, ROOM);
        FUZZ_CHECK(r == counted, "%lld with room, %lld counting", (long long)r, (long long)counted);
        if (tier == 0)
            first = r;
        FUZZ_CHECK(r == first, "tier %zu answered %lld, tier 0 %lld", tier, (long long)r, (long long)first);
        if (r < 0) {
            FUZZ_CHECK(r == -1, "answer %lld", (long long)r);
            for (size_t i = 0; i <= ROOM; i++)
                FUZZ_CHECK(certificates[i] == (const uint8_t *)1 && lengths[i] == CANARY_LENGTH, "a refusal wrote %zu", i);
            continue;
        }
        size_t kept = (size_t)r < ROOM ? (size_t)r : ROOM;
        const uint8_t *after = m;                       /* the end of the certificate before */
        for (size_t i = 0; i < kept; i++) {
            FUZZ_CHECK(certificates[i] >= after && lengths[i] > 0 && lengths[i] <= (size_t)(m + n - certificates[i]),
                       "certificate %zu (%zu octets) outside the message or out of order", i, lengths[i]);
            httpasm_certificate c;
            FUZZ_CHECK(httpasm_certificate_read(&c, certificates[i], lengths[i]) == 0, "certificate %zu does not read", i);
            after = certificates[i] + lengths[i];
        }
        for (size_t i = kept; i <= ROOM; i++)
            FUZZ_CHECK(certificates[i] == (const uint8_t *)1 && lengths[i] == CANARY_LENGTH, "written past %zu", kept);
        if (r > 0) {
            /* room for one: the same first certificate, nothing past it */
            const uint8_t *one[2] = { (const uint8_t *)1, (const uint8_t *)1 };
            size_t one_length[2] = { CANARY_LENGTH, CANARY_LENGTH };
            FUZZ_CHECK(httpasm_pkcs7_certificates(m, n, one, one_length, 1) == r, "room for one changed the count");
            FUZZ_CHECK(one[0] == certificates[0] && one_length[0] == lengths[0], "room for one: another first");
            FUZZ_CHECK(one[1] == (const uint8_t *)1 && one_length[1] == CANARY_LENGTH, "room for one: written past it");
        }
    }
    httpasm_cpu_limit(HTTPASM_CPU_ALL);
    return 0;
}
