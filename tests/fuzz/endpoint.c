/*
 * endpoint.c - fuzzes httpasm_tls_server_end_point (tls/endpoint.asm; M5's client, C5): what binds an authentication's token to a TLS connection
 * (RFC 5929 4), made of the certificate that a server showed, which is whatever that server likes.
 *
 * The input's first octet says what the rest is: even, a certificate's DER; odd, an AlgorithmIdentifier's, which goes into both of its places in a
 * certificate made here. (A certificate whose two differ reads as none, and no mutation changes two places alike.)
 * For every input, at every CPU tier (fuzz.h), it requires:
 *   - an answer of 0, 32, 48 or 64, the same at every tier, that many octets written and not one behind them;
 *   - octets only for what httpasm_certificate_read reads, and those of the hash of all of it: SHA-256, SHA-384 or SHA-512 by their count;
 *   - the hash that RFC 5929 4.1 names, by a reading of the AlgorithmIdentifier written here, apart from the library's: the signature's own; SHA-256
 *     for MD5 and SHA-1; none for an algorithm that has none, or one not among those the header names;
 *   - no read past the input: it sits against an inaccessible page, as the output does.
 */
#include "fuzz.h"

/* The algorithms, each its OBJECT IDENTIFIER whole, and the octets of the hash RFC 5929 4.1 gives it. usual: the parameters it is written with, for which there
 * must be an answer; under any others the library may read the algorithm as malformed, and then there is none. */
enum usual { ABSENT = 1, NULLS = 2 };
static const struct algorithm {
    uint8_t oid[12];
    uint8_t length;
    uint8_t octets;
    uint8_t usual;
} algorithms[] = {
    { "\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x04", 11, 32, ABSENT | NULLS },     /* md5WithRSAEncryption */
    { "\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x05", 11, 32, ABSENT | NULLS },     /* sha1WithRSAEncryption */
    { "\x06\x07\x2a\x86\x48\xce\x3d\x04\x01", 9, 32, ABSENT | NULLS },              /* ecdsa-with-SHA1 */
    { "\x06\x07\x2a\x86\x48\xce\x38\x04\x03", 9, 32, ABSENT | NULLS },              /* id-dsa-with-sha1 */
    { "\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b", 11, 32, ABSENT | NULLS },     /* sha256WithRSAEncryption: RFC 4055 5 has both accepted */
    { "\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0c", 11, 48, ABSENT | NULLS },     /* sha384WithRSAEncryption */
    { "\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0d", 11, 64, ABSENT | NULLS },     /* sha512WithRSAEncryption */
    { "\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02", 10, 32, ABSENT },                 /* ecdsa-with-SHA256: RFC 5758 3.2 has them absent */
    { "\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x03", 10, 48, ABSENT },                 /* ecdsa-with-SHA384 */
    { "\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x04", 10, 64, ABSENT },                 /* ecdsa-with-SHA512 */
};

/* id-RSASSA-PSS, whose hash is in its parameters, and SHA-2's own identifiers up to the octet that tells them apart (1, 2, 3: SHA-256, -384, -512). */
static const uint8_t pss[11] = { 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a };
static const uint8_t sha2[10] = { 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02 };

/* contents: a DER element's contents, for lengths a certificate here can have: where they begin in p[0..n), their count in *length; NULL for none. */
static const uint8_t *contents(const uint8_t *p, size_t n, size_t *length)
{
    if (n < 2)
        return NULL;
    size_t head = 2, count = p[1];
    if (count >= 0x80) {
        const size_t more = count & 0x7f;
        if (more == 0 || more > 3 || n < 2 + more)
            return NULL;
        count = 0;
        for (size_t i = 0; i < more; i++)
            count = count << 8 | p[2 + i];
        head += more;
    }
    if (count > n - head)
        return NULL;
    *length = count;
    return p + head;
}

/* judge: the reading written here of an AlgorithmIdentifier a[0..n), one that stands in a certificate that reads: the octets of its end point, and in *must whether there has
 * to be one - or, not set, whether there may be none instead. */
static int judge(const uint8_t *a, size_t n, int *must)
{
    size_t length = 0;
    const uint8_t *c = contents(a, n, &length);
    *must = 0;
    if (c == NULL)
        return 0;
    for (size_t i = 0; i < sizeof algorithms / sizeof algorithms[0]; i++) {
        const struct algorithm *g = &algorithms[i];
        if (length < g->length || memcmp(c, g->oid, g->length) != 0)
            continue;
        const size_t rest = length - g->length;
        *must = (rest == 0 && (g->usual & ABSENT)) || (rest == 2 && c[g->length] == 5 && c[g->length + 1] == 0 && (g->usual & NULLS));
        return g->octets;
    }
    if (length < sizeof pss || memcmp(c, pss, sizeof pss) != 0)
        return 0;
    /* RSASSA-PSS: one hash where the parameters name two of SHA-2's, the message's and the mask's, and both are the same. */
    int hash = 0, named = 0;
    for (size_t i = sizeof pss; i + sizeof sha2 < length; i++)
        if (memcmp(c + i, sha2, sizeof sha2) == 0) {
            const int which = c[i + sizeof sha2];
            if (which < 1 || which > 3 || (named != 0 && which != hash))
                return 0;
            hash = which;
            named++;
        }
    return named == 2 ? 16 + 16 * hash : 0;
}

/* put: a DER element of tag around the octets that stand behind its room at to + 4, length of them: its head in the 4 octets before them (a length of three
 * octets' form, or the shorter ones DER wants, moved up against them). Returns where it begins, its octets in *whole. */
static uint8_t *put(uint8_t *to, uint8_t tag, size_t length, size_t *whole)
{
    uint8_t *p = to + 4;
    if (length < 0x80) {
        *--p = (uint8_t)length;
    } else if (length < 0x100) {
        *--p = (uint8_t)length;
        *--p = 0x81;
    } else {
        *--p = (uint8_t)length;
        *--p = (uint8_t)(length >> 8);
        *--p = 0x82;
    }
    *--p = tag;
    *whole = length + (size_t)(to + 4 - p);
    return p;
}

/* The certificate the algorithms go into (leftovers.c's, a test certificate self-signed with Ed25519), without its two: what its TBS holds before the first, what follows
 * in there, and the signature's BIT STRING. */
static const uint8_t before[27] = {
    0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x14, 0x4b, 0xd7, 0x09, 0x49, 0xd0, 0xc0, 0xda, 0x8f, 0x6a, 0xb7, 0x51, 0x2a, 0x28, 0x13, 0x87, 0x8a, 0x3e, 0x94, 0x3f, 0xe2,
};
static const uint8_t behind[197] = {
    0x30, 0x0f, 0x31, 0x0d, 0x30, 0x0b, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x04, 0x66, 0x75, 0x7a, 0x7a, 0x30, 0x20, 0x17, 0x0d, 0x32, 0x36, 0x31, 0x31, 0x32, 0x38,
    0x30, 0x34, 0x32, 0x35, 0x34, 0x31, 0x5a, 0x18, 0x0f, 0x32, 0x31, 0x32, 0x36, 0x31, 0x31, 0x30, 0x34, 0x30, 0x34, 0x32, 0x35, 0x34, 0x31, 0x5a, 0x30, 0x0f, 0x31,
    0x0d, 0x30, 0x0b, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x04, 0x66, 0x75, 0x7a, 0x7a, 0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00, 0x43,
    0xdf, 0x9b, 0xa0, 0x7b, 0xcb, 0xf6, 0xd3, 0x6f, 0x1f, 0x2d, 0x95, 0xe6, 0x84, 0xa4, 0xf1, 0x5e, 0x5a, 0x34, 0xa3, 0x60, 0xf8, 0x54, 0x64, 0x3a, 0xd4, 0xc9, 0x53,
    0x34, 0xcd, 0x2a, 0x19, 0xa3, 0x53, 0x30, 0x51, 0x30, 0x1d, 0x06, 0x03, 0x55, 0x1d, 0x0e, 0x04, 0x16, 0x04, 0x14, 0xb9, 0x3c, 0xa5, 0x04, 0x44, 0xe6, 0x1f, 0x04,
    0x43, 0x15, 0xba, 0x69, 0x64, 0xd7, 0xf6, 0xeb, 0xe9, 0xba, 0x58, 0x90, 0x30, 0x1f, 0x06, 0x03, 0x55, 0x1d, 0x23, 0x04, 0x18, 0x30, 0x16, 0x80, 0x14, 0xb9, 0x3c,
    0xa5, 0x04, 0x44, 0xe6, 0x1f, 0x04, 0x43, 0x15, 0xba, 0x69, 0x64, 0xd7, 0xf6, 0xeb, 0xe9, 0xba, 0x58, 0x90, 0x30, 0x0f, 0x06, 0x03, 0x55, 0x1d, 0x13, 0x01, 0x01,
    0xff, 0x04, 0x05, 0x30, 0x03, 0x01, 0x01, 0xff,
};

/* spliced: that certificate with a[0..n) for both of its AlgorithmIdentifiers, in room. Returns where it begins, its octets in *length. */
static uint8_t *spliced(const uint8_t *a, size_t n, uint8_t *room, size_t *length)
{
    uint8_t *tbs = room + 8, *at = tbs;                     /* (4 octets of head before the TBS's contents, 4 before the certificate's) */
    memcpy(at, before, sizeof before), at += sizeof before;
    memcpy(at, a, n), at += n;
    memcpy(at, behind, sizeof behind), at += sizeof behind;
    size_t whole;
    uint8_t *begins = put(tbs - 4, 0x30, (size_t)(at - tbs), &whole);
    memcpy(at, a, n), at += n;
    *at++ = 0x03, *at++ = 0x41, *at++ = 0x00;               /* a signature of 64 octets, whatever they are */
    memset(at, 0x5a, 64), at += 64;
    return put(begins - 4, 0x30, (size_t)(at - begins), length);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static uint8_t room[FUZZ_MAX];
    if (size < 1 || size > FUZZ_MAX)
        return 0;
    const uint8_t *given = data + 1;
    size_t length = size - 1;
    if (data[0] & 1) {
        if (length > (sizeof room - 512) / 2)
            return 0;
        given = spliced(given, length, room, &length);
    }
    const uint8_t *certificate = fuzz_place(given, length);
    httpasm_certificate c;
    const int reads = httpasm_certificate_read(&c, certificate, length) == 0;
    int must = 0;
    const int named = reads ? judge(c.signature_algorithm, c.signature_algorithm_length, &must) : 0;
    uint8_t *out = fuzz_out(64), hash[64], first[64];
    int answers[FUZZ_TIERS];
    for (size_t t = 0; t < FUZZ_TIERS; t++) {
        httpasm_cpu_limit(fuzz_caps[t]);
        memset(out, 0xA5, 64);
        answers[t] = httpasm_tls_server_end_point(certificate, length, out);
        FUZZ_CHECK(answers[t] == 0 || answers[t] == named, "%d octets, where RFC 5929 has %d", answers[t], named);
        FUZZ_CHECK(answers[t] != 0 || !must, "no octets, where RFC 5929 has %d", named);
        FUZZ_CHECK(answers[t] == answers[0], "tier %zu answers otherwise", t);
        if (answers[t] == 32)
            httpasm_sha256(certificate, length, hash);
        else if (answers[t] == 48)
            httpasm_sha384(certificate, length, hash);
        else if (answers[t] == 64)
            httpasm_sha512(certificate, length, hash);
        FUZZ_CHECK(memcmp(out, hash, (size_t)answers[t]) == 0, "another hash than the certificate's");
        for (int i = answers[t]; i < 64; i++)
            FUZZ_CHECK(out[i] == 0xA5, "octet %d written behind the %d", i, answers[t]);
        if (t == 0)
            memcpy(first, out, 64);
        FUZZ_CHECK(memcmp(out, first, 64) == 0, "tier %zu hashes otherwise", t);
    }
    httpasm_cpu_limit(HTTPASM_CPU_CAP_V4);
    return 0;
}
