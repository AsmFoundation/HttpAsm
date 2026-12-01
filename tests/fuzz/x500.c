/*
 * x500.c - fuzzes asn1/x500.asm (M3 step 4a): httpasm_x500_prepare, RFC 4518's preparation of one
 * attribute value, and httpasm_name_equal and httpasm_name_canonical, RFC 5280 7.1's comparison of
 * Names and their canonical form.
 *
 * The input is a value's octets (prepared in each of the six string types) and two pairs of
 * Names: its first element (by its DER length octets; at an offset its hash picks when they do not
 * fit) against the rest, so a seed of two names concatenated is a pair; and the whole input against
 * a copy of it with every ASCII letter's case flipped. For every input, at every CPU tier (fuzz.h),
 * it requires:
 *   - prepare's answer -1, -2 or a length of at least two octets; its output well-formed UTF-8 of
 *     at least two octets, a SPACE first and last; its body (less that first and last SPACE)
 *     prepared as a UTF8String, the same octets again - the property httpasm_name_canonical rests
 *     on (B.2 is closed under NFKC, and the body's spaces are in their final form). The whole
 *     output is not stable so: RFC 4518's steps are not idempotent, as this fuzzer's first finding
 *     showed (U+0301 "u" prepares to " " U+0301 "u ", whose SPACE before a mark is a character
 *     the second time). Into one octet less than its length, -2 with nothing written past it
 *     (the output ends at an inaccessible page);
 *   - httpasm_name_equal symmetric; a name against itself 1 when it is a Name, -1 otherwise; -1
 *     for a pair exactly when either is not a Name;
 *   - httpasm_name_canonical -1 exactly for what is not a Name; otherwise its form, or -2 (a
 *     bound); the form a Name equal to the original, its own form again (idempotent), refused
 *     one octet short with nothing written past the room; and two names equal exactly when their
 *     forms are the same octets;
 *   - the same answers at every tier, and no read past either name: each sits against its own
 *     inaccessible page.
 */
#include "fuzz.h"

enum { ROOM = 1 << 18 };

/* place_b: as fuzz_place, a second guarded area, for a second input alive at the same time. */
static uint8_t *place_b(const uint8_t *data, size_t n)
{
    static uint8_t *end;
    if (end == NULL) {
        size_t pages = FUZZ_MAX / FUZZ_PAGE + 1;
        uint8_t *map = mmap(NULL, (pages + 1) * FUZZ_PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (map == MAP_FAILED || mprotect(map + pages * FUZZ_PAGE, FUZZ_PAGE, PROT_NONE) != 0)
            abort();
        end = map + pages * FUZZ_PAGE;
    }
    uint8_t *p = end - n;
    if (n != 0)
        memcpy(p, data, n);
    return p;
}

/* utf8_ok: whether s[0..n) is well-formed UTF-8 (the fewest octets, no surrogates, at most U+10FFFF). */
static int utf8_ok(const uint8_t *s, size_t n)
{
    size_t i = 0;
    while (i < n) {
        uint32_t c = s[i];
        size_t k = c < 0x80 ? 0 : c >= 0xC2 && c < 0xE0 ? 1 : c >= 0xE0 && c < 0xF0 ? 2 : c >= 0xF0 && c < 0xF5 ? 3 : 9;
        if (k == 9 || n - i <= k)
            return k == 0;
        uint32_t cp = k == 0 ? c : c & (0x3F >> k);
        for (size_t j = 1; j <= k; j++) {
            if ((s[i + j] & 0xC0) != 0x80)
                return 0;
            cp = cp << 6 | (s[i + j] & 0x3F);
        }
        if ((k == 2 && (cp < 0x800 || (cp >= 0xD800 && cp < 0xE000))) || (k == 3 && (cp < 0x10000 || cp > 0x10FFFF)))
            return 0;
        i += k + 1;
    }
    return 1;
}

static uint8_t prepared[ROOM], again[ROOM], form_a[ROOM], form_b[ROOM], form_twice[ROOM];
static int64_t tier_prepare[FUZZ_TIERS][6], tier_equal[FUZZ_TIERS][2], tier_canonical[FUZZ_TIERS][2];

/* check_prepare: one value in one string type; returns the answer. */
static int64_t check_prepare(uint32_t type, const uint8_t *value, size_t n)
{
    int64_t r = httpasm_x500_prepare(prepared, ROOM, type, value, n);
    FUZZ_CHECK(r == -1 || r == -2 || r >= 2, "type %u: answer %lld", type, (long long)r);
    if (r < 0)
        return r;
    FUZZ_CHECK(prepared[0] == ' ' && prepared[r - 1] == ' ', "type %u: not SPACE-bounded", type);
    FUZZ_CHECK(utf8_ok(prepared, (size_t)r), "type %u: the output is not UTF-8", type);
    int64_t twice = httpasm_x500_prepare(again, ROOM, HTTPASM_ASN1_UTF8_STRING, prepared + 1, (size_t)r - 2);
    FUZZ_CHECK(twice == r && memcmp(again, prepared, (size_t)r) == 0, "type %u: the body prepares otherwise (%lld then %lld)", type, (long long)r, (long long)twice);
    uint8_t *tight = fuzz_out((size_t)r - 1);
    FUZZ_CHECK(httpasm_x500_prepare(tight, (size_t)r - 1, type, value, n) == -2, "type %u: one octet short not refused", type);
    return r;
}

/* canonical: httpasm_name_canonical of name into out (ROOM), with its checks; returns the answer. */
static int64_t canonical(const uint8_t *name, size_t n, uint8_t *out)
{
    int64_t r = httpasm_name_canonical(out, ROOM, name, n);
    int self = httpasm_name_equal(name, n, name, n);
    FUZZ_CHECK((r == -1) == (self == -1), "canonical %lld but the name against itself %d", (long long)r, self);
    FUZZ_CHECK(self == -1 || self == 1, "a name against itself: %d", self);
    FUZZ_CHECK(r == -1 || r == -2 || r > 0, "canonical answer %lld", (long long)r);
    if (r <= 0)
        return r;
    FUZZ_CHECK(httpasm_name_equal(name, n, out, (size_t)r) == 1, "the canonical form is not the same name");
    int64_t twice = httpasm_name_canonical(form_twice, ROOM, out, (size_t)r);
    FUZZ_CHECK(twice == r && memcmp(form_twice, out, (size_t)r) == 0, "the canonical form is not its own form");
    uint8_t *tight = fuzz_out((size_t)r - 1);
    FUZZ_CHECK(httpasm_name_canonical(tight, (size_t)r - 1, name, n) == -2, "one octet short not refused");
    return r;
}

/* pair: two names, placed apart; returns httpasm_name_equal's answer after the pair's checks. */
static int pair(const uint8_t *a0, size_t na, const uint8_t *b0, size_t nb, int64_t *canonical_answers)
{
    const uint8_t *a = fuzz_place(a0, na), *b = place_b(b0, nb);
    int ab = httpasm_name_equal(a, na, b, nb), ba = httpasm_name_equal(b, nb, a, na);
    FUZZ_CHECK(ab == ba, "not symmetric: %d and %d", ab, ba);
    int64_t ca = canonical(a, na, form_a), cb = canonical(b, nb, form_b);
    FUZZ_CHECK((ab == -1) == (ca == -1 || cb == -1), "equal %d with canonical answers %lld, %lld", ab, (long long)ca, (long long)cb);
    if (ca > 0 && cb > 0)
        FUZZ_CHECK((ab == 1) == (ca == cb && memcmp(form_a, form_b, (size_t)ca) == 0), "equal %d but the canonical forms say otherwise", ab);
    canonical_answers[0] = ca;
    canonical_answers[1] = cb;
    return ab;
}

/* first_element: the length of the DER element data starts with, read from its identifier (a low
 * tag number) and length octets (short form, or 0x81-0x84 and that many), or 0 when they are not
 * there or it would not fit in size. */
static size_t first_element(const uint8_t *data, size_t size)
{
    if (size < 2 || (data[0] & 0x1F) == 0x1F)
        return 0;
    size_t length = data[1], header = 2;
    if (length & 0x80) {
        size_t k = length & 0x7F;
        if (k == 0 || k > 4 || size < 2 + k)
            return 0;
        length = 0;
        for (size_t i = 0; i < k; i++)
            length = length << 8 | data[2 + i];
        header += k;
    }
    return length <= size - header ? header + length : 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static uint8_t flipped[FUZZ_MAX];
    static const uint32_t types[6] = { HTTPASM_ASN1_UTF8_STRING, HTTPASM_ASN1_PRINTABLE_STRING, HTTPASM_ASN1_T61_STRING,
                                       HTTPASM_ASN1_IA5_STRING, HTTPASM_ASN1_UNIVERSAL_STRING, HTTPASM_ASN1_BMP_STRING };
    if (size > FUZZ_MAX)
        return 0;
    size_t cut = first_element(data, size);
    if (cut == 0 && size != 0)
        cut = (size_t)(fuzz_hash(data, size) % (size + 1));
    for (size_t i = 0; i < size; i++) {
        uint8_t c = data[i];
        flipped[i] = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ? c ^ 0x20 : c;
    }
    for (size_t t = 0; t < FUZZ_TIERS; t++) {
        httpasm_cpu_limit(fuzz_caps[t]);
        for (size_t k = 0; k < 6; k++)
            tier_prepare[t][k] = check_prepare(types[k], fuzz_place(data, size), size);
        int64_t answers[2];
        tier_equal[t][0] = pair(data, cut, data + cut, size - cut, answers);
        tier_canonical[t][0] = answers[0];
        tier_canonical[t][1] = answers[1];
        tier_equal[t][1] = pair(data, size, flipped, size, answers);
    }
    for (size_t t = 1; t < FUZZ_TIERS; t++) {
        FUZZ_CHECK(memcmp(tier_prepare[t], tier_prepare[0], sizeof tier_prepare[0]) == 0, "tier %zu prepares otherwise", t);
        FUZZ_CHECK(memcmp(tier_equal[t], tier_equal[0], sizeof tier_equal[0]) == 0, "tier %zu compares otherwise", t);
        FUZZ_CHECK(memcmp(tier_canonical[t], tier_canonical[0], sizeof tier_canonical[0]) == 0, "tier %zu canonicalizes otherwise", t);
    }
    httpasm_cpu_limit(HTTPASM_CPU_CAP_V4);
    return 0;
}
