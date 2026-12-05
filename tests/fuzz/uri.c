/*
 * uri.c - fuzzes asn1/uri.asm (M3 step 10a): httpasm_uri_equal, RFC 5280 7.4's comparison of two URIs once
 * prepared (case, percent-encoding, dot segments, the default ports of http, https, ftp and ldap).
 *
 * The input: three URIs - [1 octet: a's length A][A octets: a][1 octet: b's length B][B octets: b][the rest: c],
 * a length past what is left cut to it. a sits against an inaccessible page (fuzz_place) and b against another of
 * its own (place_second), so a read past either is a crash; c is copied over b's place in turn, and a's copies over
 * it, so every comparison has both URIs at guard pages. (UriTests.WritesTheFuzzersSeeds writes the seeds.)
 *
 * For every input it requires:
 *   - every answer 0 or 1;
 *   - each URI equal to itself at another address (a copy), and equal to every URI with the same octets;
 *   - the relation symmetric over the three pairs, and transitive (a = b and b = c make a = c, and so for each
 *     order) - a normalization that is not an equivalence would break one of them;
 *   - what 7.4 erases kept erased: a URI with an RFC 3986 scheme equal to itself with the scheme's letters in the
 *     other case, and with an unreserved character after its first '?' percent-encoded (that is in its query or its
 *     fragment, compared percent-normalized; a character inside a "%XX" already there left alone) - in either
 *     hex case.
 * The exact answers - which URIs 7.4 makes the same - are UriTests' (80 written pairs and 40,000 random ones
 * against a model of RFC 3986's own algorithms); this fuzzer holds the function's shape, its bounds and its
 * consistency on inputs no generator thought of.
 */
#include "fuzz.h"

/* The most octets one URI may have here: a page. */
enum { URI_MAX = FUZZ_PAGE };

/* place_second: as fuzz_place, in a mapping of its own - a second URI at its own inaccessible page.
 *   data, n  the URI; n <= URI_MAX. Aborts if the pages cannot be mapped (no fuzzing then). */
static uint8_t *place_second(const uint8_t *data, size_t n)
{
    static uint8_t *end;
    if (end == NULL) {
        uint8_t *map = mmap(NULL, 2 * FUZZ_PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (map == MAP_FAILED || mprotect(map + FUZZ_PAGE, FUZZ_PAGE, PROT_NONE) != 0)
            abort();
        end = map + FUZZ_PAGE;
    }
    uint8_t *p = end - n;
    if (n != 0)
        memcpy(p, data, n);
    return p;
}

/* equal: httpasm_uri_equal over x at a's guard and y at the second, its answer checked to be 0 or 1.
 *   x, xn  one URI; y, yn  the other (each URI_MAX octets at most). Returns the answer. */
static int equal(const uint8_t *x, size_t xn, const uint8_t *y, size_t yn)
{
    uint8_t *px = fuzz_place(x, xn);
    uint8_t *py = place_second(y, yn);
    int answer = httpasm_uri_equal(px, xn, py, yn);
    FUZZ_CHECK(answer == 0 || answer == 1, "httpasm_uri_equal answered %d", answer);
    return answer;
}

/* scheme_end: where a URI's RFC 3986 scheme ends (its ':'), or 0 when it has none: a letter first, then letters,
 * digits, '+', '-' or '.', up to the first ':'. */
static size_t scheme_end(const uint8_t *u, size_t n)
{
    if (n == 0 || !((u[0] | 0x20) >= 'a' && (u[0] | 0x20) <= 'z'))
        return 0;
    for (size_t i = 1; i < n; i++) {
        uint8_t c = u[i];
        if (c == ':')
            return i;
        int letter = (c | 0x20) >= 'a' && (c | 0x20) <= 'z';
        if (!letter && !(c >= '0' && c <= '9') && c != '+' && c != '-' && c != '.')
            return 0;
    }
    return 0;
}

/* unreserved: RFC 3986 2.3's unreserved characters. */
static int unreserved(uint8_t c)
{
    return ((c | 0x20) >= 'a' && (c | 0x20) <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_' || c == '~';
}

/* erased: the two changes 7.4 erases, each applied to a copy of u that must stay equal to u.
 *   u, n  a URI with a scheme; hash  the input's hash, which picks the character to encode and the hex case. */
static void erased(const uint8_t *u, size_t n, uint64_t hash)
{
    static uint8_t changed[URI_MAX + 2];
    size_t colon = scheme_end(u, n);
    if (colon == 0)
        return;
    /* the scheme's letters in the other case */
    memcpy(changed, u, n);
    for (size_t i = 0; i < colon; i++)
        if ((changed[i] | 0x20) >= 'a' && (changed[i] | 0x20) <= 'z')
            changed[i] ^= 0x20;
    FUZZ_CHECK(equal(u, n, changed, n) == 1, "the scheme's case changed made another URI");
    /* an unreserved character after the first '?' percent-encoded - not one a "%XX" already holds */
    const uint8_t *question = memchr(u + colon, '?', n - colon);
    if (question == NULL || n + 2 > URI_MAX)
        return;
    size_t from = (size_t)(question - u) + 1;
    if (from >= n)
        return;
    size_t at = from + (size_t)(hash % (n - from));
    if (!unreserved(u[at]) || (at >= 1 && u[at - 1] == '%') || (at >= 2 && u[at - 2] == '%'))
        return;
    static const char upper[] = "0123456789ABCDEF", lower[] = "0123456789abcdef";
    const char *hex = (hash >> 32) & 1 ? lower : upper;
    memcpy(changed, u, at);
    changed[at] = '%';
    changed[at + 1] = (uint8_t)hex[u[at] >> 4];
    changed[at + 2] = (uint8_t)hex[u[at] & 15];
    memcpy(changed + at + 3, u + at + 1, n - at - 1);
    FUZZ_CHECK(equal(u, n, changed, n + 2) == 1, "the character at %zu percent-encoded made another URI", at);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size > FUZZ_MAX)
        return 0;
    /* the three URIs */
    const uint8_t *u[3];
    size_t n[3];
    size_t at = 0;
    for (int i = 0; i < 2; i++) {
        size_t length = at < size ? data[at++] : 0;
        if (length > size - at)
            length = size - at;
        u[i] = data + at;
        n[i] = length;
        at += length;
    }
    u[2] = data + at;
    n[2] = size - at;
    if (n[2] > URI_MAX)
        n[2] = URI_MAX;
    int same[3][3];
    for (int i = 0; i < 3; i++)
        for (int j = 0; j < 3; j++)
            same[i][j] = equal(u[i], n[i], u[j], n[j]);
    for (int i = 0; i < 3; i++) {
        FUZZ_CHECK(same[i][i] == 1, "URI %d is not itself", i);
        for (int j = 0; j < 3; j++) {
            FUZZ_CHECK(same[i][j] == same[j][i], "URIs %d and %d: %d one way, %d the other", i, j, same[i][j], same[j][i]);
            if (n[i] == n[j] && (n[i] == 0 || memcmp(u[i], u[j], n[i]) == 0))
                FUZZ_CHECK(same[i][j] == 1, "URIs %d and %d: the same octets, not the same URI", i, j);
            for (int k = 0; k < 3; k++)
                if (same[i][j] && same[j][k])
                    FUZZ_CHECK(same[i][k], "URIs %d = %d and %d = %d, but %d != %d", i, j, j, k, i, k);
        }
    }
    uint64_t hash = fuzz_hash(data, size);
    for (int i = 0; i < 3; i++)
        erased(u[i], n[i], hash);
    return 0;
}
