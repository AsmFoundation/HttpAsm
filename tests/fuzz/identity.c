/*
 * identity.c - fuzzes asn1/identity.asm (M3 step 6e): RFC 9525's service identity over a
 * subjectAltName and a reference the input describes, and the IP literal parser under it.
 *
 * The input: [1 octet: the reference's length L][L octets: the reference][the rest: a
 * subjectAltName's GeneralNames contents]. The reference is placed against an inaccessible page
 * (fuzz_place), so a read past it is a crash; the names are handed over as an extensions struct
 * holding only them - read or not by httpasm_general_name_read, as the certificate's own reading
 * would have refused them (the functions must stay inside them either way).
 * (IdentityTests.WritesTheFuzzersSeeds writes the seeds.)
 *
 * For every input, at every CPU tier (fuzz.h), it requires:
 *   - every answer -1, 0 or 1 (httpasm_ip_parse: -1, 4 or 16), the same at every tier;
 *   - a DNS-ID's answer unchanged with the reference's ASCII letters turned to upper case, and
 *     with an absolute name's trailing "." added (when it has none and is a name);
 *   - a DNS-ID matched only by a presented dNSName that is the reference ignoring case and trailing
 *     dots, or a "*." wildcard whose rest is the reference's after its first label (a necessary
 *     condition, checked here independently);
 *   - an IP-ID matched exactly when an iPAddress entry holds its octets (computed here alone), for
 *     the reference parsed as an address;
 *   - httpasm_ip_parse agreeing with glibc's inet_pton on IPv6 and IPv4 alike (an answer and the
 *     same octets, or neither: glibc's inet_pton4 refuses a leading zero as RFC 3986's IPv4address
 *     does - measured, "01.2.3.4" and "::01.2.3.4" refused - where inet_aton would read octal), a
 *     leading zero refused here on its own too, and every IPv4 answer re-reading from inet_ntop's
 *     text to the same octets;
 *   - httpasm_identity_host's answer the IP-ID's for an address (bare or IPv6 in brackets), else the
 *     DNS-ID's.
 */
#include <arpa/inet.h>

#include "fuzz.h"

static uint8_t upper[256], absolute[257];

/* the extensions struct holding only a subjectAltName's names */
static httpasm_x509_extensions with_names(const uint8_t *names, size_t n)
{
    httpasm_x509_extensions x;
    memset(&x, 0, sizeof x);
    x.subject_alt_names = names;
    x.subject_alt_names_length = n;
    return x;
}

/* lower: an ASCII letter's lower case. */
static uint8_t lower(uint8_t c)
{
    return (c >= 'A' && c <= 'Z') ? (uint8_t)(c | 0x20) : c;
}

/* same: whether a[0..n) and b[0..n) are the same ignoring ASCII case. */
static int same(const uint8_t *a, const uint8_t *b, size_t n)
{
    for (size_t i = 0; i < n; i++)
        if (lower(a[i]) != lower(b[i]))
            return 0;
    return 1;
}

/* could_match: whether some dNSName of names could match the reference by RFC 9525's rule, trailing
 * dots left out (a necessary condition for an answer of 1: equal ignoring case, or "*.Y" with Y the
 * reference after its first label). */
static int could_match(const uint8_t *names, size_t n, const uint8_t *ref, size_t r)
{
    if (r > 1 && ref[r - 1] == '.')
        r--;
    while (n > 0) {
        httpasm_general_name gn;
        int64_t used = httpasm_general_name_read(&gn, names, n, 0);
        if (used <= 0)
            return 0;
        names += used;
        n -= (size_t)used;
        if (gn.kind != HTTPASM_GN_DNS)
            continue;
        size_t p = gn.value_length;
        if (p > 1 && gn.value[p - 1] == '.')
            p--;
        if (p == r && same(gn.value, ref, r))
            return 1;
        if (p > 2 && gn.value[0] == '*' && gn.value[1] == '.') {
            size_t k = 0;
            while (k < r && ref[k] != '.')
                k++;
            if (k < r && r - k - 1 == p - 2 && same(gn.value + 2, ref + k + 1, p - 2))
                return 1;
        }
    }
    return 0;
}

/* holds_address: whether an iPAddress entry of names holds address[0..length) - the IP-ID's answer
 * computed alone (-1 when the names do not read). */
static int holds_address(const uint8_t *names, size_t n, const uint8_t *address, size_t length)
{
    while (n > 0) {
        httpasm_general_name gn;
        int64_t used = httpasm_general_name_read(&gn, names, n, 0);
        if (used <= 0)
            return -1;
        names += used;
        n -= (size_t)used;
        if (gn.kind == HTTPASM_GN_IP && gn.value_length == length && memcmp(gn.value, address, length) == 0)
            return 1;
    }
    return 0;
}

/* names_read: whether every GeneralName of names reads (what httpasm_certificate_extensions would
 * have checked). */
static int names_read(const uint8_t *names, size_t n)
{
    while (n > 0) {
        httpasm_general_name gn;
        int64_t used = httpasm_general_name_read(&gn, names, n, 0);
        if (used <= 0)
            return 0;
        names += used;
        n -= (size_t)used;
    }
    return 1;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t n)
{
    if (n < 1 || n > FUZZ_MAX)
        return 0;
    size_t r = data[0];
    if (r > n - 1)
        return 0;
    const uint8_t *names = data + 1 + r;
    size_t names_n = n - 1 - r;
    const uint8_t *ref = fuzz_place(data + 1, r);       /* against the guard page */
    httpasm_x509_extensions x = with_names(names, names_n);
    int valid_names = names_read(names, names_n);
    int answers[FUZZ_TIERS][4];

    for (size_t tier = 0; tier < FUZZ_TIERS; tier++) {
        httpasm_cpu_limit(fuzz_caps[tier]);
        uint8_t address[16];
        int dns = httpasm_identity_dns(&x, ref, r);
        int host = httpasm_identity_host(&x, ref, r);
        int parsed = httpasm_ip_parse(address, ref, r);
        int ip = parsed > 0 ? httpasm_identity_ip(&x, address, (size_t)parsed) : -2;
        FUZZ_CHECK(dns >= -1 && dns <= 1 && host >= -1 && host <= 1, "dns %d host %d", dns, host);
        FUZZ_CHECK(parsed == -1 || parsed == 4 || parsed == 16, "parse %d", parsed);
        answers[tier][0] = dns;
        answers[tier][1] = host;
        answers[tier][2] = parsed;
        answers[tier][3] = ip;
        if (tier > 0)
            FUZZ_CHECK(memcmp(answers[tier], answers[0], sizeof answers[0]) == 0, "tier %zu: %d/%d/%d/%d, v1: %d/%d/%d/%d", tier,
                       dns, host, parsed, ip, answers[0][0], answers[0][1], answers[0][2], answers[0][3]);
    }
    httpasm_cpu_limit(HTTPASM_CPU_ALL);
    int dns = answers[0][0], host = answers[0][1], parsed = answers[0][2], ip = answers[0][3];

    /* case and an absolute name's dot change nothing */
    for (size_t i = 0; i < r; i++)
        upper[i] = (ref[i] >= 'a' && ref[i] <= 'z') ? (uint8_t)(ref[i] & ~0x20) : ref[i];
    FUZZ_CHECK(httpasm_identity_dns(&x, upper, r) == dns, "upper case answers otherwise");
    if (r > 0 && r < 256 && ref[r - 1] != '.' && dns >= 0) {
        memcpy(absolute, ref, r);
        absolute[r] = '.';
        FUZZ_CHECK(httpasm_identity_dns(&x, absolute, r + 1) == dns, "the absolute name answers otherwise");
    }
    /* a match only where the rule allows one */
    if (dns == 1)
        FUZZ_CHECK(could_match(names, names_n, ref, r), "a match no dNSName allows");

    /* the address parser against inet_pton and itself */
    char text[64];
    uint8_t mine[16], theirs[16];
    int mine_n = httpasm_ip_parse(mine, ref, r);
    if (r < sizeof text) {
        memcpy(text, ref, r);
        text[r] = 0;
        int has_nul = memchr(ref, 0, r) != NULL;
        if (!has_nul && memchr(ref, ':', r) != NULL) {
            int ok = inet_pton(AF_INET6, text, theirs) == 1;
            FUZZ_CHECK(ok == (mine_n == 16) && (!ok || memcmp(mine, theirs, 16) == 0), "IPv6 \"%s\": ours %d, inet_pton %d", text,
                       mine_n, ok);
        } else if (!has_nul) {
            /* a decimal octet starting with '0' and followed by a digit: RFC 3986 refuses it (no
             * octal reading), checked apart from inet_pton so a libc that took it would not hide it */
            int leading_zero = 0;
            for (size_t i = 0; i + 1 < r; i++)
                if (ref[i] == '0' && (i == 0 || ref[i - 1] == '.') && ref[i + 1] >= '0' && ref[i + 1] <= '9')
                    leading_zero = 1;
            int ok = inet_pton(AF_INET, text, theirs) == 1;
            FUZZ_CHECK(ok == (mine_n == 4) && (!ok || memcmp(mine, theirs, 4) == 0), "IPv4 \"%s\": ours %d, inet_pton %d", text,
                       mine_n, ok);
            if (leading_zero)
                FUZZ_CHECK(mine_n == -1, "IPv4 \"%s\" with a leading zero taken", text);
        }
    }
    if (mine_n == 4) {
        char again[INET_ADDRSTRLEN];
        uint8_t round[16];
        FUZZ_CHECK(inet_ntop(AF_INET, mine, again, sizeof again) != NULL, "inet_ntop");
        FUZZ_CHECK(httpasm_ip_parse(round, (const uint8_t *)again, strlen(again)) == 4 && memcmp(round, mine, 4) == 0,
                   "\"%s\" does not read again", again);
    }

    /* an IP-ID exactly where an entry holds the address; the host's choice */
    if (valid_names && parsed > 0) {
        FUZZ_CHECK(ip == holds_address(names, names_n, mine, (size_t)parsed), "the IP-ID answers %d", ip);
        FUZZ_CHECK(host == ip, "the host %d, its IP-ID %d", host, ip);
    } else if (r > 0 && ref[0] == '[') {
        int inside = r > 2 && ref[r - 1] == ']' ? httpasm_ip_parse(mine, ref + 1, r - 2) : -1;
        if (inside == 16 && valid_names)
            FUZZ_CHECK(host == holds_address(names, names_n, mine, 16), "the bracketed host answers %d", host);
        else if (inside != 16)
            FUZZ_CHECK(host == -1, "a bracketed host of no IPv6 address answers %d", host);
    } else if (parsed < 0) {
        FUZZ_CHECK(host == dns, "the host %d, its DNS-ID %d", host, dns);
    }
    return 0;
}
