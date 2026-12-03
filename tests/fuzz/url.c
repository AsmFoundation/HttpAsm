/*
 * url.c - fuzzes semantics/url.asm (M3 step 7d): httpasm_url_read on the input, against a reference written here from
 * RFC 3986's grammar and the reader's documented rules (httpasm.h): a scheme, or -1; another scheme, -2; "//"; an
 * authority that is not empty, without userinfo; host [ ":" port ] with a host - an IP-literal (glibc's inet_pton for
 * IPv6address, the IPvFuture ABNF here), or reg-name octets and whole pct-encodings - and a port of 1 to 65535, or
 * empty, or none (80); the path, query and fragment octets by their ABNF, one "#" at most; then -2 for an IP-literal or
 * a pct-encoded host, else 0 with the host, the port, the target (the fragment out), HTTPASM_URL_SLASH for an empty
 * path and HTTPASM_URL_IPV4 with the address for a strict dotted quad. For every input, at every CPU tier (fuzz.h), it
 * requires:
 *   - the reader's answer the reference's, and on 0 every field the reference's (the pointers into the input);
 *   - on -1 and -2 the struct all zeros;
 *   - the same answer and struct at every tier;
 *   - no read past the input: it sits against an inaccessible page.
 * The input is the URI itself; its octets above 0x7F and its controls are the grammar's to refuse.
 */
#include "fuzz.h"

#include <arpa/inet.h>

static int alpha(uint8_t c) { return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'); }
static int digit(uint8_t c) { return c >= '0' && c <= '9'; }
static int hexdig(uint8_t c) { return digit(c) || (c >= 'A' && c <= 'F') || (c >= 'a' && c <= 'f'); }
static int unreserved(uint8_t c) { return alpha(c) || digit(c) || c == '-' || c == '.' || c == '_' || c == '~'; }
static int sub_delim(uint8_t c) { return c != 0 && strchr("!$&'()*+,;=", c) != NULL; }

/* ipv4: whether [p, p + n) is an IPv4address (RFC 3986 3.2.2: four dec-octets, none with a leading zero); its value,
 * network order (the first octet the lowest), in *address. */
static int ipv4(const uint8_t *p, size_t n, uint32_t *address)
{
    size_t i = 0;
    uint32_t a = 0;
    for (int octet = 0; octet < 4; octet++) {
        if (octet > 0) {
            if (i >= n || p[i] != '.')
                return 0;
            i++;
        }
        size_t start = i;
        unsigned v = 0;
        while (i < n && digit(p[i]) && i - start < 3)
            v = v * 10 + (unsigned)(p[i++] - '0');
        if (i == start || v > 255 || (i - start > 1 && p[start] == '0'))
            return 0;
        a |= v << (8 * octet);
    }
    if (i != n)
        return 0;
    *address = a;
    return 1;
}

/* literal: whether [p, p + n) - an IP-literal's content, between "[" and "]" - is an IPv6address (inet_pton, which
 * holds RFC 4291's text forms to RFC 3986's grammar: 1-4 HEXDIG pieces, one "::", a dotted tail without leading zeros,
 * no zone) or an IPvFuture ("v" 1*HEXDIG "." 1*( unreserved / sub-delims / ":" ), "v" either case). */
static int literal(const uint8_t *p, size_t n)
{
    if (n > 0 && (p[0] == 'v' || p[0] == 'V')) {
        size_t i = 1;
        while (i < n && hexdig(p[i]))
            i++;
        if (i == 1 || i >= n || p[i] != '.')
            return 0;
        i++;
        if (i >= n)
            return 0;
        for (; i < n; i++)
            if (!unreserved(p[i]) && !sub_delim(p[i]) && p[i] != ':')
                return 0;
        return 1;
    }
    char text[64];
    uint8_t binary[16];
    if (n == 0 || n >= sizeof text)
        return 0;
    for (size_t i = 0; i < n; i++)
        if (!hexdig(p[i]) && p[i] != ':' && p[i] != '.')
            return 0;
    memcpy(text, p, n);
    text[n] = 0;
    return inet_pton(AF_INET6, text, binary) == 1;
}

/* reference: what httpasm_url_read must answer for [u, u + n), from the grammar alone; on 0 the struct it must
 * write in *r. */
static int reference(const uint8_t *u, size_t n, httpasm_url *r)
{
    memset(r, 0, sizeof *r);
    if (n == 0 || !alpha(u[0]))
        return -1;
    size_t i = 1;
    while (i < n && (alpha(u[i]) || digit(u[i]) || u[i] == '+' || u[i] == '-' || u[i] == '.'))
        i++;
    if (i >= n || u[i] != ':')
        return -1;
    if (i != 4 || (u[0] | 0x20) != 'h' || (u[1] | 0x20) != 't' || (u[2] | 0x20) != 't' || (u[3] | 0x20) != 'p')
        return -2;
    i++;
    if (n - i < 2 || u[i] != '/' || u[i + 1] != '/')
        return -1;
    i += 2;
    size_t a = i;
    while (i < n && u[i] != '/' && u[i] != '?' && u[i] != '#')
        i++;
    size_t ae = i;
    if (ae == a)
        return -1;
    int unreachable = 0;
    size_t he;
    if (u[a] == '[') {
        size_t j = a + 1;
        while (j < ae && u[j] != ']')
            j++;
        if (j >= ae || !literal(u + a + 1, j - a - 1))
            return -1;
        he = j + 1;
        unreachable = 1;
    } else {
        size_t j = a;
        while (j < ae && u[j] != ':') {
            if (u[j] == '%') {
                if (j + 2 >= ae || !hexdig(u[j + 1]) || !hexdig(u[j + 2]))
                    return -1;
                unreachable = 1;
                j += 3;
                continue;
            }
            if (!unreserved(u[j]) && !sub_delim(u[j]))
                return -1;
            j++;
        }
        he = j;
    }
    unsigned port = 80;
    if (he < ae) {
        if (u[he] != ':')
            return -1;
        if (he + 1 < ae) {
            unsigned long v = 0;
            for (size_t j = he + 1; j < ae; j++) {
                if (!digit(u[j]))
                    return -1;
                v = v * 10 + (unsigned long)(u[j] - '0');
                if (v > 65535)
                    v = 65536;                      /* saturated: past the range, however many digits */
            }
            if (v == 0 || v > 65535)
                return -1;
            port = (unsigned)v;
        }
    }
    if (he == a)
        return -1;
    size_t te = n;
    int fragment = 0;
    for (size_t j = ae; j < n; j++) {
        uint8_t c = u[j];
        if (c == '#') {
            if (fragment)
                return -1;
            fragment = 1;
            te = j;
            continue;
        }
        if (c == '%') {
            if (j + 2 >= n || !hexdig(u[j + 1]) || !hexdig(u[j + 2]))
                return -1;
            j += 2;
            continue;
        }
        if (!unreserved(c) && !sub_delim(c) && c != ':' && c != '@' && c != '/' && c != '?')
            return -1;
    }
    if (unreachable)
        return -2;
    r->host = u + a;
    r->host_length = (uint32_t)(he - a);
    r->target = u + ae;
    r->target_length = (uint32_t)(te - ae);
    r->port = (uint16_t)port;
    if (te == ae || u[ae] != '/')
        r->flags |= HTTPASM_URL_SLASH;
    uint32_t address;
    if (ipv4(u + a, he - a, &address)) {
        r->flags |= HTTPASM_URL_IPV4;
        r->address = address;
    }
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static httpasm_url urls[FUZZ_TIERS];
    static int answers[FUZZ_TIERS];
    static const uint8_t zeros[sizeof(httpasm_url)];
    if (size > FUZZ_MAX)
        return 0;
    uint8_t *in = fuzz_place(data, size);
    httpasm_url expected;
    int want = reference(in, size, &expected);
    for (size_t t = 0; t < FUZZ_TIERS; t++) {
        httpasm_cpu_limit(fuzz_caps[t]);
        memset(&urls[t], 0xA5, sizeof urls[t]);
        answers[t] = httpasm_url_read(&urls[t], in, size);
    }
    httpasm_cpu_limit(HTTPASM_CPU_CAP_V4);
    FUZZ_CHECK(answers[0] == want, "answered %d, the grammar says %d", answers[0], want);
    if (want == 0) {
        httpasm_url *u = &urls[0];
        FUZZ_CHECK(u->host == expected.host && u->host_length == expected.host_length, "host at %td+%u, the grammar's %td+%u",
                   u->host - in, u->host_length, expected.host - in, expected.host_length);
        FUZZ_CHECK(u->target == expected.target && u->target_length == expected.target_length,
                   "target at %td+%u, the grammar's %td+%u", u->target - in, u->target_length, expected.target - in,
                   expected.target_length);
        FUZZ_CHECK(u->port == expected.port, "port %u, the grammar's %u", u->port, expected.port);
        FUZZ_CHECK(u->flags == expected.flags, "flags %x, the grammar's %x", u->flags, expected.flags);
        FUZZ_CHECK(u->address == expected.address, "address %08x, the grammar's %08x", u->address, expected.address);
    } else {
        FUZZ_CHECK(memcmp(&urls[0], zeros, sizeof zeros) == 0, "the struct is not all zeros after %d", want);
    }
    for (size_t t = 1; t < FUZZ_TIERS; t++)
        FUZZ_CHECK(answers[t] == answers[0] && memcmp(&urls[t], &urls[0], sizeof urls[0]) == 0, "tier %zu reads otherwise", t);
    return 0;
}
