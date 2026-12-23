/*
 * alt_svc.c - fuzzes semantics/alt_svc.asm (M5's client, C4c): httpasm_alt_svc_next over the input as an Alt-Svc field
 * value, against a reference written here from RFC 7838 3's grammar and the reader's documented rules (httpasm.h): a list
 * whose empty members are passed over; "clear", whole and case-sensitive; protocol-id "=" quoted-string and its parameters;
 * a member that breaks this ends the walk (-1), one that is whole but names nothing a client could reach - or whose
 * lifetime cannot be read - is passed over; the protocol's escapes and the quoted-pairs undone; unknown parameters and any
 * "persist" but 1 ignored, "ma" a delta-seconds of 2^31 at most. For every input, at every CPU tier (fuzz.h), it requires:
 *   - each call's answer and offset the reference's, and for an alternative every field;
 *   - a malformed member answered so again, the end answered 0 again;
 *   - no read past the input: it sits against an inaccessible page.
 * The reference decodes into buffers as long as any input, and only then applies the reader's limits.
 */
#include "fuzz.h"

#include <arpa/inet.h>

static int alpha(uint8_t c) { return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'); }
static int digit(uint8_t c) { return c >= '0' && c <= '9'; }
static int hexdig(uint8_t c) { return digit(c) || (c >= 'A' && c <= 'F') || (c >= 'a' && c <= 'f'); }
static int hexval(uint8_t c) { return digit(c) ? c - '0' : (c | 0x20) - 'a' + 10; }
static int unreserved(uint8_t c) { return alpha(c) || digit(c) || c == '-' || c == '.' || c == '_' || c == '~'; }
static int sub_delim(uint8_t c) { return c != 0 && strchr("!$&'()*+,;=", c) != NULL; }
static int tchar(uint8_t c) { return alpha(c) || digit(c) || (c != 0 && strchr("!#$%&'*+-.^_`|~", c) != NULL); }
static int space(uint8_t c) { return c == ' ' || c == '\t'; }

/* literal: whether [p, p + n), an IP-literal's content, is an IPv6address (inet_pton) or an IPvFuture (RFC 3986 3.2.2). */
static int literal(const uint8_t *p, size_t n)
{
    if (n > 0 && (p[0] | 0x20) == 'v') {
        size_t i = 1;
        while (i < n && hexdig(p[i]))
            i++;
        if (i == 1 || i + 1 >= n || p[i] != '.')
            return 0;
        for (i++; i < n; i++)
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

/* host_whole: whether [p, p + n) is a uri-host, or nothing (the origin's own). */
static int host_whole(const uint8_t *p, size_t n)
{
    if (n > 0 && p[0] == '[')
        return p[n - 1] == ']' && literal(p + 1, n - 2);
    for (size_t i = 0; i < n; i++) {
        if (p[i] == '%') {
            if (i + 2 >= n || !hexdig(p[i + 1]) || !hexdig(p[i + 2]))
                return 0;
            i += 2;
        } else if (!unreserved(p[i]) && !sub_delim(p[i])) {
            return 0;
        }
    }
    return 1;
}

/* quoted: a quoted-string at v[*at..n), its opening DQUOTE there: decoded into out, its length there in *length, *at past it.
 * Returns 0 when it is none. */
static int quoted(const uint8_t *v, size_t n, size_t *at, uint8_t *out, size_t *length)
{
    size_t i = *at + 1, o = 0;
    for (;;) {
        if (i >= n)
            return 0;
        uint8_t c = v[i++];
        if (c == '"')
            break;
        if (c == '\\') {
            if (i >= n)
                return 0;
            c = v[i++];
        }
        if (c != '\t' && (c < 0x20 || c == 0x7F))
            return 0;
        out[o++] = c;
    }
    *at = i;
    *length = o;
    return 1;
}

/* token: past the tchars at v[at..n). */
static size_t token(const uint8_t *v, size_t n, size_t at)
{
    while (at < n && tchar(v[at]))
        at++;
    return at;
}

/* named: whether v[at..at + n) is the lower-case word, whatever its letters' case. */
static int named(const uint8_t *v, size_t n, const char *word)
{
    if (n != strlen(word))
        return 0;
    for (size_t i = 0; i < n; i++)
        if ((alpha(v[i]) ? v[i] | 0x20 : v[i]) != word[i])
            return 0;
    return 1;
}

/* member: one list member at v[*at..n), which starts with neither whitespace nor a comma. Returns 1 (an alternative, in *r),
 * 2 ("clear"), 3 (whole, of no use), -1 (malformed); *at past it but for -1. */
static int member(const uint8_t *v, size_t n, size_t *at, httpasm_alt_svc *r)
{
    static uint8_t text[FUZZ_MAX + 1], protocol[FUZZ_MAX + 1];
    size_t i = token(v, n, *at), length;
    if (i == *at)
        return -1;
    int usable = 1;
    if (i < n && v[i] == '=') {
        size_t o = 0;
        for (size_t j = *at; j < i; j++) {
            if (v[j] == '%') {
                if (j + 2 < i && hexdig(v[j + 1]) && hexdig(v[j + 2])) {
                    protocol[o++] = (uint8_t)(hexval(v[j + 1]) << 4 | hexval(v[j + 2]));
                    j += 2;
                    continue;
                }
                usable = 0;
            }
            protocol[o++] = v[j];
        }
        usable &= o <= 255;
        if (usable) {
            r->protocol_length = (uint8_t)o;
            memcpy(r->protocol, protocol, o);
        }
        i++;
        if (i >= n || v[i] != '"' || !quoted(v, n, &i, text, &length))
            return -1;
        /* The last ":" of an authority is its port's. */
        size_t colon = length;
        while (colon > 0 && text[colon - 1] != ':')
            colon--;
        uint32_t port = 0;
        usable &= colon > 0 && length <= 272;
        for (size_t j = colon; j < length; j++) {
            usable &= digit(text[j]);
            port = port > 65535 ? port : port * 10 + (uint32_t)(text[j] - '0');
        }
        usable &= port >= 1 && port <= 65535;
        if (usable && colon - 1 <= 255 && host_whole(text, colon - 1)) {
            r->port = (uint16_t)port;
            r->host_length = (uint8_t)(colon - 1);
            memcpy(r->host, text, colon - 1);
        } else {
            usable = 0;
        }
    } else {
        if (i - *at != 5 || memcmp(v + *at, "clear", 5) != 0)
            return -1;
        while (i < n && space(v[i]))
            i++;
        if (i < n && v[i] != ',')
            return -1;
        *at = i;
        return 2;
    }
    r->max_age = 86400;
    r->persist = 0;
    for (;;) {
        while (i < n && space(v[i]))
            i++;
        if (i >= n || v[i] == ',')
            break;
        if (v[i] != ';')
            return -1;
        i++;
        while (i < n && space(v[i]))
            i++;
        size_t name = i;
        i = token(v, n, i);
        size_t name_length = i - name;
        if (name_length == 0)
            continue;
        if (i >= n || v[i] != '=')
            return -1;
        i++;
        const uint8_t *value = v + i;
        if (i < n && v[i] == '"') {
            if (!quoted(v, n, &i, text, &length))
                return -1;
            value = text;
            if (length > 272)
                length = 0;                         /* no value the reader keeps */
        } else {
            size_t start = i;
            i = token(v, n, i);
            length = i - start;
            if (length == 0)
                return -1;
        }
        if (named(v + name, name_length, "ma")) {
            uint64_t age = 0;
            int number = length > 0;
            for (size_t j = 0; j < length; j++) {
                number &= digit(value[j]);
                age = age * 10 + (uint64_t)(value[j] - '0');
                if (age > UINT64_C(0x80000000))
                    age = UINT64_C(0x80000000);
            }
            usable &= number;
            r->max_age = (uint32_t)age;
        } else if (named(v + name, name_length, "persist")) {
            r->persist |= length == 1 && value[0] == '1';
        }
    }
    *at = i;
    return usable ? 1 : 3;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size > FUZZ_MAX)
        return 0;
    uint8_t *in = fuzz_place(data, size);
    for (size_t t = 0; t < FUZZ_TIERS; t++) {
        httpasm_cpu_limit(fuzz_caps[t]);
        size_t offset = 0, at = 0;
        for (;;) {
            httpasm_alt_svc got, want;
            memset(&got, 0xA5, sizeof got);
            memset(&want, 0, sizeof want);
            int expected;
            do {
                while (at < size && (space(in[at]) || in[at] == ','))
                    at++;
                expected = at >= size ? 0 : member(in, size, &at, &want);
            } while (expected == 3);
            int answer = httpasm_alt_svc_next(in, size, &offset, &got);
            FUZZ_CHECK(answer == expected && offset == at, "tier %zu: answered %d at %zu, the grammar says %d at %zu", t, answer,
                       offset, expected, at);
            if (answer == 1)
                FUZZ_CHECK(got.protocol_length == want.protocol_length && memcmp(got.protocol, want.protocol, want.protocol_length) == 0
                               && got.host_length == want.host_length && memcmp(got.host, want.host, want.host_length) == 0
                               && got.port == want.port && got.max_age == want.max_age && got.persist == want.persist,
                           "tier %zu: an alternative at %zu: %u octets of protocol, %u of host, port %u, ma %u, persist %u; the grammar's "
                           "%u, %u, %u, %u, %u",
                           t, offset, got.protocol_length, got.host_length, got.port, got.max_age, got.persist, want.protocol_length,
                           want.host_length, want.port, want.max_age, want.persist);
            if (answer <= 0) {
                FUZZ_CHECK(httpasm_alt_svc_next(in, size, &offset, &got) == answer && offset == at, "tier %zu: another answer the second time", t);
                break;
            }
        }
    }
    httpasm_cpu_limit(HTTPASM_CPU_CAP_V4);
    return 0;
}
