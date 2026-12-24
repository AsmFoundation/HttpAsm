/*
 * cookie.c - fuzzes semantics/cookie.asm (M5's client, C5): the grammar of cookies as RFC 6265 has user agents read it. The input is read
 * four ways, each against cookie_model.h, which has the RFC's algorithms in C:
 *   - whole, as a Set-Cookie value (5.2), at a time that comes from its hash: the answer, every part's place in the input, the flags, the expiry;
 *   - whole, as a cookie-date (5.1.1): the date, or none and the caller's variable as it was;
 *   - cut at its first line feed, as a host and a domain (5.1.3), and as a request's path and a cookie's (5.1.4);
 *   - whole, as a request's target: its default-path (5.1.4).
 * At every CPU tier (httpasm_field_value_scan, which cookie_read asks, has several), with the input against an inaccessible page.
 */
#include "cookie_model.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size > FUZZ_MAX)
        return 0;
    const uint8_t *in = fuzz_place(data, size);
    piece whole = { in, size };
    uint64_t hash = fuzz_hash(data, size);
    /* 1970 often; else any time up to the last date, and before 1970 */
    int64_t now = hash % 4 == 0 ? 0 : (int64_t)(hash >> 8) % HTTPASM_COOKIE_NEVER * (hash % 16 == 1 ? -1 : 1);
    cm_cookie want;
    int right = cm_read(whole, now, &want);
    for (size_t t = 0; t < FUZZ_TIERS; t++) {
        httpasm_cpu_limit(fuzz_caps[t]);
        httpasm_cookie got;
        memset(&got, 0xA5, sizeof got);
        int answer = httpasm_cookie_read(&got, in, size, now);
        FUZZ_CHECK(answer == right, "tier %zu: answered %d, not %d", t, answer, right);
        if (answer == HTTPASM_SET_COOKIE_KEPT) {
            FUZZ_CHECK(got.name == want.name.p && got.name_length == want.name.n && got.value_length == want.value.n && (want.value.n == 0 || got.value == want.value.p),
                       "tier %zu: name %td+%u, value %td+%u; not %td+%zu, %td+%zu", t, got.name - in, got.name_length, got.value - in, got.value_length, want.name.p - in, want.name.n,
                       want.value.p - in, want.value.n);
            FUZZ_CHECK(got.domain_length == want.domain.n && (want.domain.n == 0 || got.domain == want.domain.p) && got.path == want.path.p && got.path_length == want.path.n,
                       "tier %zu: %u octets of domain, %u of path; not %zu, %zu", t, got.domain_length, got.path_length, want.domain.n, want.path.n);
            FUZZ_CHECK(got.flags == want.flags && got.expires == want.expires && got.created == now && got.accessed == now && got.reserved == 0,
                       "tier %zu: flags %#x, until %lld; not %#x, %lld (now %lld)", t, got.flags, (long long)got.expires, want.flags, (long long)want.expires, (long long)now);
        }
    }
    httpasm_cpu_limit(HTTPASM_CPU_CAP_V4);

    int64_t time = 0x5A5A5A5A5A5A5A5A, date = time;
    int read = httpasm_cookie_date(in, size, &time), is_date = cm_date(whole, &date);
    FUZZ_CHECK(read == (is_date ? 0 : -1) && time == date, "a date: %d, %lld; not %d, %lld", read, (long long)time, is_date, (long long)date);

    const uint8_t *line = memchr(in, '\n', size);
    piece a = line ? (piece){ in, (size_t)(line - in) } : whole, b = line ? (piece){ line + 1, size - a.n - 1 } : whole;
    if (a.n > 0) {
        int matches = httpasm_cookie_domain_match(a.p, a.n, b.p, b.n);
        FUZZ_CHECK(matches == cm_domain_match(a, b), "a domain: %d", matches);
    }
    int covers = httpasm_cookie_path_match(a.p, a.n, b.p, b.n);
    FUZZ_CHECK(covers == cm_path_match(a, b), "a path: %d", covers);
    size_t length = httpasm_cookie_default_path(in, size);
    piece path = cm_default_path(whole);
    /* (none is "/", and so is the first octet alone, where a "//" follows no other slash) */
    FUZZ_CHECK((length == 0 ? 1 : length) == path.n, "a default-path: %zu octets, not %zu", length, path.n);
    return 0;
}
