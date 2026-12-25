/*
 * cookies.c - fuzzes src/HttpAsm/cookies.asm, the cookie store (M5's client, C5), against a store written here from RFC 6265 5.3 and 5.4 as a
 * list that is searched and sorted, over cookie_model.h's grammar, with httpasm.h's additions at the steps they belong to. The input is a
 * script, a call a line; its first octet chooses the store's limits. A line:
 *   octet 0   the call: "r" receives the rest of the line as a Set-Cookie value; "w" writes a request's Cookie value; "l" lists a request's
 *             cookies, "a" all; "s" sets and "d" removes the cookie that the rest names as name|value|domain|path|flags|expiry;
 *             "c" clears, "e" ends the session; anything else receives
 *   octet 1   the request's host (0xD0 to 0xDF: as an absolute name, a "." behind it), 2 its scheme and target, 3 how far the clock moves before the call (a
 *             little back, too)
 * After every call it requires the store's answer to be the model's, and all it keeps: the same cookies, with the same times, in the same order.
 * What it writes ends at an inaccessible page, and a room one octet too small is told so. (Everything is freed: LeakSanitizer looks.)
 */
#include "cookie_model.h"

enum { KEPT_MOST = 128, CALLS_MOST = 600 };

/* A cookie of the model's; its texts are its own. */
typedef struct { piece name, value, domain, path; int64_t expires, created, accessed; uint32_t flags; uint64_t order; } kept;

/* The model. */
typedef struct { kept c[KEPT_MOST]; size_t n, most, per_domain, octets; uint64_t order; } model;

/* A request, for both. */
typedef struct { piece host, target; int secure; int64_t now; } request;

static piece text(const char *s) { return (piece){ (const uint8_t *)s, strlen(s) }; }

/* own: a copy, in lower case when asked. */
static piece own(piece p, int lowered)
{
    uint8_t *q = malloc(p.n + 1);
    if (q == NULL)
        abort();
    for (size_t i = 0; i < p.n; i++)
        q[i] = lowered ? cm_lower(p.p[i]) : p.p[i];
    return (piece){ q, p.n };
}
static int equal(piece a, piece b) { return a.n == b.n && (a.n == 0 || memcmp(a.p, b.p, a.n) == 0); }
static void drop(kept *c)
{
    free((void *)(uintptr_t)c->name.p);
    free((void *)(uintptr_t)c->value.p);
    free((void *)(uintptr_t)c->domain.p);
    free((void *)(uintptr_t)c->path.p);
}
static void take_out(model *m, size_t i)
{
    drop(&m->c[i]);
    memmove(&m->c[i], &m->c[i + 1], (m->n - i - 1) * sizeof m->c[0]);
    m->n--;
}
static int64_t second(int64_t t) { return t / 1000 * 1000; }

/* one_label: whether a domain is one label, a "." behind it or not. */
static int one_label(piece d) { return d.n < 2 || memchr(d.p, '.', d.n - 1) == NULL; }

/* is_suffix: httpasm_public_suffix_fn, and the model's own list: "b.a.example", and whatever ends in ".s.s". */
static int is_suffix(void *context, const uint8_t *domain, size_t length)
{
    ++*(uint64_t *)context;
    return equal((piece){ domain, length }, text("b.a.example")) || (length >= 4 && memcmp(domain + length - 4, ".s.s", 4) == 0);
}

/* earlier: whether a goes before b: its last access is earlier, or its creation, or it was made first. */
static int earlier(const kept *a, const kept *b)
{
    if (a->accessed != b->accessed)
        return a->accessed < b->accessed;
    return a->created != b->created ? a->created < b->created : a->order < b->order;
}

/* sweep: the expired go. */
static void sweep(model *m, int64_t now)
{
    for (size_t i = m->n; i > 0; i--)
        if ((m->c[i - 1].flags & HTTPASM_COOKIE_PERSISTENT) && m->c[i - 1].expires <= now)
            take_out(m, i - 1);
}

/* insert: 5.3 from step 11 on. The cookie's texts are the model's afterwards, kept or not. */
static int insert(model *m, kept c, int64_t now, int secure)
{
    sweep(m, now);
    size_t old = m->n;
    for (size_t i = 0; i < m->n; i++) {
        const kept *k = &m->c[i];
        if (!secure && (k->flags & HTTPASM_COOKIE_SECURE) && equal(k->name, c.name) && (cm_domain_match(k->domain, c.domain) || cm_domain_match(c.domain, k->domain))
            && cm_path_match(c.path, k->path)) {
            drop(&c);
            return HTTPASM_SET_COOKIE_SHADOWS;
        }
        if (equal(k->name, c.name) && equal(k->domain, c.domain) && equal(k->path, c.path))
            old = i;
    }
    if ((c.flags & HTTPASM_COOKIE_PERSISTENT) && c.expires <= now) {
        if (old < m->n)
            take_out(m, old);
        drop(&c);
        return HTTPASM_SET_COOKIE_EXPIRED;
    }
    if (old < m->n) {
        c.created = m->c[old].created;
        c.order = m->c[old].order;
        drop(&m->c[old]);
        m->c[old] = c;
        return HTTPASM_SET_COOKIE_KEPT;
    }
    size_t same_domain = 0, victim = m->n;
    for (size_t i = 0; i < m->n; i++)
        same_domain += (size_t)equal(m->c[i].domain, c.domain);
    if (same_domain >= m->per_domain || m->n >= m->most)
        for (size_t i = 0; i < m->n; i++)
            if ((same_domain < m->per_domain || equal(m->c[i].domain, c.domain)) && (victim == m->n || earlier(&m->c[i], &m->c[victim])))
                victim = i;
    if (victim < m->n) {
        if (!secure && (m->c[victim].flags & HTTPASM_COOKIE_SECURE)) {
            drop(&c);
            return HTTPASM_SET_COOKIE_FULL;
        }
        take_out(m, victim);
    }
    c.order = m->order++;
    m->c[m->n++] = c;
    return HTTPASM_SET_COOKIE_KEPT;
}

/* receive: 5.3's steps 1 to 10. */
static int receive(model *m, const request *r, piece value)
{
    cm_cookie c;
    int answer = cm_read(value, r->now, &c);
    if (answer != HTTPASM_SET_COOKIE_KEPT)
        return answer;
    piece path = c.path.p != NULL ? c.path : cm_default_path(r->target), domain = c.domain;
    if (c.name.n + c.value.n > m->octets || path.n > m->octets)
        return HTTPASM_SET_COOKIE_TOO_LONG;
    if (domain.n > 255)
        return HTTPASM_SET_COOKIE_DOMAIN;
    if (domain.n > 0) {
        int suffix = one_label(domain);
        uint64_t asked = 0;
        if (!suffix && !cm_domain_match(r->host, domain))
            return HTTPASM_SET_COOKIE_DOMAIN;
        if (!suffix && !cm_address(r->host)) {
            piece low = own(domain, 1);
            suffix = is_suffix(&asked, low.p, low.n - (low.p[low.n - 1] == '.'));
            free((void *)(uintptr_t)low.p);
        }
        if (suffix) {
            if (!cm_same(domain, r->host))
                return HTTPASM_SET_COOKIE_PUBLIC_SUFFIX;
            domain.n = 0;
        }
    }
    if (domain.n == 0) {
        domain = r->host;
        c.flags |= HTTPASM_COOKIE_HOST_ONLY;
    }
    if ((c.flags & HTTPASM_COOKIE_SECURE) && !r->secure)
        return HTTPASM_SET_COOKIE_INSECURE;
    if (c.name.n >= 9 && cm_is((piece){ c.name.p, 9 }, "__secure-") && !(c.flags & HTTPASM_COOKIE_SECURE))
        return HTTPASM_SET_COOKIE_PREFIX;
    if (c.name.n >= 7 && cm_is((piece){ c.name.p, 7 }, "__host-")
        && (!(c.flags & HTTPASM_COOKIE_SECURE) || !(c.flags & HTTPASM_COOKIE_HOST_ONLY) || c.path.p == NULL || c.path.n != 1))
        return HTTPASM_SET_COOKIE_PREFIX;
    return insert(m, (kept){ own(c.name, 0), own(c.value, 0), own(domain, 1), own(path, 0), c.expires, r->now, second(r->now), c.flags, 0 }, r->now, r->secure);
}

/* sent: the places of a request's cookies in the order of 5.4; with no host all, by their creation. */
static size_t sent(const model *m, const request *r, size_t *out)
{
    size_t n = 0;
    for (size_t i = 0; i < m->n; i++) {
        const kept *k = &m->c[i];
        if (r->host.n > 0 && !(((k->flags & HTTPASM_COOKIE_HOST_ONLY) ? cm_same(r->host, k->domain) : cm_domain_match(r->host, k->domain))
                               && cm_path_match(cm_path(r->target), k->path) && (r->secure || !(k->flags & HTTPASM_COOKIE_SECURE))))
            continue;
        size_t at = n++;
        while (at > 0) {
            const kept *b = &m->c[out[at - 1]];
            if (r->host.n > 0 && b->path.n != k->path.n) {
                if (b->path.n > k->path.n)
                    break;
            } else if (b->created != k->created ? b->created < k->created : b->order < k->order) {
                break;
            }
            out[at] = out[at - 1];
            at--;
        }
        out[at] = i;
    }
    return n;
}

/* asked: a request as the C ABI takes it. */
static httpasm_cookie_request asked(const request *r)
{
    return (httpasm_cookie_request){ .host = r->host.p, .target = r->target.p, .host_length = (uint32_t)r->host.n, .target_length = (uint32_t)r->target.n, .now = r->now,
                                     .flags = r->secure ? HTTPASM_COOKIE_SECURE : 0 };
}

/* check_list: what the store lists is what the model does. */
static void check_list(httpasm_cookies *store, model *m, const request *r)
{
    size_t places[KEPT_MOST];
    sweep(m, r->now);
    size_t n = sent(m, r, places), needed = 0;
    httpasm_cookie_request of = asked(r);
    for (size_t i = 0; i < n; i++) {
        const kept *k = &m->c[places[i]];
        needed += sizeof(httpasm_cookie) + k->name.n + k->value.n + k->domain.n + k->path.n;
    }
    uint32_t count = 0xA5A5A5A5;
    size_t room = (needed + 7) & ~(size_t)7;
    if (room > FUZZ_OUT_MAX)
        return;
    httpasm_cookie *list = (httpasm_cookie *)(void *)fuzz_out(room);
    if (needed > 0)
        FUZZ_CHECK(httpasm_cookies_list(store, &of, list, needed - 1, &count) == (int64_t)needed && count == n, "%u cookies of %zu, one octet short", count, n);
    FUZZ_CHECK(httpasm_cookies_list(store, &of, list, needed, &count) == (int64_t)needed && count == n, "%u cookies listed, not %zu in %zu octets", count, n, needed);
    for (size_t i = 0; i < n; i++) {
        const kept *k = &m->c[places[i]];
        const httpasm_cookie *g = &list[i];
        FUZZ_CHECK(equal((piece){ g->name, g->name_length }, k->name) && equal((piece){ g->value, g->value_length }, k->value) && equal((piece){ g->domain, g->domain_length }, k->domain)
                       && equal((piece){ g->path, g->path_length }, k->path),
                   "cookie %zu: %.*s=%.*s of %.*s%.*s, not %.*s=%.*s of %.*s%.*s", i, (int)g->name_length, g->name, (int)g->value_length, g->value, (int)g->domain_length, g->domain,
                   (int)g->path_length, g->path, (int)k->name.n, k->name.p, (int)k->value.n, k->value.p, (int)k->domain.n, k->domain.p, (int)k->path.n, k->path.p);
        FUZZ_CHECK(g->flags == k->flags && g->expires == k->expires && g->created == k->created && g->accessed == k->accessed && g->reserved == 0,
                   "cookie %zu: flags %#x, until %lld, since %lld, used %lld; not %#x, %lld, %lld, %lld", i, g->flags, (long long)g->expires, (long long)g->created, (long long)g->accessed,
                   k->flags, (long long)k->expires, (long long)k->created, (long long)k->accessed);
    }
    FUZZ_CHECK(httpasm_cookies_count(store) == m->n, "%u cookies counted, not %zu", httpasm_cookies_count(store), m->n);
}

/* check_write: a request's Cookie value, into exactly its room, and one octet less. */
static void check_write(httpasm_cookies *store, model *m, const request *r)
{
    static uint8_t value[KEPT_MOST * 2 * 4200];
    size_t places[KEPT_MOST], n = 0;
    sweep(m, r->now);
    size_t cookies = sent(m, r, places);
    for (size_t i = 0; i < cookies; i++) {
        kept *k = &m->c[places[i]];
        if (i > 0) {
            value[n++] = ';';
            value[n++] = ' ';
        }
        memcpy(value + n, k->name.p, k->name.n);
        n += k->name.n;
        value[n++] = '=';
        memcpy(value + n, k->value.p, k->value.n);
        n += k->value.n;
        k->accessed = second(r->now);
    }
    httpasm_cookie_request to = asked(r);
    if (n > FUZZ_OUT_MAX)
        return;
    uint8_t *out = fuzz_out(n);
    if (n > 0) {
        out[n - 1] = 0xA5;
        FUZZ_CHECK(httpasm_cookies_write(store, &to, out, n - 1) == (int64_t)n && out[n - 1] == 0xA5, "%zu octets, one short", n);
    }
    int64_t got = httpasm_cookies_write(store, &to, out, n);
    FUZZ_CHECK(got == (int64_t)n && memcmp(out, value, n) == 0, "%lld octets \"%.*s\", not %zu \"%.*s\"", (long long)got, got == (int64_t)n ? (int)n : 0, out, n, (int)n, value);
}

/* bad: whether a text could not be a part of a cookie that a program gives: a control is in it, one of two octets (0: none), or whitespace round it. */
static int bad(piece p, uint8_t one, uint8_t other)
{
    for (size_t i = 0; i < p.n; i++)
        if ((p.p[i] < 0x20 && p.p[i] != '\t') || p.p[i] == 0x7F || p.p[i] == one || p.p[i] == other)
            return 1;
    return cm_trim(p).n != p.n;
}

/* field: the next "|"-separated piece of a line. */
static piece field(piece *line)
{
    const uint8_t *bar = line->n > 0 ? memchr(line->p, '|', line->n) : NULL;
    piece f = { line->p, bar ? (size_t)(bar - line->p) : line->n };
    line->p += f.n + (bar != NULL);
    line->n -= f.n + (bar != NULL);
    return f;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static const struct { uint32_t most, per_domain, octets; } limits[] = { { 5, 3, 64 }, { 128, 128, 4096 }, { 1, 1, 8 }, { 40, 7, 300 }, { 12, 12, 4096 }, { 128, 2, 65536 } };
    static const char *const hosts[] = { "a.example", "www.a.example", "x.www.a.example", "b.a.example", "x.b.a.example", "A.Example", "example", "a.example.", "10.0.0.1", "0x7f.1", "[::1]",
                                         "aa.example", "q.s.s", "s.s", ".a.example", "1.example" };
    static const char *const targets[] = { "/", "/x", "/x/", "/x/y", "/x/y/z?q", "/xy", "", "*" };
    static const int32_t steps[] = { 0, 1, 500, 999, 1000, 5000, 60000, -1500 };
    if (size == 0 || size > FUZZ_MAX)
        return 0;
    const uint8_t *in = fuzz_place(data, size), *end = in + size;
    size_t set = in[0] % (sizeof limits / sizeof limits[0]);
    static model m;
    memset(&m, 0, sizeof m);
    m.most = limits[set].most;
    m.per_domain = limits[set].per_domain;
    m.octets = limits[set].octets;
    uint64_t questions = 0;
    int error = 0;
    httpasm_cookies_options options = { .max_cookies = limits[set].most, .max_per_domain = limits[set].per_domain, .max_octets = limits[set].octets, .public_suffix = is_suffix,
                                        .context = &questions };
    httpasm_cookies *store = httpasm_cookies_create(&options, &error);
    FUZZ_CHECK(store != NULL, "no store: %d", error);
    int64_t now = 784111777000;
    in++;
    for (int call = 0; in < end && call < CALLS_MOST; call++) {
        const uint8_t *stop = memchr(in, '\n', (size_t)(end - in));
        piece line = { in, (size_t)((stop ? stop : end) - in) };
        in += line.n + (stop != NULL);
        if (line.n < 4)
            continue;
        uint8_t what = line.p[0];
        now += steps[line.p[3] % 8];
        const char *host = hosts[line.p[1] % 16];
        char absolute[32];
        if (line.p[1] >> 4 == 0xD) {
            snprintf(absolute, sizeof absolute, "%s.", host);
            host = absolute;
        }
        request r = { text(host), text(targets[line.p[2] / 2 % 8]), line.p[2] & 1, now };
        line.p += 4;
        line.n -= 4;
        httpasm_cookie_request c = asked(&r);
        if (what == 'w') {
            check_write(store, &m, &r);
        } else if (what == 'l') {
            check_list(store, &m, &r);
        } else if (what == 'a') {
            check_list(store, &m, &(request){ .now = now });
        } else if (what == 'c' || what == 'e') {
            int gone = 0;
            for (size_t i = m.n; i > 0; i--)
                if (what == 'c' || !(m.c[i - 1].flags & HTTPASM_COOKIE_PERSISTENT)) {
                    take_out(&m, i - 1);
                    gone++;
                }
            int cleared = httpasm_cookies_clear(store, what == 'e' ? HTTPASM_COOKIES_SESSION : 0);
            FUZZ_CHECK(cleared == gone, "%d cleared, not %d", cleared, gone);
        } else if (what == 's' || what == 'd') {
            piece name = field(&line), value = field(&line), domain = field(&line), path = field(&line), flags = field(&line), expiry = field(&line);
            httpasm_cookie g = { .name = name.p, .name_length = (uint32_t)name.n, .value = value.p, .value_length = (uint32_t)value.n, .domain = domain.p, .domain_length = (uint32_t)domain.n,
                                 .path = path.n ? path.p : NULL, .path_length = (uint32_t)path.n, .flags = flags.n ? flags.p[0] : 0, .expires = expiry.n ? now + (int64_t)(expiry.p[0] - '4') * 1000 : 0,
                                 .created = expiry.n > 1 ? now - expiry.p[1] : 0, .accessed = expiry.n > 2 ? now - expiry.p[2] * 100 : 0 };
            piece d = domain.n > 0 && domain.p[0] == '.' ? (piece){ domain.p + 1, domain.n - 1 } : domain, p = path.n ? path : text("/");
            int wrong = name.n == 0 || bad(name, ';', '=') || d.n == 0 || d.n > 255 || bad(d, ';', ' ') || p.p[0] != '/' || bad(p, 0, 0);
            if (what == 'd') {
                int there = 0;
                for (size_t i = 0; i < m.n && !there; i++)
                    if (equal(m.c[i].name, name) && cm_same(m.c[i].domain, d) && equal(m.c[i].path, p)) {
                        take_out(&m, i);
                        there = 1;
                    }
                int removed = httpasm_cookies_remove(store, &g);
                FUZZ_CHECK(removed == (wrong ? 0 : there), "%d removed, not %d (wrong %d)", removed, there, wrong);
            } else {
                wrong |= bad(value, ';', 0) || (g.flags & ~(uint32_t)HTTPASM_COOKIE_FLAGS) != 0;
                int answer = httpasm_cookies_set(store, &g, now), right;
                if (wrong)
                    right = -22;
                else if (name.n + value.n > m.octets || p.n > m.octets)
                    right = HTTPASM_SET_COOKIE_TOO_LONG;
                else
                    right = insert(&m, (kept){ own(name, 0), own(value, 0), own(d, 1), own(p, 0), (g.flags & HTTPASM_COOKIE_PERSISTENT) ? g.expires : HTTPASM_COOKIE_NEVER,
                                               g.created ? g.created : now, second(g.accessed ? g.accessed : now), g.flags | (one_label(d) ? HTTPASM_COOKIE_HOST_ONLY : 0), 0 },
                                   now, 1);
                FUZZ_CHECK(answer == right, "a cookie of the program's: %d, not %d", answer, right);
            }
        } else {
            int right = receive(&m, &r, line), answer = httpasm_cookies_receive(store, &c, line.p, line.n);
            FUZZ_CHECK(answer == right, "\"%.*s\" from http%s://%.*s%.*s: %d, not %d", (int)line.n, line.p, r.secure ? "s" : "", (int)r.host.n, r.host.p, (int)r.target.n, r.target.p, answer,
                       right);
        }
        check_list(store, &m, &(request){ .now = now });
    }
    httpasm_cookies_destroy(store);
    while (m.n > 0)
        take_out(&m, m.n - 1);
    return 0;
}
