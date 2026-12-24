/*
 * redirect.c - fuzzes semantics/resolve.asm and semantics/redirect.asm (M5's client, C5). The input is the URI of a request, a
 * line feed and the Location of its answer (neither may hold a line feed: no field's value does); without a line feed all of it is the
 * Location, for http://a/b/c/d;p?q, RFC 3986 5.4's base. The status, the method and what is said of the content come from the input's
 * hash. For every input it requires:
 *   - httpasm_uri_resolve's answer to be the reference's, written here from RFC 3986 5.2's pseudocode and appendix B with
 *     httpasm.h's readings of what no grammar allows;
 *   - and uriparser's (1.0.3, pinned by tests/tools.sh), wherever both texts are URI references by its grammar, which is the RFC's; not
 *     where a "%2e" stands for a dot (it reads none there), nor for an IPv6 host (it writes one out anew), nor where dot segments go from a
 *     path that does not begin with "/": "x:a/b" and "../../d" are "x:/d" by 5.2.4's steps as they stand, and "x:d" to uriparser;
 *   - httpasm_redirect_next's whole answer to be what RFC 9110 15.4 and httpasm.h make of that URI;
 *   - httpasm_redirect_keeps to know the fields it names, the Location taken for a field's name;
 *   - no octet read past either text, none written past the room, and too little room refused.
 */
#include "fuzz.h"

#include <arpa/inet.h>
#include <strings.h>
#include <uriparser/Uri.h>

/* a component of a URI: its octets, and whether its delimiter is there (an empty query is one, 5.3) */
typedef struct { const uint8_t *p; size_t n; int set; } part;
typedef struct { part scheme, authority, path, query, fragment; } parts;

/* a URI being written, and where its parts came to lie */
typedef struct { uint8_t *p; size_t n, scheme, authority, authority_end, fragment; int has_authority, has_fragment, rootless; } written;

static int alpha(uint8_t c) { return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'); }
static int digit(uint8_t c) { return c >= '0' && c <= '9'; }
static int hexdig(uint8_t c) { return digit(c) || (c >= 'A' && c <= 'F') || (c >= 'a' && c <= 'f'); }
static uint8_t lower(uint8_t c) { return c >= 'A' && c <= 'Z' ? c | 0x20 : c; }
static int in(uint8_t c, const char *set) { return c != 0 && strchr(set, c) != NULL; }

/* same: whether two texts are one, their letters' case aside */
static int same(const uint8_t *a, size_t n, const uint8_t *b, size_t m)
{
    if (n != m)
        return 0;
    for (size_t i = 0; i < n; i++)
        if (lower(a[i]) != lower(b[i]))
            return 0;
    return 1;
}
static int is(const uint8_t *a, size_t n, const char *word) { return same(a, n, (const uint8_t *)word, strlen(word)); }
static int is_http(part scheme) { return scheme.set && (is(scheme.p, scheme.n, "http") || is(scheme.p, scheme.n, "https")); }

/* split: a reference's components (appendix B), whitespace round it left out. http: whether one without a scheme is http's or https's; such a
 * one's "\" is a "/" before its query. text is this function's to change. */
static parts split(uint8_t *text, size_t n, int http)
{
    parts r;
    memset(&r, 0, sizeof r);
    while (n > 0 && (text[0] == ' ' || text[0] == '\t'))
        text++, n--;
    while (n > 0 && (text[n - 1] == ' ' || text[n - 1] == '\t'))
        n--;
    size_t i = 0;
    if (n > 0 && alpha(text[0]))
        while (i < n && (alpha(text[i]) || digit(text[i]) || in(text[i], "+-.")))
            i++;
    if (i > 0 && i < n && text[i] == ':')
        r.scheme = (part){ text, i, 1 };
    size_t hash = 0;
    while (hash < n && text[hash] != '#')
        hash++;
    if (hash < n)
        r.fragment = (part){ text + hash + 1, n - hash - 1, 1 };
    size_t question = 0;
    while (question < hash && text[question] != '?')
        question++;
    if (question < hash)
        r.query = (part){ text + question + 1, hash - question - 1, 1 };
    if (r.scheme.set ? is_http(r.scheme) : http)
        for (size_t j = 0; j < question; j++)
            if (text[j] == '\\')
                text[j] = '/';
    size_t at = r.scheme.set ? r.scheme.n + 1 : 0;
    if (question - at >= 2 && text[at] == '/' && text[at + 1] == '/') {
        size_t end = at + 2;
        while (end < question && text[end] != '/')
            end++;
        r.authority = (part){ text + at + 2, end - at - 2, 1 };
        at = end;
    }
    r.path = (part){ text + at, question - at, 1 };
    return r;
}

/* dots: 1 for a segment that is ".", 2 for "..", each dot written or as "%2e" (6.2.2.2); else 0. */
static int dots(const uint8_t *p, size_t n)
{
    int count = 0;
    for (size_t i = 0; i < n; count++) {
        if (p[i] == '.')
            i++;
        else if (n - i >= 3 && p[i] == '%' && p[i + 1] == '2' && (p[i + 2] | 0x20) == 'e')
            i += 3;
        else
            return 0;
    }
    return count <= 2 ? count : 0;
}

/* remove_dot_segments: 5.2.4, its input buffer in[0..n) (changed), its output buffer out; returns the output's octets. */
static size_t remove_dot_segments(uint8_t *p, size_t n, uint8_t *out)
{
    /* a segment of escaped dots is written as the dots it is */
    size_t w = 0;
    for (size_t i = 0; i <= n;) {
        size_t end = i;
        while (end < n && p[end] != '/')
            end++;
        int d = dots(p + i, end - i);
        if (d) {
            p[w++] = '.';
            if (d == 2)
                p[w++] = '.';
        } else {
            memmove(p + w, p + i, end - i);
            w += end - i;
        }
        if (end < n)
            p[w++] = '/';
        i = end + 1;
    }
    n = w;
    size_t i = 0, o = 0;
    while (i < n) {
        const uint8_t *r = p + i;
        size_t left = n - i;
        if (left >= 3 && memcmp(r, "../", 3) == 0) {                /* A */
            i += 3;
        } else if (left >= 2 && memcmp(r, "./", 2) == 0) {
            i += 2;
        } else if (left >= 3 && memcmp(r, "/./", 3) == 0) {         /* B */
            i += 2;
        } else if (left == 2 && memcmp(r, "/.", 2) == 0) {
            p[++i] = '/';
        } else if ((left >= 4 && memcmp(r, "/../", 4) == 0) || (left == 3 && memcmp(r, "/..", 3) == 0)) {    /* C */
            i += left == 3 ? 2 : 3;
            p[i] = '/';
            while (o > 0 && out[--o] != '/')
                ;
        } else if ((left == 1 && r[0] == '.') || (left == 2 && memcmp(r, "..", 2) == 0)) {      /* D */
            i = n;
        } else {                                                    /* E */
            do
                out[o++] = p[i++];
            while (i < n && p[i] != '/');
        }
    }
    return o;
}

/* put: a component written with what no URI holds percent-encoded; a fragment's own "#" stays */
static void put(written *w, const uint8_t *p, size_t n, int fragment)
{
    for (size_t i = 0; i < n; i++) {
        uint8_t c = p[i];
        if (alpha(c) || digit(c) || in(c, "-._~:/?[]@!$&'()*+,;=") || (c == '#' && fragment)
            || (c == '%' && i + 2 < n && hexdig(p[i + 1]) && hexdig(p[i + 2]))) {
            w->p[w->n++] = c;
        } else {
            w->p[w->n++] = '%';
            w->p[w->n++] = (uint8_t)"0123456789ABCDEF"[c >> 4];
            w->p[w->n++] = (uint8_t)"0123456789ABCDEF"[c & 15];
        }
    }
}

/* resolve: 5.2.2 and 5.3. Returns 0 when neither has a scheme. redirect: the base's userinfo is not taken, and its fragment is inherited. */
static int resolve(written *w, parts b, parts r, int redirect)
{
    static uint8_t merged[2 * FUZZ_MAX + 2], path[2 * FUZZ_MAX + 2];
    w->n = w->scheme = w->authority = w->authority_end = w->fragment = 0;
    w->has_authority = w->has_fragment = w->rootless = 0;
    if (is_http(r.scheme) && b.scheme.set && same(r.scheme.p, r.scheme.n, b.scheme.p, b.scheme.n) && !r.authority.set)
        r.scheme.set = 0;
    if (!r.scheme.set && !b.scheme.set)
        return 0;
    part scheme = r.scheme.set ? r.scheme : b.scheme, authority = r.authority, query = r.query;
    size_t n;
    if (r.scheme.set || r.authority.set) {
        memcpy(merged, r.path.p, r.path.n);
        w->rootless = r.path.n > 0 && merged[0] != '/';
        n = remove_dot_segments(merged, r.path.n, path);
    } else {
        authority = b.authority;
        if (redirect && authority.set)
            for (size_t i = authority.n; i > 0; i--)
                if (authority.p[i - 1] == '@') {
                    authority.p += i;
                    authority.n -= i;
                    break;
                }
        if (r.path.n == 0) {
            memcpy(path, b.path.p, b.path.n);
            n = b.path.n;
            if (!r.query.set)
                query = b.query;
        } else {
            size_t m = 0;
            if (r.path.p[0] != '/') {                               /* merge (5.2.3) */
                if (b.authority.set && b.path.n == 0) {
                    merged[m++] = '/';
                } else {
                    m = b.path.n;
                    while (m > 0 && b.path.p[m - 1] != '/')
                        m--;
                    memcpy(merged, b.path.p, m);
                }
            }
            memcpy(merged + m, r.path.p, r.path.n);
            w->rootless = merged[0] != '/';
            n = remove_dot_segments(merged, m + r.path.n, path);
        }
    }
    for (size_t i = 0; i < scheme.n; i++)
        w->p[w->n++] = lower(scheme.p[i]);
    w->scheme = scheme.n;
    w->p[w->n++] = ':';
    w->has_authority = authority.set;
    if (authority.set) {
        w->p[w->n++] = '/';
        w->p[w->n++] = '/';
        w->authority = w->n;
        put(w, authority.p, authority.n, 0);
    } else if (n >= 2 && path[0] == '/' && path[1] == '/') {        /* (3.3: it would be read as an authority) */
        w->p[w->n++] = '/';
        w->p[w->n++] = '.';
    }
    w->authority_end = w->n;
    put(w, path, n, 0);
    if (query.set) {
        w->p[w->n++] = '?';
        put(w, query.p, query.n, 0);
    }
    part fragment = redirect && !r.fragment.set ? b.fragment : r.fragment;
    w->has_fragment = fragment.set;
    w->fragment = w->n;
    if (fragment.set) {
        w->p[w->n++] = '#';
        put(w, fragment.p, fragment.n, 1);
    }
    return 1;
}

static int hexval(uint8_t c) { return digit(c) ? c - '0' : (c | 0x20) - 'a' + 10; }

/* host_whole: whether [p, p + n) is a uri-host of one octet or more (RFC 3986 3.2.2), and none whose escapes hide what no host may hold. */
static int host_whole(const uint8_t *p, size_t n)
{
    if (n == 0)
        return 0;
    if (p[0] == '[') {
        if (n < 3 || p[n - 1] != ']')
            return 0;
        p++, n -= 2;
        if ((p[0] | 0x20) == 'v') {
            size_t i = 1;
            while (i < n && hexdig(p[i]))
                i++;
            if (i == 1 || i + 1 >= n || p[i] != '.')
                return 0;
            for (i++; i < n; i++)
                if (!alpha(p[i]) && !digit(p[i]) && !in(p[i], "-._~!$&'()*+,;=:"))
                    return 0;
            return 1;
        }
        char text[64];
        uint8_t binary[16];
        if (n >= sizeof text)
            return 0;
        for (size_t i = 0; i < n; i++)
            if (!hexdig(p[i]) && p[i] != ':' && p[i] != '.')
                return 0;
        memcpy(text, p, n);
        text[n] = 0;
        return inet_pton(AF_INET6, text, binary) == 1;
    }
    for (size_t i = 0; i < n; i++) {
        if (p[i] == '%') {
            if (i + 2 >= n || !hexdig(p[i + 1]) || !hexdig(p[i + 2]))
                return 0;
            uint8_t c = (uint8_t)(hexval(p[i + 1]) << 4 | hexval(p[i + 2]));
            if (c < 0x80 && !alpha(c) && !digit(c) && !in(c, "-._~!$&'()*+,;="))
                return 0;
            i += 2;
        } else if (!alpha(p[i]) && !digit(p[i]) && !in(p[i], "-._~!$&'()*+,;=")) {
            return 0;
        }
    }
    return 1;
}

/* authority: uri-host [ ":" port ], without a userinfo: the host's octets, or 0 when there is no host or no port a client could reach. */
static size_t authority(const uint8_t *p, size_t n, uint32_t standard, uint32_t *port)
{
    size_t colon = n;
    while (colon > 0 && digit(p[colon - 1]))
        colon--;
    size_t host = colon > 0 && p[colon - 1] == ':' ? colon - 1 : n;
    if (!host_whole(p, host))
        return 0;
    *port = standard;
    if (host < n && host + 1 < n) {
        uint32_t v = 0;
        for (size_t i = host + 1; i < n; i++)
            v = v > 65535 ? v : v * 10 + (uint32_t)(p[i] - '0');
        if (v == 0 || v > 65535)
            return 0;
        *port = v;
    }
    return host;
}

/* follow: httpasm_redirect_next as httpasm.h has it; the next URI in w. */
static int follow(httpasm_redirect *r, uint8_t *uri, uint8_t *location, written *w)
{
    r->next_length = r->next_flags = r->authority = r->authority_length = r->host_length = r->target = r->target_length = r->reserved = 0;
    r->next_method = r->next_port = 0;
    w->n = 0;
    int blank = 1;
    for (size_t i = 0; i < r->location_length; i++)
        blank &= location[i] == ' ' || location[i] == '\t';
    if (blank || r->method == HTTPASM_METHOD_CONNECT || r->status < 300 || r->status > 308 || (r->status > 303 && r->status < 307))
        return HTTPASM_REDIRECT_NONE;
    parts b = split(uri, r->uri_length, 0);
    if (!is_http(b.scheme) || !b.authority.set)
        return -1;
    const uint8_t *asked = b.authority.p;
    size_t asked_length = b.authority.n;
    for (size_t i = asked_length; i > 0; i--)
        if (asked[i - 1] == '@') {
            asked += i;
            asked_length -= i;
            break;
        }
    uint32_t asked_port, secure = b.scheme.n == 5;
    asked_length = authority(asked, asked_length, secure ? 443 : 80, &asked_port);
    if (asked_length == 0)
        return -1;
    parts l = split(location, r->location_length, 1);
    resolve(w, b, l, 1);
    r->next_length = (uint32_t)w->n;
    if (!is(w->p, w->scheme, "http") && !is(w->p, w->scheme, "https"))
        return HTTPASM_REDIRECT_SCHEME;
    uint32_t next_secure = w->scheme == 5, port;
    if (!w->has_authority)
        return HTTPASM_REDIRECT_MALFORMED;
    if (memchr(w->p + w->authority, '@', w->authority_end - w->authority) != NULL)
        return HTTPASM_REDIRECT_USERINFO;
    size_t host = authority(w->p + w->authority, w->authority_end - w->authority, next_secure ? 443 : 80, &port);
    if (host == 0)
        return HTTPASM_REDIRECT_MALFORMED;
    /* the normal form, written anew */
    static uint8_t text[3 * (2 * FUZZ_MAX) + 64];
    size_t n = w->authority;
    uint32_t flags = next_secure ? HTTPASM_NEXT_SECURE : 0;
    memcpy(text, w->p, n);
    for (size_t i = 0; i < host; i++) {
        uint8_t c = w->p[w->authority + i];
        if (c == '%') {
            flags |= HTTPASM_NEXT_ENCODED_HOST;
            text[n++] = c;
            text[n++] = w->p[w->authority + ++i];
            text[n++] = w->p[w->authority + ++i];
        } else {
            text[n++] = lower(c);
        }
    }
    r->authority = (uint32_t)w->authority;
    r->host_length = (uint32_t)host;
    if (port != (next_secure ? 443u : 80u))
        n += (size_t)sprintf((char *)text + n, ":%u", port);
    r->authority_length = (uint32_t)(n - r->authority);
    r->next_port = (uint16_t)port;
    r->target = (uint32_t)n;
    if (w->authority_end == w->n || w->p[w->authority_end] != '/')
        text[n++] = '/';
    size_t rest = w->fragment - w->authority_end;
    memcpy(text + n, w->p + w->authority_end, rest);
    n += rest;
    r->target_length = (uint32_t)(n - r->target);
    memcpy(text + n, w->p + w->fragment, w->n - w->fragment);
    n += w->n - w->fragment;
    memcpy(w->p, text, n);
    w->n = n;
    r->next_length = (uint32_t)n;
    if (next_secure != secure || port != asked_port || !same(asked, asked_length, text + r->authority, host))
        flags |= HTTPASM_NEXT_CROSSES;
    int get = r->status == 303 ? r->method != HTTPASM_METHOD_GET && r->method != HTTPASM_METHOD_HEAD : r->status < 303 && r->method == HTTPASM_METHOD_POST;
    r->next_method = get ? HTTPASM_METHOD_GET : r->method;
    if (get)
        flags |= HTTPASM_NEXT_BARE;
    else if (r->flags & HTTPASM_REDIRECT_CONTENT)
        flags |= HTTPASM_NEXT_RESEND;
    r->next_flags = flags;
    if (secure && !next_secure)
        return HTTPASM_REDIRECT_DOWNGRADE;
    if ((flags & HTTPASM_NEXT_RESEND) && (r->flags & HTTPASM_REDIRECT_CONTENT_ONCE))
        return HTTPASM_REDIRECT_SPENT;
    return r->followed >= (r->most ? r->most : HTTPASM_REDIRECT_MOST) ? HTTPASM_REDIRECT_LIMIT : HTTPASM_REDIRECT_FOLLOW;
}

/* keeps: httpasm_redirect_keeps' three lists. */
static int keeps(uint32_t flags, const uint8_t *name, size_t n)
{
    static const char *const never[] = { "Authorization", "Proxy-Authorization" }, *const origin[] = { "Host", "Cookie", "Referer", "Origin" },
        *const content[] = { "Digest", "Repr-Digest", "Last-Modified", "Transfer-Encoding", "Trailer", "Expect" };
    for (size_t i = 0; i < 2; i++)
        if (is(name, n, never[i]))
            return 0;
    for (size_t i = 0; i < 4; i++)
        if (is(name, n, origin[i]))
            return !(flags & HTTPASM_NEXT_CROSSES);
    int described = n >= 8 && is(name, 8, "Content-");
    for (size_t i = 0; i < 6; i++)
        described |= is(name, n, content[i]);
    return !described || !(flags & HTTPASM_NEXT_BARE);
}

/* escaped_dot: whether a "%2e" stands in a text, in either case. */
static int escaped_dot(const uint8_t *p, size_t n)
{
    for (size_t i = 0; i + 2 < n; i++)
        if (p[i] == '%' && p[i + 1] == '2' && (p[i + 2] | 0x20) == 'e')
            return 1;
    return 0;
}

/* undotted: a resolved URI without the "/." that stands before a path beginning with an empty segment: we write one where it keeps "//" from
 * being read as an authority (3.3), uriparser wherever the first segment is empty, an authority before it or not. No other "/./" is left by
 * 5.2.4. Returns the octets left. */
static size_t undotted(char *p, size_t n)
{
    size_t at = 0;
    while (at < n && p[at] != ':')
        at++;
    at++;
    if (at + 1 < n && p[at] == '/' && p[at + 1] == '/')
        for (at += 2; at < n && p[at] != '/' && p[at] != '?' && p[at] != '#';)
            at++;
    if (at + 2 < n && memcmp(p + at, "/./", 3) == 0) {
        memmove(p + at, p + at + 2, n - at - 2);
        n -= 2;
    }
    return n;
}

/* by_uriparser: what uriparser makes of the two, into out (room octets and a NUL); 0 when one is no URI reference by its grammar, or nothing resolves. */
static size_t by_uriparser(const uint8_t *base, size_t base_length, const uint8_t *reference, size_t reference_length, char *out, int room)
{
    UriUriA b, r, t;
    const char *at;
    size_t n = 0;
    if (uriParseSingleUriExA(&b, (const char *)base, (const char *)base + base_length, &at) != URI_SUCCESS)
        return 0;
    if (uriParseSingleUriExA(&r, (const char *)reference, (const char *)reference + reference_length, &at) == URI_SUCCESS) {
        /* http's "http:g" is "g" (5.2.2, not strict), which uriparser offers for every scheme at once - and only where the two are written alike */
        part rs = { (const uint8_t *)r.scheme.first, (size_t)(r.scheme.afterLast - r.scheme.first), r.scheme.first != NULL };
        part bs = { (const uint8_t *)b.scheme.first, (size_t)(b.scheme.afterLast - b.scheme.first), b.scheme.first != NULL };
        int compatible = is_http(rs) && r.hostText.first == NULL && bs.set && same(rs.p, rs.n, bs.p, bs.n), alike = compatible && memcmp(rs.p, bs.p, rs.n) == 0;
        if (compatible == alike && uriAddBaseUriExA(&t, &r, &b, alike ? URI_RESOLVE_IDENTICAL_SCHEME_COMPAT : URI_RESOLVE_STRICTLY) == URI_SUCCESS) {
            int written_octets = 0;
            if (uriToStringA(out, &t, room + 1, &written_octets) == URI_SUCCESS && written_octets > 0)
                n = (size_t)written_octets - 1;
            uriFreeUriMembersA(&t);
        }
        uriFreeUriMembersA(&r);
    }
    uriFreeUriMembersA(&b);
    return n;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static uint8_t base_copy[FUZZ_MAX + 1], reference_copy[FUZZ_MAX + 1], model[3 * (2 * FUZZ_MAX) + 64];
    static char theirs[6 * FUZZ_MAX + 65], ours[6 * FUZZ_MAX + 65];
    static uint8_t *base_end;
    if (size > FUZZ_MAX)
        return 0;
    if (base_end == NULL) {
        /* the base has a guard page of its own (fuzz_place's is the reference's) */
        size_t pages = FUZZ_MAX / FUZZ_PAGE + 1;
        uint8_t *map = mmap(NULL, (pages + 1) * FUZZ_PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (map == MAP_FAILED || mprotect(map + pages * FUZZ_PAGE, FUZZ_PAGE, PROT_NONE) != 0)
            abort();
        base_end = map + pages * FUZZ_PAGE;
    }
    static const char standard[] = "http://a/b/c/d;p?q";
    const uint8_t *line = memchr(data, '\n', size);
    const uint8_t *b = line ? data : (const uint8_t *)standard, *r = line ? line + 1 : data;
    size_t bn = line ? (size_t)(line - data) : sizeof standard - 1, rn = line ? size - bn - 1 : size;
    uint8_t *base = base_end - bn, *reference = fuzz_place(r, rn);
    memcpy(base, b, bn);
    uint64_t hash = fuzz_hash(data, size);

    /* ---- the resolving */
    size_t room = HTTPASM_URI_ROOM(bn, rn);
    if (room > FUZZ_OUT_MAX)
        return 0;
    uint8_t *out = fuzz_out(room);
    written w = { .p = model };
    memcpy(base_copy, b, bn);
    memcpy(reference_copy, r, rn);
    parts bp = split(base_copy, bn, 0), rp = split(reference_copy, rn, is_http(bp.scheme));
    int64_t expected = resolve(&w, bp, rp, 0) ? (int64_t)w.n : -1;
    int64_t n = httpasm_uri_resolve(out, room, base, bn, reference, rn);
    FUZZ_CHECK(n == expected && (n < 0 || memcmp(out, model, (size_t)n) == 0), "resolved to %lld octets \"%.*s\", the RFC's %lld \"%.*s\"", (long long)n, n < 0 ? 0 : (int)n, out,
               (long long)expected, expected < 0 ? 0 : (int)expected, model);
    FUZZ_CHECK(httpasm_uri_resolve(out, room - 1, base, bn, reference, rn) == -2, "a room too small was taken");
    if (n > 0 && !w.rootless && !escaped_dot(b, bn) && !escaped_dot(r, rn) && memchr(b, '[', bn) == NULL && memchr(r, '[', rn) == NULL) {
        size_t m = by_uriparser(base, bn, reference, rn, theirs, (int)room);
        for (size_t i = 0; i < m && theirs[i] != ':'; i++)
            theirs[i] = (char)lower((uint8_t)theirs[i]);
        memcpy(ours, model, (size_t)n);
        size_t k = undotted(ours, (size_t)n), j = undotted(theirs, m);
        FUZZ_CHECK(m == 0 || (j == k && memcmp(theirs, ours, k) == 0), "resolved to \"%.*s\", uriparser's \"%.*s\"", (int)k, ours, (int)j, theirs);
    }

    /* ---- what follows */
    static const uint16_t statuses[] = { 300, 301, 302, 303, 307, 308, 302, 303, 304, 305, 299, 309, 200, 306 };
    httpasm_redirect got = {
        .uri = base, .location = reference, .next = out, .uri_length = (uint32_t)bn, .location_length = (uint32_t)rn, .next_capacity = (uint32_t)room,
        .flags = (uint32_t)(hash >> 8 & 3), .status = statuses[hash % (sizeof statuses / sizeof statuses[0])], .method = (uint16_t)((hash >> 16) % 10),
        .followed = (hash >> 24 & 7) == 0 ? (uint32_t)(hash >> 27 & 63) : 0, .most = (hash >> 33 & 3) == 0 ? (uint32_t)(hash >> 35 & 31) : 0,
        .next_length = 0xA5A5A5A5, .next_flags = 0xA5A5A5A5, .next_method = 0xA5A5, .next_port = 0xA5A5, .authority = 0xA5A5A5A5, .authority_length = 0xA5A5A5A5,
        .host_length = 0xA5A5A5A5, .target = 0xA5A5A5A5, .target_length = 0xA5A5A5A5, .reserved = 0xA5A5A5A5,
    };
    httpasm_redirect want = got;
    memcpy(base_copy, b, bn);
    memcpy(reference_copy, r, rn);
    int answer = httpasm_redirect_next(&got), right = follow(&want, base_copy, reference_copy, &w);
    FUZZ_CHECK(answer == right, "status %u, method %u: answered %d, not %d (next \"%.*s\")", got.status, got.method, answer, right, (int)w.n, model);
    FUZZ_CHECK(memcmp(&got, &want, sizeof got) == 0, "answer %d: next %u/%u octets, flags %#x/%#x, method %u/%u, port %u/%u, authority %u+%u/%u+%u, host %u/%u, target %u+%u/%u+%u", answer,
               got.next_length, want.next_length, got.next_flags, want.next_flags, got.next_method, want.next_method, got.next_port, want.next_port, got.authority, got.authority_length,
               want.authority, want.authority_length, got.host_length, want.host_length, got.target, got.target_length, want.target, want.target_length);
    FUZZ_CHECK(w.n == 0 || memcmp(out, model, w.n) == 0, "next \"%.*s\", not \"%.*s\"", (int)got.next_length, out, (int)w.n, model);
    if (rn < 64)
        FUZZ_CHECK(httpasm_redirect_keeps(&got, reference, rn) == keeps(got.next_flags, reference, rn), "\"%.*s\" under %#x", (int)rn, reference, got.next_flags);
    return 0;
}
