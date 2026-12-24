/*
 * credentials.c - fuzzes semantics/basic.asm and semantics/digest.asm (M5's client, C5): what a client answers a challenge with. The
 * input's lines (LF is no octet of any of them; a missing one is empty) are the random octets, the user name, the password, the
 * WWW-Authenticate value, the method, the request-target, the content, the Authentication-Info value, an origin and another target. In
 * the Authentication-Info value "@" stands for the proof that is due, "^" for the one that covers the content, "#" for the cnonce and
 * "$" for the nonce count: no fuzzer finds a digest by chance.
 * It requires at every CPU tier (fuzz.h) what a reference says that is written here from the RFCs' formulas, over auth.h's reader and
 * the library's one-shot hashes, which have tests of their own:
 *   - Basic: the text, octet for octet, in a room of exactly its length; what is refused; which targets its scope covers;
 *   - Digest: a challenge's strength, whether it says stale, the refusals; every text of a session - two requests, without a digest of
 *     the content and with one, then two of the session after a nextnonce, then one more of the first -, each count one more than the
 *     last, in a room of exactly the text's length, with nothing written and no count used in one an octet smaller;
 *   - the server's proof: the verdict, with the content's digest and without it; the next nonce: whether a session is made of it;
 *   - which targets a challenge's domain covers, a server's and a proxy's;
 *   - a session within the octets its size function says, refused with one less, and zeros all over once it is wiped;
 *   - no octet read outside an input: each sits against an inaccessible page.
 */
#include "auth.h"

enum { RANDOM, USER, PASSWORD, VALUE, METHOD, TARGET, CONTENT, INFO, ORIGIN, OTHER, LINES };

/* The most octets an Authentication-Info value has once its placeholders are filled in, and so any value's meaning. */
enum { VALUE_MOST = FUZZ_MAX + 64 };

/* An input's line, or a part of one. */
typedef struct piece {
    const uint8_t *p;
    size_t n;
} piece;

/* A text the reference puts together. */
typedef struct bytes {
    size_t n;
    uint8_t p[AUTH_ROOM];
} bytes;

static void add(bytes *b, const void *p, size_t n)
{
    if (n > sizeof b->p - b->n)
        abort();                                        /* (no input is long enough for it) */
    if (n != 0)
        memcpy(b->p + b->n, p, n);
    b->n += n;
}

static void adds(bytes *b, const char *s) { add(b, s, strlen(s)); }
static void addc(bytes *b, uint8_t c) { add(b, &c, 1); }

/* base64: RFC 4648 4's text of n octets, with padding. */
static void base64(bytes *b, const uint8_t *p, size_t n)
{
    static const char set[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    for (size_t i = 0; i < n; i += 3) {
        uint32_t group = (uint32_t)p[i] << 16 | (i + 1 < n ? (uint32_t)p[i + 1] << 8 : 0) | (i + 2 < n ? p[i + 2] : 0);
        addc(b, (uint8_t)set[group >> 18]);
        addc(b, (uint8_t)set[group >> 12 & 63]);
        addc(b, i + 1 < n ? (uint8_t)set[group >> 6 & 63] : '=');
        addc(b, i + 2 < n ? (uint8_t)set[group & 63] : '=');
    }
}

/* ---- Digest's formulas (RFC 7616 3.4) ---- */

/* digest_of: H(p[0..n)) raw: hash 0 is MD5, 1 SHA-256, 2 SHA-512-256. Returns its octets. */
static size_t digest_of(int hash, const uint8_t *p, size_t n, uint8_t out[32])
{
    if (hash == 0)
        return httpasm_md5(p, n, out), 16;
    if (hash == 1)
        return httpasm_sha256(p, n, out), 32;
    return httpasm_sha512_256(p, n, out), 32;
}

/* digits: n octets in hexadecimal, small letters, a NUL behind them. */
static void digits(const uint8_t *p, size_t n, char *out)
{
    for (size_t i = 0; i < n; i++) {
        out[2 * i] = "0123456789abcdef"[p[i] >> 4];
        out[2 * i + 1] = "0123456789abcdef"[p[i] & 15];
    }
    out[2 * n] = 0;
}

static void hashed(int hash, const bytes *b, char out[65])
{
    uint8_t raw[32];
    digits(raw, digest_of(hash, b->p, b->n, raw), out);
}

/* What a challenge says, and the session it makes. A parameter's offsets are into `text`; the nonce has a text of its own, for a later
 * one comes out of an Authentication-Info value. */
typedef struct ref_session {
    const uint8_t *text, *nonce_text;
    ref_param given[10], nonce;
    int has[10], strength, stale, hash, session, userhash;
    uint32_t qop;
    char algorithm[24], cnonce[65], a1[65];
    piece user;
} ref_session;

/* ref_is: whether a parameter's value means a word, whatever its letters' case. */
static int ref_is(const uint8_t *v, const ref_param *p, const char *word)
{
    static uint8_t meant[VALUE_MOST];
    size_t n = ref_value(v, p, meant);
    return n == strlen(word) && strncasecmp((const char *)meant, word, n) == 0;
}

/* ref_qop: the options a qop value names, HTTPASM_DIGEST_*; *any: whether it names anything. */
static uint32_t ref_qop(const uint8_t *v, const ref_param *p, int *any)
{
    static uint8_t meant[VALUE_MOST];
    size_t n = ref_value(v, p, meant);
    uint32_t named = 0;
    *any = 0;
    for (size_t i = 0; i < n;) {
        size_t start = i;
        while (i < n && meant[i] != ',' && !ref_space(meant[i]))
            i++;
        *any |= i > start;
        if (i - start == 4 && strncasecmp((const char *)meant + start, "auth", 4) == 0)
            named |= HTTPASM_DIGEST_AUTH;
        if (i - start == 8 && strncasecmp((const char *)meant + start, "auth-int", 8) == 0)
            named |= HTTPASM_DIGEST_AUTH_INT;
        i++;
    }
    return named;
}

/* ref_read_challenge: what a Digest challenge's parameters say; ->strength is 0 when it cannot be answered. */
static void ref_read_challenge(ref_session *s, const uint8_t *text, size_t n)
{
    static const char *const names[] = { "MD5", "SHA-256", "SHA-512-256", "MD5-sess", "SHA-256-sess", "SHA-512-256-sess" };
    ref_param p;
    size_t at = 0;
    int answer, any = 0, twice = 0, known = 1;
    memset(s, 0, sizeof *s);
    s->text = s->nonce_text = text;
    while ((answer = ref_next(text, n, &at, &p)) == 1)
        if (p.id >= HTTPASM_AUTH_PARAM_REALM && p.id <= HTTPASM_AUTH_PARAM_USERHASH) {
            twice |= s->has[p.id];
            s->has[p.id] = 1;
            s->given[p.id] = p;
        }
    if (answer < 0 || twice || !s->has[HTTPASM_AUTH_PARAM_NONCE])
        return;
    s->nonce = s->given[HTTPASM_AUTH_PARAM_NONCE];
    if (s->has[HTTPASM_AUTH_PARAM_ALGORITHM]) {
        known = 0;
        for (int i = 0; i < 6; i++)
            if (ref_is(text, &s->given[HTTPASM_AUTH_PARAM_ALGORITHM], names[i])) {
                known = 1;
                s->hash = i % 3;
                s->session = i >= 3;
                s->algorithm[ref_value(text, &s->given[HTTPASM_AUTH_PARAM_ALGORITHM], (uint8_t *)s->algorithm)] = 0;
            }
    }
    if (s->has[HTTPASM_AUTH_PARAM_QOP])
        s->qop = ref_qop(text, &s->given[HTTPASM_AUTH_PARAM_QOP], &any);
    if (!known || (any && s->qop == 0) || (s->session && s->qop == 0))
        return;
    s->strength = s->hash == 0 ? 1 : 2;
    s->stale = s->has[HTTPASM_AUTH_PARAM_STALE] && ref_is(text, &s->given[HTTPASM_AUTH_PARAM_STALE], "true");
    s->userhash = s->has[HTTPASM_AUTH_PARAM_USERHASH] && ref_is(text, &s->given[HTTPASM_AUTH_PARAM_USERHASH], "true");
}

/* meaning: a parameter's value as it is meant, nothing where the challenge has none. */
static void meaning(bytes *b, const uint8_t *text, const ref_param *p)
{
    static uint8_t meant[VALUE_MOST];
    add(b, meant, ref_value(text, p, meant));
}

/* echo: a parameter's value between the DQUOTEs that a client puts round it: a quoted-string's as it came, another's with each "\"
 * quoted, and so a last one that quotes nothing. */
static void echo(bytes *b, const uint8_t *text, const ref_param *p)
{
    const uint8_t *v = text + p->value;
    for (size_t i = 0; i < p->value_length; i++) {
        addc(b, v[i]);
        if (v[i] == '\\') {
            int pair = p->quoted && i + 1 < p->value_length;
            addc(b, pair ? v[++i] : '\\');
        }
    }
}

/* ref_secret: the session's cnonce and H(A1). */
static void ref_secret(ref_session *s, piece user, piece password, const uint8_t *random, size_t random_length)
{
    static bytes b;
    s->user = user;
    b.n = 0;
    base64(&b, random, random_length < 48 ? random_length : 48);
    memcpy(s->cnonce, b.p, b.n);
    s->cnonce[b.n] = 0;
    b.n = 0;
    add(&b, user.p, user.n);
    addc(&b, ':');
    meaning(&b, s->text, &s->given[HTTPASM_AUTH_PARAM_REALM]);
    addc(&b, ':');
    add(&b, password.p, password.n);
    hashed(s->hash, &b, s->a1);
    if (s->session) {
        b.n = 0;
        adds(&b, s->a1);
        addc(&b, ':');
        meaning(&b, s->text, &s->given[HTTPASM_AUTH_PARAM_NONCE]);
        addc(&b, ':');
        adds(&b, s->cnonce);
        hashed(s->hash, &b, s->a1);
    }
}

/* ref_response: the response to one request (3.4.1); with no method what the server proves itself by (3.5). content: its digest's
 * digits, for auth-int. */
static void ref_response(const ref_session *s, piece method, piece target, uint32_t qop, uint32_t count, const char *content, char out[65])
{
    static bytes b;
    char a2[65], nc[10];
    b.n = 0;
    add(&b, method.p, method.n);
    addc(&b, ':');
    add(&b, target.p, target.n);
    if (qop == HTTPASM_DIGEST_AUTH_INT) {
        addc(&b, ':');
        adds(&b, content);
    }
    hashed(s->hash, &b, a2);
    b.n = 0;
    adds(&b, s->a1);
    addc(&b, ':');
    meaning(&b, s->nonce_text, &s->nonce);
    addc(&b, ':');
    if (qop != 0) {
        snprintf(nc, sizeof nc, "%08x", count);
        adds(&b, nc);
        addc(&b, ':');
        adds(&b, s->cnonce);
        adds(&b, qop == HTTPASM_DIGEST_AUTH ? ":auth:" : ":auth-int:");
    }
    adds(&b, a2);
    hashed(s->hash, &b, out);
}

/* ref_text: the credentials of one request. */
static void ref_text(bytes *b, const ref_session *s, piece method, piece target, uint32_t qop, uint32_t count, const char *content)
{
    static bytes name;
    char made[65];
    int extended = 0;
    b->n = 0;
    for (size_t i = 0; i < s->user.n; i++)
        extended |= s->user.p[i] >= 0x80;
    if (s->userhash) {
        name.n = 0;
        add(&name, s->user.p, s->user.n);
        addc(&name, ':');
        meaning(&name, s->text, &s->given[HTTPASM_AUTH_PARAM_REALM]);
        hashed(s->hash, &name, made);
        adds(b, "Digest username=\"");
        adds(b, made);
        adds(b, "\"");
    } else if (extended) {
        adds(b, "Digest username*=UTF-8''");
        for (size_t i = 0; i < s->user.n; i++) {
            char code[4];
            snprintf(code, sizeof code, "%%%02X", s->user.p[i]);
            if (ref_alnum(s->user.p[i]) || ref_in("!#$&+-.^_`|~", s->user.p[i]))
                addc(b, s->user.p[i]);
            else
                adds(b, code);
        }
    } else {
        adds(b, "Digest username=\"");
        for (size_t i = 0; i < s->user.n; i++) {
            if (s->user.p[i] == '"' || s->user.p[i] == '\\')
                addc(b, '\\');
            addc(b, s->user.p[i]);
        }
        adds(b, "\"");
    }
    adds(b, ", realm=\"");
    echo(b, s->text, &s->given[HTTPASM_AUTH_PARAM_REALM]);
    adds(b, "\", uri=\"");
    add(b, target.p, target.n);
    adds(b, "\"");
    if (s->has[HTTPASM_AUTH_PARAM_ALGORITHM]) {
        adds(b, ", algorithm=");
        adds(b, s->algorithm);
    }
    adds(b, ", nonce=\"");
    echo(b, s->nonce_text, &s->nonce);
    adds(b, "\"");
    if (qop != 0) {
        char nc[20];
        snprintf(nc, sizeof nc, ", nc=%08x", count);
        adds(b, nc);
        adds(b, ", cnonce=\"");
        adds(b, s->cnonce);
        adds(b, qop == HTTPASM_DIGEST_AUTH ? "\", qop=auth" : "\", qop=auth-int");
    }
    adds(b, ", response=\"");
    ref_response(s, method, target, qop, count, content, made);
    adds(b, made);
    adds(b, "\"");
    if (s->has[HTTPASM_AUTH_PARAM_OPAQUE]) {
        adds(b, ", opaque=\"");
        echo(b, s->text, &s->given[HTTPASM_AUTH_PARAM_OPAQUE]);
        adds(b, "\"");
    }
    if (s->userhash)
        adds(b, ", userhash=true");
}

/* ref_verify: httpasm_digest_verify's answer. content: the answer's content's digits, or NULL. */
static int ref_verify(const ref_session *s, piece target, uint32_t qop, uint32_t count, const char *content, const uint8_t *v, size_t n)
{
    ref_param p, proof, given[14];
    size_t at = 0;
    int seen[14] = { 0 }, twice = 0, any;
    char due[65], nc[10];
    static uint8_t meant[VALUE_MOST];
    memset(&proof, 0, sizeof proof);
    while (ref_next(v, n, &at, &p) == 1)
        if (p.id == HTTPASM_AUTH_PARAM_RSPAUTH || p.id == HTTPASM_AUTH_PARAM_CNONCE || p.id == HTTPASM_AUTH_PARAM_NC || p.id == HTTPASM_AUTH_PARAM_QOP) {
            twice |= seen[p.id];
            seen[p.id] = 1;
            given[p.id] = p;
        }
    if (!seen[HTTPASM_AUTH_PARAM_RSPAUTH])
        return 0;
    if (twice)
        return -HTTPASM_ERROR_AUTH_PROOF;
    if (seen[HTTPASM_AUTH_PARAM_QOP]) {
        uint32_t named = ref_qop(v, &given[HTTPASM_AUTH_PARAM_QOP], &any);
        if (qop == 0 || (named != HTTPASM_DIGEST_AUTH && named != HTTPASM_DIGEST_AUTH_INT))
            return -HTTPASM_ERROR_AUTH_PROOF;
        qop = named;
    }
    if (qop == HTTPASM_DIGEST_AUTH_INT && content == NULL)
        return -HTTPASM_ERROR_AUTH_CONTENT;
    if (qop != 0) {
        if (seen[HTTPASM_AUTH_PARAM_CNONCE] && (ref_value(v, &given[HTTPASM_AUTH_PARAM_CNONCE], meant) != strlen(s->cnonce) || memcmp(meant, s->cnonce, strlen(s->cnonce)) != 0))
            return -HTTPASM_ERROR_AUTH_PROOF;
        snprintf(nc, sizeof nc, "%08x", count);
        if (seen[HTTPASM_AUTH_PARAM_NC] && !ref_is(v, &given[HTTPASM_AUTH_PARAM_NC], nc))
            return -HTTPASM_ERROR_AUTH_PROOF;
    }
    ref_response(s, (piece){ 0 }, target, qop, count, content, due);
    return ref_is(v, &given[HTTPASM_AUTH_PARAM_RSPAUTH], due) ? 1 : -HTTPASM_ERROR_AUTH_PROOF;
}

/* ref_next_nonce: whether an Authentication-Info value names one other nonce, and which (*p). */
static int ref_next_nonce(const ref_session *s, const uint8_t *v, size_t n, ref_param *p)
{
    static bytes one, other;
    ref_param each;
    size_t at = 0;
    int found = 0;
    while (ref_next(v, n, &at, &each) == 1)
        if (each.id == HTTPASM_AUTH_PARAM_NEXTNONCE) {
            found++;
            *p = each;
        }
    if (found != 1)
        return 0;
    one.n = other.n = 0;
    meaning(&one, v, p);
    meaning(&other, s->nonce_text, &s->nonce);
    return one.n != other.n || memcmp(one.p, other.p, one.n) != 0;
}

/* ref_covers: whether a target begins with one of the URIs that a domain lists. */
static int ref_covers(const ref_session *s, int proxy, piece origin, piece target)
{
    static bytes list;
    list.n = 0;
    if (!proxy)
        meaning(&list, s->text, &s->given[HTTPASM_AUTH_PARAM_DOMAIN]);
    if (list.n == 0)
        return 1;
    for (size_t i = 0; i < list.n;) {
        if (ref_space(list.p[i])) {
            i++;
            continue;
        }
        size_t at = i;
        while (i < list.n && !ref_space(list.p[i]))
            i++;
        if (list.p[at] != '/') {
            if (i - at < origin.n || strncasecmp((const char *)list.p + at, (const char *)origin.p, origin.n) != 0)
                continue;
            /* (strncasecmp ends at a NUL that both have: no value holds one, so a NUL of the origin's is a difference) */
            at += origin.n;
            if (at < i && list.p[at] == ':') {
                unsigned long port = 0, own = origin.n >= 5 && origin.p[4] != ':' ? 443 : 80;
                size_t first = ++at;
                while (at < i && list.p[at] >= '0' && list.p[at] <= '9')
                    port = port > 65535 ? port : port * 10 + (list.p[at] - '0'), at++;
                if (at > first && port != own)
                    continue;
            }
            if (at == i)
                return 1;
            if (list.p[at] != '/')
                continue;
        } else if (at + 1 < i && list.p[at + 1] == '/') {
            continue;
        }
        if (i - at <= target.n && memcmp(list.p + at, target.p, i - at) == 0)
            return 1;
    }
    return 0;
}

/* ---- the library's side ---- */

/* The rooms of auth_room, a slot each. */
enum { IN_USER, IN_PASSWORD, IN_RANDOM, IN_VALUE, IN_TEXT, IN_METHOD, IN_TARGET, IN_ROOT, IN_CONTENT, IN_INFO, IN_ORIGIN, IN_OTHER, IN_DIGEST, OUT_TEXT, OUT_SESSION, OUT_NEXT };

enum { PAINT = 0xA5 };

/* painted: whether n octets still hold what paint left in them. */
static int painted(const uint8_t *p, size_t n)
{
    for (size_t i = 0; i < n; i++)
        if (p[i] != PAINT)
            return 0;
    return 1;
}

/* paint: a slot's room for n octets, each of them PAINT. */
static uint8_t *paint(int slot, size_t n)
{
    uint8_t *p = auth_room(slot, n);
    memset(p, PAINT, n);
    return p;
}

/* basic: Basic's three functions for a user name and a password. */
static void basic(piece user, piece password, piece target, piece other, size_t tier)
{
    static bytes joined, text;
    int64_t expected = 0;
    for (size_t i = 0; i < password.n; i++)
        if (password.p[i] < 0x20 || password.p[i] == 0x7F)
            expected = -HTTPASM_ERROR_AUTH_PASSWORD;
    for (size_t i = 0; i < user.n; i++)
        if (user.p[i] < 0x20 || user.p[i] == 0x7F || user.p[i] == ':')
            expected = -HTTPASM_ERROR_AUTH_USER;
    joined.n = text.n = 0;
    add(&joined, user.p, user.n);
    addc(&joined, ':');
    add(&joined, password.p, password.n);
    adds(&text, "Basic ");
    base64(&text, joined.p, joined.n);
    FUZZ_CHECK(httpasm_basic_text_length(user.n, password.n) == text.n, "tier %zu: a length of %zu for %zu octets", tier, httpasm_basic_text_length(user.n, password.n), text.n);
    uint8_t *out = paint(OUT_TEXT, text.n);
    int64_t answer = httpasm_basic_write(out, text.n, user.p, user.n, password.p, password.n);
    if (expected < 0)
        FUZZ_CHECK(answer == expected && painted(out, text.n), "tier %zu: basic_write answers %lld, not %lld, or wrote", tier, (long long)answer, (long long)expected);
    else
        FUZZ_CHECK(answer == (int64_t)text.n && memcmp(out, text.p, text.n) == 0, "tier %zu: basic_write answers %lld: %.*s", tier, (long long)answer, (int)text.n, out);
    out = paint(OUT_TEXT, text.n - 1);
    FUZZ_CHECK(httpasm_basic_write(out, text.n - 1, user.p, user.n, password.p, password.n) == 0 && painted(out, text.n - 1), "tier %zu: basic_write in too small a room", tier);
    /* the scope: up to the path's last "/" */
    size_t path = 0, scope = 0;
    while (path < target.n && target.p[path] != '?')
        path++;
    for (size_t i = 0; i < path; i++)
        if (target.p[i] == '/')
            scope = i + 1;
    int covered = target.n != 0 && target.p[0] == '/' && scope <= other.n && memcmp(target.p, other.p, scope) == 0;
    FUZZ_CHECK(httpasm_basic_covers(target.p, target.n, other.p, other.n) == covered, "tier %zu: basic_covers is not %d", tier, covered);
}

/* write_one: one request's credentials in a session, held to the reference's: too small a room first, which uses no count. Returns the
 * qop it was answered with; -1 where the server takes auth-int alone, and there is no content. */
static int write_one(httpasm_digest *session, const ref_session *s, piece method, piece target, const uint8_t *digest, const char *content, uint32_t *count, size_t tier)
{
    static bytes text;
    uint32_t qop = (s->qop & HTTPASM_DIGEST_AUTH_INT) != 0 && digest != NULL ? HTTPASM_DIGEST_AUTH_INT : s->qop & HTTPASM_DIGEST_AUTH;
    httpasm_digest_request request = { .method = method.p, .method_length = (uint32_t)method.n, .target = target.p, .target_length = (uint32_t)target.n,
                                       .content = digest, .count = 77, .qop = 77 };
    if (s->qop == HTTPASM_DIGEST_AUTH_INT && digest == NULL) {
        FUZZ_CHECK(httpasm_digest_write(session, &request, NULL, SIZE_MAX) == -HTTPASM_ERROR_AUTH_CONTENT && request.count == 77, "tier %zu: auth-int alone, and no digest", tier);
        return -1;
    }
    uint32_t due = qop == 0 ? 0 : ++*count;
    ref_text(&text, s, method, target, qop, due, content);
    size_t most = httpasm_digest_text_length(session, target.n);
    FUZZ_CHECK(text.n + ((s->qop & HTTPASM_DIGEST_AUTH_INT) != 0 && qop != HTTPASM_DIGEST_AUTH_INT ? 4 : 0) == most, "tier %zu: %zu octets, not %zu", tier, most, text.n);
    uint8_t *out = paint(OUT_TEXT, text.n - 1);
    FUZZ_CHECK(httpasm_digest_write(session, &request, out, text.n - 1) == 0 && painted(out, text.n - 1) && request.count == 77, "tier %zu: written into too small a room", tier);
    out = paint(OUT_TEXT, text.n);
    int64_t answer = httpasm_digest_write(session, &request, out, text.n);
    FUZZ_CHECK(answer == (int64_t)text.n && memcmp(out, text.p, text.n) == 0 && request.count == due && request.qop == qop,
               "tier %zu: %lld octets, count %u, qop %u: %.*s\nand not %zu, %u, %u: %.*s", tier, (long long)answer, request.count, request.qop, (int)text.n, out, text.n, due, qop,
               (int)text.n, text.p);
    return (int)qop;
}

/* rounded: the octets of the room for a session of n: up to seven more, which must stay as they are, for its alignment to eight. */
static size_t rounded(size_t n) { return (n + 7) & ~(size_t)7; }

/* wiped: wipes a session, and finds zeros where it was and paint behind it, in the size its function said. */
static void wiped(httpasm_digest *session, size_t size, size_t tier)
{
    const uint8_t *p = (const uint8_t *)session;
    size_t i = 0, end = rounded(size);
    httpasm_digest_wipe(session);
    while (i < end && p[i] == 0)
        i++;
    FUZZ_CHECK(painted(p + i, end - i), "tier %zu: octet %zu of a session of %zu holds something after the wipe", tier, i, size);
}

/* digest: a session's whole life for a challenge, held to the reference at one tier. */
static void digest(const piece *in, const ref_session *reference, const httpasm_challenge *given, int proxy, size_t tier)
{
    static bytes info;
    ref_session s = *reference, after;
    httpasm_challenge c = *given;
    c.flags |= proxy ? HTTPASM_CHALLENGE_PROXY : 0;
    FUZZ_CHECK(httpasm_digest_strength(&c) == s.strength && httpasm_digest_stale(&c) == s.stale, "tier %zu: strength %d, stale %d, not %d and %d", tier,
               httpasm_digest_strength(&c), httpasm_digest_stale(&c), s.strength, s.stale);
    piece user = in[USER], password = in[PASSWORD], random = in[RANDOM], method = in[METHOD], target = in[TARGET], content = in[CONTENT];
    size_t size = httpasm_digest_size(&c, user.n);
    int expected = s.strength == 0 ? -HTTPASM_ERROR_AUTH_CHALLENGE : 0;
    for (size_t i = 0; i < user.n; i++)
        if (expected == 0 && (user.p[i] < 0x20 || user.p[i] == 0x7F || user.p[i] == ':'))
            expected = -HTTPASM_ERROR_AUTH_USER;
    httpasm_digest *session = (httpasm_digest *)paint(OUT_SESSION, rounded(size));
    int answer = httpasm_digest_init(session, size, &c, user.p, user.n, password.p, password.n, random.p, random.n);
    FUZZ_CHECK(answer == expected && painted((uint8_t *)session + size, rounded(size) - size), "tier %zu: digest_init answers %d, not %d, or wrote too far", tier, answer, expected);
    if (expected != 0) {
        FUZZ_CHECK(painted((uint8_t *)session, size), "tier %zu: refused, and written all the same", tier);
        return;
    }
    httpasm_digest *next = (httpasm_digest *)paint(OUT_NEXT, rounded(size));
    FUZZ_CHECK(httpasm_digest_init(next, size - 1, &c, user.p, user.n, password.p, password.n, random.p, random.n) == -HTTPASM_ERROR_AUTH_MEMORY
                   && httpasm_digest_init(next, size, &c, user.p, user.n, password.p, password.n, random.p, HTTPASM_DIGEST_RANDOM - 1) == -HTTPASM_ERROR_AUTH_MEMORY
                   && painted((uint8_t *)next, rounded(size)),
               "tier %zu: a session in too little memory, or of too few random octets", tier);
    FUZZ_CHECK(httpasm_digest_qop(session) == s.qop, "tier %zu: qop %u, not %u", tier, httpasm_digest_qop(session), s.qop);

    /* the content's digest, in two pieces */
    uint8_t raw[32];
    char body[65];
    size_t octets = digest_of(s.hash, content.p, content.n, raw);
    digits(raw, octets, body);
    httpasm_sha512_ctx h;
    uint8_t *made = auth_room(IN_DIGEST, octets);
    httpasm_digest_content_init(session, &h);
    httpasm_digest_content_update(session, &h, content.p, content.n / 3);
    httpasm_digest_content_update(session, &h, content.p + content.n / 3, content.n - content.n / 3);
    httpasm_digest_content_final(session, &h, made);
    FUZZ_CHECK(memcmp(made, raw, octets) == 0, "tier %zu: another digest of the content", tier);

    /* a target that is none, then one */
    int bad = target.n == 0;
    for (size_t i = 0; i < target.n; i++)
        bad |= !(ref_alnum(target.p[i]) || ref_in("-._~!$&'()*+,;=:@/?%[]", target.p[i]));
    if (bad) {
        httpasm_digest_request request = { .method = method.p, .method_length = (uint32_t)method.n, .target = target.p, .target_length = (uint32_t)target.n, .content = made, .count = 77 };
        FUZZ_CHECK(httpasm_digest_write(session, &request, NULL, SIZE_MAX) == -HTTPASM_ERROR_TARGET && request.count == 77, "tier %zu: a target that is none", tier);
        target = (piece){ auth_place(IN_ROOT, (const uint8_t *)"/", 1), 1 };
    }
    uint32_t count = 0;
    int qop = write_one(session, &s, method, target, NULL, NULL, &count, tier);
    qop = write_one(session, &s, method, target, made, body, &count, tier);

    /* what the server says to the second */
    char due[65], integrity[65], nc[10];
    ref_response(&s, (piece){ 0 }, target, (uint32_t)qop, count, body, due);
    ref_response(&s, (piece){ 0 }, target, HTTPASM_DIGEST_AUTH_INT, count, body, integrity);
    snprintf(nc, sizeof nc, "%08x", count);
    info.n = 0;
    for (size_t i = 0; i < in[INFO].n && info.n < FUZZ_MAX; i++) {
        uint8_t o = in[INFO].p[i];
        if (o == '@' || o == '^' || o == '#' || o == '$')
            adds(&info, o == '@' ? due : o == '^' ? integrity : o == '#' ? s.cnonce : nc);
        else
            addc(&info, o);
    }
    const uint8_t *value = auth_place(IN_INFO, info.p, info.n);
    httpasm_digest_request request = { .method = NULL, .method_length = 5, .target = target.p, .target_length = (uint32_t)target.n, .count = count, .qop = (uint32_t)qop };
    for (int with = 0; with < 2; with++) {
        request.content = with ? made : NULL;
        int verdict = httpasm_digest_verify(session, &request, value, info.n);
        expected = ref_verify(&s, target, (uint32_t)qop, count, with ? body : NULL, info.p, info.n);
        FUZZ_CHECK(verdict == expected, "tier %zu: digest_verify answers %d, not %d: %.*s", tier, verdict, expected, (int)info.n, info.p);
    }

    /* the nonce it names for later */
    after = s;
    after.nonce_text = info.p;
    expected = ref_next_nonce(&s, info.p, info.n, &after.nonce);
    size_t next_size = httpasm_digest_next_size(session, info.n);
    next = (httpasm_digest *)paint(OUT_NEXT, rounded(next_size));
    answer = httpasm_digest_next(session, value, info.n, next, next_size);
    FUZZ_CHECK(answer == expected && painted((uint8_t *)next + next_size, rounded(next_size) - next_size), "tier %zu: digest_next answers %d, not %d, or wrote too far", tier, answer, expected);
    if (answer == 0) {
        FUZZ_CHECK(painted((uint8_t *)next, next_size), "tier %zu: no next session, and written all the same", tier);
    } else {
        uint32_t later = 0;
        write_one(next, &after, method, target, made, body, &later, tier);
        write_one(next, &after, method, target, NULL, NULL, &later, tier);
        wiped(next, next_size, tier);
        next = (httpasm_digest *)paint(OUT_NEXT, rounded(next_size));
        FUZZ_CHECK(httpasm_digest_next(session, value, info.n, next, next_size - 1) == -HTTPASM_ERROR_AUTH_MEMORY && painted((uint8_t *)next, next_size), "tier %zu: a next session in too little memory", tier);
    }
    write_one(session, &s, method, target, NULL, NULL, &count, tier);
    expected = ref_covers(&s, proxy, in[ORIGIN], in[OTHER]);
    FUZZ_CHECK(httpasm_digest_covers(session, in[ORIGIN].p, in[ORIGIN].n, in[OTHER].p, in[OTHER].n) == expected, "tier %zu: digest_covers is not %d", tier, expected);
    wiped(session, size, tier);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static const int slots[LINES] = { IN_RANDOM, IN_USER, IN_PASSWORD, IN_VALUE, IN_METHOD, IN_TARGET, IN_CONTENT, IN_INFO, IN_ORIGIN, IN_OTHER };
    static ref_session reference;
    piece in[LINES];
    if (size > FUZZ_MAX)
        return 0;
    for (size_t i = 0, at = 0; i < LINES; i++) {
        const uint8_t *end = at < size ? memchr(data + at, '\n', size - at) : NULL;
        size_t n = at >= size ? 0 : i + 1 == LINES || end == NULL ? size - at : (size_t)(end - (data + at));
        in[i] = (piece){ auth_place(slots[i], n != 0 ? data + at : data, n), n };      /* (a missing one: no octets, at a page all the same) */
        at += n + 1;
    }
    if (in[RANDOM].n < HTTPASM_DIGEST_RANDOM) {
        /* too few random octets are made up for: digest() sees to it that so few are refused */
        uint8_t random[HTTPASM_DIGEST_RANDOM];
        memset(random, 'r', sizeof random);
        if (in[RANDOM].n != 0)
            memcpy(random, in[RANDOM].p, in[RANDOM].n);
        in[RANDOM] = (piece){ auth_place(IN_RANDOM, random, sizeof random), sizeof random };
    }

    /* the value's first Digest challenge; where it has none, the whole value as the text of one, though no reader would say so */
    httpasm_challenge c = { .scheme = in[VALUE].p, .text = in[VALUE].p, .text_length = (uint32_t)in[VALUE].n, .id = HTTPASM_AUTH_DIGEST };
    size_t offset = 0;
    httpasm_challenge each;
    while (httpasm_challenge_next(in[VALUE].p, in[VALUE].n, &offset, &each) == 1)
        if (each.id == HTTPASM_AUTH_DIGEST && each.text != NULL && (each.flags & HTTPASM_CHALLENGE_TOKEN68) == 0) {
            c = each;
            break;
        }
    c.text = auth_place(IN_TEXT, c.text, c.text_length);
    httpasm_cpu_limit(HTTPASM_CPU_CAP_V1);
    ref_read_challenge(&reference, c.text, c.text_length);
    if (reference.strength != 0)
        ref_secret(&reference, in[USER], in[PASSWORD], in[RANDOM].p, in[RANDOM].n);
    for (size_t t = 0; t < FUZZ_TIERS; t++) {
        httpasm_cpu_limit(fuzz_caps[t]);
        basic(in[USER], in[PASSWORD], in[TARGET], in[OTHER], t);
        digest(in, &reference, &c, 0, t);
        digest(in, &reference, &c, 1, t);
    }
    httpasm_cpu_limit(HTTPASM_CPU_CAP_V4);
    return 0;
}
