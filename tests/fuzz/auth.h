/*
 * auth.h - the reference reader of HTTP authentication's fields that challenge.c and credentials.c hold the library to (M5's client,
 * C5): RFC 9110 11's grammar and the leniencies that httpasm.h documents, over the same octets, written apart from
 * semantics/challenge.asm. It cuts a value into its words first and reads those, where the assembly walks the octets once.
 */
#ifndef HTTPASM_FUZZ_AUTH_H
#define HTTPASM_FUZZ_AUTH_H

#include "fuzz.h"

#include <strings.h>

/* The most octets of a room, and how many rooms there are. */
enum { AUTH_ROOM = 512 * 1024, AUTH_ROOMS = 20 };

/* auth_room: room for n octets, at most AUTH_ROOM, whose end is an inaccessible page: one for each slot, mapped once and used again, with
 * what an earlier use left there still in it. Aborts when it cannot be mapped (no fuzzing then). */
static inline uint8_t *auth_room(int slot, size_t n)
{
    static uint8_t *ends[AUTH_ROOMS];
    if (n > AUTH_ROOM)
        abort();
    if (ends[slot] == NULL) {
        uint8_t *map = mmap(NULL, AUTH_ROOM + FUZZ_PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (map == MAP_FAILED || mprotect(map + AUTH_ROOM, FUZZ_PAGE, PROT_NONE) != 0)
            abort();
        ends[slot] = map + AUTH_ROOM;
    }
    return ends[slot] - n;
}

/* auth_place: a copy of p[0..n) in a slot's room: its last octet is the last one that can be read. */
static inline const uint8_t *auth_place(int slot, const uint8_t *p, size_t n)
{
    uint8_t *room = auth_room(slot, n);
    if (n != 0)
        memcpy(room, p, n);
    return room;
}

static inline int ref_alnum(uint8_t c) { return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'); }
static inline int ref_in(const char *set, uint8_t c) { return c != 0 && strchr(set, c) != NULL; }
static inline int ref_tchar(uint8_t c) { return ref_alnum(c) || ref_in("!#$%&'*+-.^_`|~", c); }
static inline int ref_token68(uint8_t c) { return ref_alnum(c) || ref_in("-._~+/", c); }
static inline int ref_space(uint8_t c) { return c == ' ' || c == '\t'; }
static inline int ref_control(uint8_t c) { return (c < 0x20 && c != '\t') || c == 0x7F; }

/* A word of a value: what stands at one place of it. */
enum ref_kind { REF_END, REF_SPACE, REF_COMMA, REF_TOKEN, REF_QUOTED, REF_OTHER, REF_BROKEN };

/* ref_word: the word at v[at..n), its octets in *length. A quoted-string that never closes, and an octet that no field value may
 * hold, are REF_BROKEN. */
static inline enum ref_kind ref_word(const uint8_t *v, size_t n, size_t at, size_t *length)
{
    size_t i = at;
    *length = 1;
    if (at >= n)
        return *length = 0, REF_END;
    if (ref_space(v[at])) {
        while (i < n && ref_space(v[i]))
            i++;
        return *length = i - at, REF_SPACE;
    }
    if (v[at] == ',')
        return REF_COMMA;
    if (ref_tchar(v[at])) {
        while (i < n && ref_tchar(v[i]))
            i++;
        return *length = i - at, REF_TOKEN;
    }
    if (ref_control(v[at]))
        return REF_BROKEN;
    if (v[at] != '"')
        return REF_OTHER;
    for (i = at + 1; i < n; i++) {
        if (ref_control(v[i]))
            return REF_BROKEN;
        if (v[i] == '"')
            return *length = i + 1 - at, REF_QUOTED;
        /* a "\" takes the next octet with it - but for the DQUOTE that is the last octet of all */
        if (v[i] == '\\' && i + 2 < n) {
            i++;
            if (ref_control(v[i]))
                return REF_BROKEN;
        }
    }
    return REF_BROKEN;
}

/* ref_skip: past the whitespace at v[at..n). */
static inline size_t ref_skip(const uint8_t *v, size_t n, size_t at)
{
    while (at < n && ref_space(v[at]))
        at++;
    return at;
}

/* A parameter as the reference reads it: offsets into the value. */
typedef struct ref_param {
    size_t name, name_length, value, value_length;
    int quoted, escaped, id;
} ref_param;

/* ref_named: the index of a name in a list (whatever its letters' case), or 0: the list's first entry is none. */
static inline int ref_named(const uint8_t *p, size_t n, const char *const *names, int count)
{
    for (int i = 1; i < count; i++)
        if (strlen(names[i]) == n && strncasecmp((const char *)p, names[i], n) == 0)
            return i;
    return 0;
}

static const char *const ref_params[] = { "", "realm", "domain", "nonce", "opaque", "stale", "algorithm", "qop", "charset", "userhash",
                                          "nextnonce", "rspauth", "cnonce", "nc" };

/* ref_param_at: the parameter at v[*at..n), when a name with an "=" behind it stands there: 1, *at past it; 0 when none does; -1 when
 * its value cannot be read. */
static inline int ref_param_at(const uint8_t *v, size_t n, size_t *at, ref_param *p)
{
    size_t length;
    if (ref_word(v, n, *at, &length) != REF_TOKEN)
        return 0;
    size_t i = ref_skip(v, n, *at + length);
    if (i >= n || v[i] != '=')
        return 0;
    memset(p, 0, sizeof *p);
    p->name = *at;
    p->name_length = length;
    p->id = ref_named(v + *at, length, ref_params, 14);
    i = ref_skip(v, n, i + 1);
    if (i < n && v[i] == '"') {
        if (ref_word(v, n, i, &length) != REF_QUOTED)
            return -1;
        p->quoted = 1;
        p->value = i + 1;
        p->value_length = length - 2;
        for (size_t j = p->value; j + 1 < p->value + p->value_length; j++)
            if (v[j] == '\\')
                p->escaped = 1;
        *at = i + length;
        return 1;
    }
    p->value = i;
    while (i < n && !ref_space(v[i]) && !ref_control(v[i]) && v[i] != ',' && v[i] != '"')
        i++;
    p->value_length = i - p->value;
    *at = i;
    return 1;
}

/* ref_value: a parameter's value as it is meant, into out (as long as the value at least); returns its octets. */
static inline size_t ref_value(const uint8_t *v, const ref_param *p, uint8_t *out)
{
    size_t o = 0;
    for (size_t i = 0; i < p->value_length; i++) {
        if (p->quoted && v[p->value + i] == '\\' && i + 1 < p->value_length)
            i++;
        out[o++] = v[p->value + i];
    }
    return o;
}

/* ref_next: the next parameter of v[*at..n), whatever says nothing passed over: 1, 0 the end, -1 where nothing can be read, *at then
 * where that begins. */
static inline int ref_next(const uint8_t *v, size_t n, size_t *at, ref_param *p)
{
    for (;;) {
        size_t length;
        enum ref_kind kind = ref_word(v, n, *at, &length);
        if (kind == REF_END || kind == REF_BROKEN)
            return kind == REF_END ? 0 : -1;
        int found = ref_param_at(v, n, at, p);
        if (found != 0)
            return found;
        *at += length;
    }
}

/* A challenge as the reference reads it: offsets into the value. */
typedef struct ref_challenge {
    size_t scheme, scheme_length, text, text_length;
    int has_text, token68, id;
} ref_challenge;

/* ref_challenge_at: the next challenge of v[*at..n): 1, *at past it; 0 the end; -1 where nothing can be read, *at then at that member. */
static inline int ref_challenge_at(const uint8_t *v, size_t n, size_t *at, ref_challenge *c)
{
    static const char *const schemes[] = { "", "basic", "digest", "ntlm", "negotiate" };
    size_t length, i = *at;
    memset(c, 0, sizeof *c);
    while (i < n && (ref_space(v[i]) || v[i] == ','))
        i++;
    *at = i;
    if (i == n)
        return 0;
    if (ref_word(v, n, i, &length) != REF_TOKEN)
        return -1;
    int scheme = ref_named(v + i, length, schemes, 5);
    c->scheme = i;
    c->scheme_length = length;
    c->id = scheme == 0 ? 0 : 1 << (scheme - 1);
    i += length;
    size_t behind = ref_skip(v, n, i);
    if (behind == n || v[behind] == ',')
        return *at = behind, 1;
    if (behind == i)
        return -1;
    c->has_text = 1;
    c->text = i = behind;
    /* a token68, unless a parameter follows the comma behind it */
    size_t j = i;
    while (j < n && ref_token68(v[j]))
        j++;
    if (j > i) {
        while (j < n && v[j] == '=')
            j++;
        size_t end = ref_skip(v, n, j), next = end;
        while (next < n && (ref_space(v[next]) || v[next] == ','))
            next++;
        int more = 0;
        if (next > end && ref_word(v, n, next, &length) == REF_TOKEN) {
            size_t equals = ref_skip(v, n, next + length);
            more = equals < n && v[equals] == '=';
        }
        if (end == n || (v[end] == ',' && !more)) {
            c->token68 = 1;
            c->text_length = j - i;
            return *at = end, 1;
        }
    }
    /* parameters, up to a comma that a word without an "=" follows */
    size_t last = i;                                    /* past the last octet that is the challenge's */
    int comma = 0;
    for (;;) {
        ref_param p;
        size_t start = i;
        enum ref_kind kind = ref_word(v, n, i, &length);
        if (kind == REF_BROKEN)
            return -1;
        if (kind == REF_END)
            break;
        if (kind == REF_SPACE || kind == REF_COMMA) {
            comma |= kind == REF_COMMA;
            i += length;
            continue;
        }
        int found = ref_param_at(v, n, &i, &p);
        if (found < 0)
            return -1;
        if (found == 0) {
            if (comma && kind == REF_TOKEN)
                break;
            i = start + length;
            last = i;
        } else {
            last = i;
            if (!p.quoted && p.value_length == 0)       /* "a= ": what follows the "=" is nobody's */
                while (v[last - 1] != '=')
                    last--;
        }
        comma = 0;
    }
    c->text_length = last - c->text;
    return *at = i, 1;
}

#endif
