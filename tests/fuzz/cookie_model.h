/*
 * cookie_model.h - RFC 6265's section 5 written in C from its text, for the cookie fuzzers to compare the assembly with (cookie.c:
 * semantics/cookie.asm's grammar; cookies.c: src/HttpAsm/cookies.asm's store): 5.1.1's dates, 5.1.3's and 5.1.4's matches, 5.2's
 * set-cookie-string, with what httpasm.h adds. Plain on purpose: octet by octet, nothing kept from one step to the next.
 */
#ifndef HTTPASM_COOKIE_MODEL_H
#define HTTPASM_COOKIE_MODEL_H

#include "fuzz.h"

/* A piece of the input. */
typedef struct { const uint8_t *p; size_t n; } piece;

static int cm_digit(uint8_t c) { return c >= '0' && c <= '9'; }
static uint8_t cm_lower(uint8_t c) { return c >= 'A' && c <= 'Z' ? c | 0x20 : c; }

/* cm_same: whether two texts are one, their letters' case aside; cm_is: whether a text is a word, so. */
static int cm_same(piece a, piece b)
{
    if (a.n != b.n)
        return 0;
    for (size_t i = 0; i < a.n; i++)
        if (cm_lower(a.p[i]) != cm_lower(b.p[i]))
            return 0;
    return 1;
}
static int cm_is(piece a, const char *word) { return cm_same(a, (piece){ (const uint8_t *)word, strlen(word) }); }

/* cm_trim: without WSP at its ends. */
static piece cm_trim(piece a)
{
    while (a.n > 0 && (a.p[0] == ' ' || a.p[0] == '\t'))
        a.p++, a.n--;
    while (a.n > 0 && (a.p[a.n - 1] == ' ' || a.p[a.n - 1] == '\t'))
        a.n--;
    return a;
}

/* cm_digits: a token's leading digits, least to most of them and no digit behind; 0 when it has others. *value: what they say. */
static size_t cm_digits(piece t, size_t least, size_t most, int *value)
{
    size_t n = 0;
    *value = 0;
    while (n < t.n && cm_digit(t.p[n])) {
        if (n < 5)
            *value = *value * 10 + (t.p[n] - '0');
        n++;
    }
    return n >= least && n <= most ? n : 0;
}

/* cm_leap, cm_days: the Gregorian calendar. */
static int cm_leap(int year) { return (year % 4 == 0 && year % 100 != 0) || year % 400 == 0; }
static int cm_days(int year, int month)
{
    static const int days[] = { 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
    return days[month - 1] + (month == 2 && cm_leap(year));
}

/* cm_date: 5.1.1. Returns 1 with the date in *time (ms since 1970), or 0. */
static int cm_date(piece text, int64_t *time)
{
    static const char *const months[] = { "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec" };
    int hour = -1, minute = 0, second = 0, day = -1, month = -1, year = -1;
    for (size_t i = 0; i < text.n;) {
        uint8_t c = text.p[i];
        if (c == 0x09 || (c >= 0x20 && c <= 0x2F) || (c >= 0x3B && c <= 0x40) || (c >= 0x5B && c <= 0x60) || (c >= 0x7B && c <= 0x7E)) {
            i++;
            continue;
        }
        size_t end = i;
        while (end < text.n) {
            c = text.p[end];
            if (c == 0x09 || (c >= 0x20 && c <= 0x2F) || (c >= 0x3B && c <= 0x40) || (c >= 0x5B && c <= 0x60) || (c >= 0x7B && c <= 0x7E))
                break;
            end++;
        }
        piece token = { text.p + i, end - i };
        i = end;
        if (hour < 0) {
            int h, m, s;
            size_t a = cm_digits(token, 1, 2, &h);
            if (a && a < token.n && token.p[a] == ':') {
                piece rest = { token.p + a + 1, token.n - a - 1 };
                size_t b = cm_digits(rest, 1, 2, &m);
                if (b && b < rest.n && rest.p[b] == ':') {
                    piece last = { rest.p + b + 1, rest.n - b - 1 };
                    if (cm_digits(last, 1, 2, &s)) {
                        hour = h, minute = m, second = s;
                        continue;
                    }
                }
            }
        }
        int v;
        if (day < 0 && cm_digits(token, 1, 2, &v)) {
            day = v;
            continue;
        }
        if (month < 0 && token.n >= 3) {
            for (int m = 0; m < 12 && month < 0; m++)
                if (cm_is((piece){ token.p, 3 }, months[m]))
                    month = m + 1;
            if (month > 0)
                continue;
        }
        if (year < 0 && cm_digits(token, 2, 4, &v))
            year = v;
    }
    if (hour < 0 || day < 0 || month < 0 || year < 0)
        return 0;
    if (year >= 70 && year <= 99)
        year += 1900;
    else if (year <= 69)
        year += 2000;
    if (day < 1 || day > 31 || year < 1601 || hour > 23 || minute > 59 || second > 59 || day > cm_days(year, month))
        return 0;
    int64_t days = day - 1;
    for (int m = 1; m < month; m++)
        days += cm_days(year, m);
    for (int y = 1970; y < year; y++)
        days += 365 + cm_leap(y);
    for (int y = year; y < 1970; y++)
        days -= 365 + cm_leap(y);
    *time = (((days * 24 + hour) * 60 + minute) * 60 + second) * 1000;
    return 1;
}

/* cm_address: whether a host is an address: an IP-literal, or a name whose last label (a "." behind it passed over) is a number. */
static int cm_address(piece host)
{
    if (host.n > 0 && host.p[0] == '[')
        return 1;
    if (host.n > 0 && host.p[host.n - 1] == '.')
        host.n--;
    size_t at = host.n;
    while (at > 0 && host.p[at - 1] != '.')
        at--;
    piece label = { host.p + at, host.n - at };
    if (label.n >= 2 && label.p[0] == '0' && (label.p[1] | 0x20) == 'x') {
        for (size_t i = 2; i < label.n; i++)
            if (!cm_digit(label.p[i]) && !((label.p[i] | 0x20) >= 'a' && (label.p[i] | 0x20) <= 'f'))
                return 0;
        return 1;
    }
    for (size_t i = 0; i < label.n; i++)
        if (!cm_digit(label.p[i]))
            return 0;
    return label.n > 0;
}

/* cm_domain_match: 5.1.3. cm_path_match: 5.1.4. */
static int cm_domain_match(piece host, piece domain)
{
    if (domain.n == 0 || host.n < domain.n)
        return 0;
    size_t before = host.n - domain.n;
    if (!cm_same((piece){ host.p + before, domain.n }, domain))
        return 0;
    return before == 0 || (host.p[before - 1] == '.' && !cm_address(host));
}
static int cm_path_match(piece path, piece cookie)
{
    if (path.n < cookie.n || (cookie.n > 0 && memcmp(path.p, cookie.p, cookie.n) != 0))
        return 0;
    return path.n == cookie.n || path.p[cookie.n] == '/' || (cookie.n > 0 && cookie.p[cookie.n - 1] == '/');
}

/* cm_path: a target's path; what does not begin with "/" is "/". cm_default_path: 5.1.4. */
static piece cm_path(piece target)
{
    if (target.n == 0 || target.p[0] != '/')
        return (piece){ (const uint8_t *)"/", 1 };
    size_t n = 0;
    while (n < target.n && target.p[n] != '?')
        n++;
    return (piece){ target.p, n };
}
static piece cm_default_path(piece target)
{
    piece path = cm_path(target);
    size_t slash = path.n;
    while (path.p[slash - 1] != '/')
        slash--;
    return slash == 1 ? (piece){ path.p, 1 } : (piece){ path.p, slash - 1 };
}

/* A set-cookie-string as 5.2 reads it and 5.3 weighs it: the last of an attribute, Max-Age before Expires. */
typedef struct { piece name, value, domain, path; int64_t expires; uint32_t flags; } cm_cookie;

/* cm_read: 5.2. Returns HTTPASM_SET_COOKIE_KEPT, _MALFORMED or _CONTROL. */
static int cm_read(piece value, int64_t now, cm_cookie *c)
{
    memset(c, 0, sizeof *c);
    for (size_t i = 0; i < value.n; i++)
        if ((value.p[i] < 0x20 && value.p[i] != '\t') || value.p[i] == 0x7F)
            return HTTPASM_SET_COOKIE_CONTROL;
    int64_t max_age = 0, date = 0;
    int aged = 0, dated = 0;
    size_t at = 0;
    for (int first = 1; first || at < value.n; first = 0) {
        at += !first;                                               /* the ";" */
        size_t end = at;
        while (end < value.n && value.p[end] != ';')
            end++;
        size_t equals = at;
        while (equals < end && value.p[equals] != '=')
            equals++;
        piece name = cm_trim((piece){ value.p + at, equals - at });
        piece v = equals < end ? cm_trim((piece){ value.p + equals + 1, end - equals - 1 }) : (piece){ value.p + end, 0 };
        at = end;
        if (first) {
            if (equals == end || name.n == 0)
                return HTTPASM_SET_COOKIE_MALFORMED;
            c->name = name;
            c->value = v;
        } else if (cm_is(name, "expires")) {
            dated |= cm_date(v, &date);
        } else if (cm_is(name, "max-age")) {
            size_t minus = v.n > 0 && v.p[0] == '-', i = minus;
            __int128 delta = 0;
            for (; i < v.n && cm_digit(v.p[i]); i++)
                if (delta < ((__int128)1 << 100))
                    delta = delta * 10 + (v.p[i] - '0');
            if (i == v.n && i > minus) {
                aged = 1;
                __int128 until = delta * 1000 + now;
                max_age = minus || delta == 0 ? INT64_MIN : until > HTTPASM_COOKIE_NEVER ? HTTPASM_COOKIE_NEVER : (int64_t)until;
            }
        } else if (cm_is(name, "domain")) {
            if (v.n > 0)
                c->domain = v.p[0] == '.' ? (piece){ v.p + 1, v.n - 1 } : v;
        } else if (cm_is(name, "path")) {
            c->path = v.n > 0 && v.p[0] == '/' ? v : (piece){ NULL, 0 };
        } else if (cm_is(name, "secure")) {
            c->flags |= HTTPASM_COOKIE_SECURE;
        } else if (cm_is(name, "httponly")) {
            c->flags |= HTTPASM_COOKIE_HTTP_ONLY;
        } else if (cm_is(name, "samesite")) {
            c->flags &= ~(uint32_t)HTTPASM_COOKIE_SAME_SITE;
            c->flags |= cm_is(v, "lax") ? HTTPASM_COOKIE_SAME_SITE_LAX : cm_is(v, "strict") ? HTTPASM_COOKIE_SAME_SITE_STRICT : cm_is(v, "none") ? HTTPASM_COOKIE_SAME_SITE_NONE : 0;
        }
    }
    c->expires = aged ? max_age : dated ? date : HTTPASM_COOKIE_NEVER;
    c->flags |= aged || dated ? HTTPASM_COOKIE_PERSISTENT : 0;
    return HTTPASM_SET_COOKIE_KEPT;
}

#endif
