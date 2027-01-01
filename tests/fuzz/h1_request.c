/*
 * h1_request.c - fuzzes httpasm_h1_parse_request, HTTP/1.1's request-head parser (RFC 9112
 * sections 2-6), the first code an attacker's octets reach.
 *
 * For every input, at every CPU tier (fuzz.h), it requires:
 *   - the result's form: the head's length (at most the input's), 0 (incomplete), or one of the
 *     documented statuses (-400, -414, -417, -431, -501, -505) with request.error set;
 *   - for a parsed head: every pointer the request and its fields hold lies inside the head;
 *     every field name is a token and every field value holds only octets a value may hold,
 *     checked again through the library's own C ABI (httpasm_token_length,
 *     httpasm_field_value_scan); the version is 1.0 or 1.1; head_length is the result;
 *   - resumption: the input arriving in two to five reads (cut where its hash says, fuzz.h),
 *     each parse resuming from the scan_from the last left, gives exactly the one-shot result,
 *     as a connection's partial reads would;
 *   - the same result, octet for octet and pointer for pointer, at every tier.
 * (2026-12-30) All of it holds for both rules on targets, a URI's characters alone (the default)
 * and HTTPASM_H1_RAW_TARGETS, and between the two:
 *   - what the first takes, or waits for, or refuses for anything but its target, the second does
 *     in the same way;
 *   - a target is what fuzz_target (fuzz.h) finds in it: neither rule refuses one that it should
 *     take, HTTPASM_REQUEST_RAW_TARGET stands on a head whose target holds what no URI may and on
 *     no other, and an authority holds nothing of that kind;
 *   - a raw target changes nothing else: with an 'x' in the place of each such character, the
 *     first rule reads the same head, every other octet of the request and its fields alike.
 * (2027-01-01) And with a limit for the request-line and one for the field lines (max_line, max_section), each an octet
 * below what the head has there, just that, or an octet above: what is too long by a model of its own (lengths)
 * is refused for that and nothing else, and all else has the outcome that it has without them - at once and in pieces.
 * A broken requirement aborts with its reason (FUZZ_CHECK), which libFuzzer reports as a crash.
 */
#include "fuzz.h"

enum { MAX_FIELDS = 128 };

/* One parse's outcome: the result, the scan_from it left, the request, and its fields. */
typedef struct parse {
    int64_t result;
    size_t scan;
    httpasm_request request;
    httpasm_field fields[MAX_FIELDS];
} parse;

/* parse_once: parses buf[0..len) from a fresh scan_from (or the one in p->scan when resume is
 * nonzero), into a zeroed outcome, so unwritten parts compare equal between parses. limits: as the parser
 * takes them; NULL: none are given, which is a caller's shortest way. */
static void parse_once(parse *p, const uint8_t *buf, size_t len, int resume, const httpasm_h1_limits *limits)
{
    size_t scan = resume ? p->scan : 0;
    memset(p, 0, sizeof *p);
    p->scan = scan;
    p->result = httpasm_h1_parse_request(buf, len, &p->scan, limits, &p->request, p->fields);
}

/* parse_in_reads: the same outcome as a connection's reads would give it: the input comes in up to five of them, cut
 * where hash says, each parse resuming from the scan_from that the last one left, up to the first that is no "more". Returns how many
 * reads there are, 0 for an input too short to cut (*p is unchanged then); *first is where the first cut is. */
static size_t parse_in_reads(parse *p, const uint8_t *buf, size_t size, uint64_t hash, const httpasm_h1_limits *limits, size_t *first)
{
    size_t cuts[4], count = fuzz_cuts(hash, size, cuts, 4), k;
    if (count == 0)
        return 0;
    *first = cuts[0];
    parse_once(p, buf, cuts[0], 0, limits);
    for (k = 1; p->result == 0 && k < count; k++)
        parse_once(p, buf, cuts[k], 1, limits);
    if (p->result == 0)
        parse_once(p, buf, size, 1, limits);
    return count + 1;
}

/* lengths: the two parts of a head that have a limit of their own, found here apart from the library: *line, the request-line's octets with
 * its LF, and *section, the field lines'. What counts ends with the head's empty line, which is not the field lines', or with the first LF that
 * has no CR before it, where a parse ends too; else with the input, whose last two octets may still become the empty line. A line without an LF is an octet
 * longer than what there is of it; but of one octet alone nothing is known, for it may be the CR of an empty line, which comes before the head. */
static void lengths(const uint8_t *buf, size_t size, size_t *line, size_t *section)
{
    size_t start = 0, end;
    while (size - start >= 2 && buf[start] == '\r' && buf[start + 1] == '\n')
        start += 2;
    *line = 0;
    for (end = start; end < size; end++) {
        if (buf[end] != '\n')
            continue;
        if (*line == 0)
            *line = end + 1 - start;
        if (end == start || buf[end - 1] != '\r' || (end - start >= 3 && buf[end - 2] == '\n' && buf[end - 3] == '\r')) {
            end++;
            break;
        }
    }
    if (*line == 0 && end - start > 1)
        *line = end - start + 1;
    *section = end - start > *line + 2 ? end - start - *line - 2 : 0;
}

/* near: a limit that may be met: a length less one, the length itself or one more, as choice says; never 0, which would be none. */
static uint32_t near(size_t length, uint64_t choice)
{
    size_t limit = length + choice % 3;
    return limit > 1 ? (uint32_t)(limit - 1) : 1;
}

/* refused_target: the target of a head that was refused for it, found here apart from the library:
 * behind the empty lines that may lead a head (RFC 9112 2.2) and the method, up to the next space
 * or the line's end. *n gets its length. */
static const uint8_t *refused_target(const uint8_t *buf, size_t size, size_t *n)
{
    size_t at = 0, end;
    while (size - at >= 2 && buf[at] == '\r' && buf[at + 1] == '\n')
        at += 2;
    while (at < size && buf[at] != ' ')
        at++;
    at += at < size;
    for (end = at; end < size && buf[end] != ' ' && buf[end] != '\t' && buf[end] != '\r'; end++)
        ;
    *n = end - at;
    return buf + at;
}

/* is_http: whether a target begins with http: or https:, letters in either case. */
static int is_http(const uint8_t *p, size_t n)
{
    static const char word[] = "https";
    size_t i = 0;
    while (i < n && i < 5 && (p[i] | 0x20) == word[i])
        i++;
    return i >= 4 && i < n && p[i] == ':';
}

/* check_parse: the invariants of one outcome (this file's header). buf, size: the whole input;
 * raw: the rule it was parsed by. */
static void check_parse(const parse *p, const uint8_t *buf, size_t size, int raw)
{
    int64_t r = p->result;
    const httpasm_request *q = &p->request;
    if (r < 0) {
        FUZZ_CHECK(r == -400 || r == -414 || r == -417 || r == -431 || r == -501 || r == -505, "result %lld", (long long)r);
        FUZZ_CHECK(q->error != 0, "a refusal (%lld) without request.error", (long long)r);
        FUZZ_CHECK(p->scan == 0, "scan_from %zu after a refusal", p->scan);
        if (q->error == HTTPASM_ERROR_TARGET) {
            size_t n;
            const uint8_t *target = refused_target(buf, size, &n);
            int kind = fuzz_target(target, n);
            FUZZ_CHECK(kind < 0 || (kind == 1 && (!raw || (n > 0 && target[0] != '/' && !is_http(target, n)))),
                       "raw %d refused the target %.*s", raw, (int)n, (const char *)target);
        }
        return;
    }
    if (r == 0) {
        FUZZ_CHECK(p->scan <= size, "scan_from %zu past the input (%zu)", p->scan, size);
        return;
    }
    size_t head = (size_t)r;
    FUZZ_CHECK(head <= size, "head %zu longer than the input %zu", head, size);
    FUZZ_CHECK(q->head_length == head, "head_length %u, result %zu", q->head_length, head);
    FUZZ_CHECK(q->error == 0, "error %u on success", q->error);
    FUZZ_CHECK(p->scan == 0, "scan_from %zu after a head", p->scan);
    FUZZ_CHECK(q->version == 10 || q->version == 11, "version %u", q->version);
    FUZZ_CHECK(q->method_length > 0 && fuzz_within(q->method, q->method_length, buf, head), "method outside the head");
    FUZZ_CHECK(httpasm_token_length(q->method, q->method_length) == q->method_length, "method is no token");
    FUZZ_CHECK(q->target_length > 0 && fuzz_within(q->target, q->target_length, buf, head), "target outside the head");
    int kind = fuzz_target(q->target, q->target_length);
    FUZZ_CHECK(kind == 0 || (kind == 1 && raw), "raw %d took the target %.*s", raw, (int)q->target_length, (const char *)q->target);
    FUZZ_CHECK(((q->flags & HTTPASM_REQUEST_RAW_TARGET) != 0) == kind, "flags 0x%x for the target %.*s", q->flags, (int)q->target_length,
               (const char *)q->target);
    FUZZ_CHECK(fuzz_target(q->authority, q->authority_length) == 0, "the authority %.*s", (int)q->authority_length, (const char *)q->authority);
    FUZZ_CHECK(fuzz_within(q->authority, q->authority_length, buf, head), "authority outside the head");
    FUZZ_CHECK(fuzz_within(q->scheme, q->scheme_length, buf, head), "scheme outside the head");
    FUZZ_CHECK(q->field_count <= MAX_FIELDS, "%u fields", q->field_count);
    for (uint32_t i = 0; i < q->field_count; i++) {
        const httpasm_field *f = &p->fields[i];
        FUZZ_CHECK(f->name_length > 0 && fuzz_within(f->name, f->name_length, buf, head), "field %u's name outside the head", i);
        FUZZ_CHECK(fuzz_within(f->value, f->value_length, buf, head), "field %u's value outside the head", i);
        FUZZ_CHECK(httpasm_token_length(f->name, f->name_length) == f->name_length, "field %u's name is no token", i);
        FUZZ_CHECK(httpasm_field_value_scan(f->value, f->value_length) == f->value_length, "field %u's value holds a CTL", i);
        if (f->value_length > 0) {
            /* OWS around a value is stripped (RFC 9112 5.1): neither end is SP or HTAB. */
            uint8_t first = f->value[0], last = f->value[f->value_length - 1];
            FUZZ_CHECK(first != ' ' && first != '\t' && last != ' ' && last != '\t', "field %u's value keeps OWS", i);
        }
    }
}

/* same_parse: whether two outcomes are the same - result and error always; for a head, every
 * byte of the request and of the fields written (both outcomes start zeroed). request.fields
 * is the caller's array, which differs between outcomes by design: the arrays' contents are
 * compared instead. */
static int same_parse(const parse *a, const parse *b)
{
    if (a->result != b->result || a->request.error != b->request.error)
        return 0;
    if (a->result <= 0)
        return 1;
    httpasm_request ra = a->request, rb = b->request;
    ra.fields = rb.fields = NULL;
    return memcmp(&ra, &rb, sizeof ra) == 0
        && memcmp(a->fields, b->fields, a->request.field_count * sizeof a->fields[0]) == 0;
}

/* LLVMFuzzerTestOneInput: libFuzzer's entry, once per input. Always returns 0. */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static const httpasm_h1_limits raw_targets = { .flags = HTTPASM_H1_RAW_TARGETS };
    static parse first[2], now[2], split, plain, limited;
    if (size > FUZZ_MAX)
        return 0;
    uint64_t hash = fuzz_hash(data, size);
    size_t line, section, cut = 0, reads;
    lengths(data, size, &line, &section);
    const httpasm_h1_limits both = { .flags = HTTPASM_H1_RAW_TARGETS, .max_line = near(line, hash >> 32), .max_section = near(section, hash >> 40) };
    for (size_t t = 0; t < FUZZ_TIERS; t++) {
        httpasm_cpu_limit(fuzz_caps[t]);
        uint8_t *buf = fuzz_place(data, size);
        for (int raw = 0; raw < 2; raw++) {
            const httpasm_h1_limits *limits = raw ? &raw_targets : NULL;
            parse_once(&now[raw], buf, size, 0, limits);
            check_parse(&now[raw], buf, size, raw);

            /* Resumption: the first complete answer, or the whole input's, must be the one-shot result. */
            reads = parse_in_reads(&split, buf, size, hash, limits, &cut);
            if (reads != 0) {
                check_parse(&split, buf, size, raw);
                FUZZ_CHECK(same_parse(&now[raw], &split), "raw %d in %zu reads (first cut at %zu): %lld, whole: %lld", raw, reads,
                           cut, (long long)split.result, (long long)now[raw].result);
            }

            if (t == 0)
                first[raw] = now[raw];
            else
                FUZZ_CHECK(same_parse(&first[raw], &now[raw]), "raw %d, tier %zu: %lld, tier v1: %lld", raw, t + 1,
                           (long long)now[raw].result, (long long)first[raw].result);
        }

        /* The two rules differ on nothing but a target that is no URI's. */
        if (now[0].result >= 0 || now[0].request.error != HTTPASM_ERROR_TARGET)
            FUZZ_CHECK(same_parse(&now[0], &now[1]) && now[0].scan == now[1].scan, "%lld (error %u), with raw targets %lld (error %u)",
                       (long long)now[0].result, now[0].request.error, (long long)now[1].result, now[1].request.error);

        /* The two lengths: past a limit it is refused for that, the line first; within both it is what it is without them. */
        uint16_t why = line > both.max_line ? HTTPASM_ERROR_LINE_TOO_LONG : section > both.max_section ? HTTPASM_ERROR_HEAD_TOO_LARGE : 0;
        parse_once(&limited, buf, size, 0, &both);
        reads = parse_in_reads(&split, buf, size, hash, &both, &cut);
        if (reads == 0)
            split = limited;
        for (int whole = 0; whole < 2; whole++) {
            const parse *p = whole ? &limited : &split;
            if (why != 0)
                FUZZ_CHECK(p->request.error == why && p->result == (why == HTTPASM_ERROR_LINE_TOO_LONG ? -414 : -431) && p->scan == 0,
                           "line %zu of %u, field lines %zu of %u, whole %d (first cut at %zu): %lld (error %u)", line, both.max_line, section,
                           both.max_section, whole, cut, (long long)p->result, p->request.error);
            else
                FUZZ_CHECK(same_parse(&now[1], p), "line %zu of %u, field lines %zu of %u, whole %d (first cut at %zu): %lld (error %u), without limits %lld",
                           line, both.max_line, section, both.max_section, whole, cut, (long long)p->result, p->request.error,
                           (long long)now[1].result);
        }

        /* A raw target stands for itself: an 'x' in the place of each character that makes it one,
         * where it lies, leaves a head that the first rule reads in the same way. */
        if (now[1].result > 0 && (now[1].request.flags & HTTPASM_REQUEST_RAW_TARGET)) {
            uint8_t *target = buf + (now[1].request.target - buf);
            size_t n = now[1].request.target_length;
            for (size_t i = 0; i < n; i++) {
                if (target[i] == '%' && n - i > 2 && fuzz_hexdig(target[i + 1]) && fuzz_hexdig(target[i + 2]))
                    i += 2;
                else if (target[i] == '%' || fuzz_raw_octet(target[i]))
                    target[i] = 'x';
            }
            parse_once(&plain, buf, size, 0, NULL);
            plain.request.flags |= HTTPASM_REQUEST_RAW_TARGET;
            FUZZ_CHECK(same_parse(&now[1], &plain), "a raw target: %lld; with letters in its place: %lld (error %u)",
                       (long long)now[1].result, (long long)plain.result, plain.request.error);
        }
    }
    return 0;
}
