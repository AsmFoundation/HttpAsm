/*
 * h3_request.c - fuzzes httpasm_h3_request and httpasm_h3_trailers (RFC 9114 4.2-4.4; M4 step 7b), HTTP/3's request
 * rules, against HTTP/2's: the two are one text (src/HttpAsm.Core/include/semantics/request.inc) assembled into two
 * copies, and a request one version takes and the other refuses could be played against an HTTP/1.1 hop behind
 * either. httpasm_h2_request's own soundness is tests/fuzz/h2_request.c's; this holds HTTP/3's copy to it.
 *
 * The input is h2_request.c's: a list of fields, each a name length (one octet), the name, a value length (two octets,
 * little-endian) and the value, cut where the input ends.
 *
 * For every input, at every CPU tier (fuzz.h), it requires of httpasm_h3_request the answer derived from
 * httpasm_h2_request's - the same result, request->error and request view, at version 30, with every record's id the
 * same - but where HTTP/3's two rules of RFC 9114 4.3.1 decide:
 *   - the first Host empty (RFC9114-4.3.1-4#2) is refused where HTTP/2 refuses a Host its grammar does not take:
 *     HTTP/2 is given "@" in its place (no CTL, so the value check passes; userinfo, so never a uri-host), whose
 *     refusal, HOST_INVALID, comes from the same field;
 *   - a request HTTP/2 takes with no authority at all (neither :authority nor Host) and a :scheme of http or https,
 *     in any case, is missing it (RFC9114-4.3.1-4#1): H2_MISSING, the view otherwise HTTP/2's;
 * by both rules on targets (2026-12-30: a URI's characters alone, and HTTPASM_H1_RAW_TARGETS); and
 * of httpasm_h3_trailers httpasm_h2_trailers' result and records, flags included.
 */
#include "fuzz.h"

enum { MAX_FIELDS = 128 };

/* parse_fields: the input's fields into fields[0..), pointing into data (which must outlive them); h2_request.c's
 * reading. Returns how many. */
static uint32_t parse_fields(const uint8_t *data, size_t size, httpasm_field *fields)
{
    uint32_t count = 0;
    size_t pos = 0;
    while (pos < size && count < MAX_FIELDS) {
        size_t nlen = data[pos++];
        if (nlen > size - pos)
            nlen = size - pos;
        const uint8_t *name = data + pos;
        pos += nlen;
        size_t vlen = 0;
        if (pos + 2 <= size) {
            vlen = (size_t)data[pos] | (size_t)data[pos + 1] << 8;
            pos += 2;
        } else {
            pos = size;
        }
        if (vlen > size - pos)
            vlen = size - pos;
        fields[count] = (httpasm_field){ .name = name, .name_length = (uint32_t)nlen, .value = data + pos, .value_length = (uint32_t)vlen };
        pos += vlen;
        count++;
    }
    return count;
}

/* is_host: whether a record's name is exactly "host" (the only spelling that reaches the Host rule: an upper-case
 * name is refused before any field's own rule). */
static int is_host(const httpasm_field *f)
{
    return f->name_length == 4 && memcmp(f->name, "host", 4) == 0;
}

/* mandatory_authority: whether a scheme is http or https, letters in any case (RFC 3986 3.1). */
static int mandatory_authority(const uint8_t *scheme, uint32_t n)
{
    static const char http[] = "https";
    if (scheme == NULL || (n != 4 && n != 5))
        return 0;
    for (uint32_t i = 0; i < n; i++) {
        uint8_t c = scheme[i];
        if (c >= 'A' && c <= 'Z')
            c = (uint8_t)(c + 32);
        if (c != (uint8_t)http[i])
            return 0;
    }
    return 1;
}

/* same_view: whether two request views agree, the regular fields compared by their index in their own arrays. */
static int same_view(const httpasm_request *a, const httpasm_field *afields, const httpasm_request *b, const httpasm_field *bfields)
{
    return a->method == b->method && a->method_length == b->method_length && a->target == b->target
        && a->target_length == b->target_length && a->authority == b->authority && a->authority_length == b->authority_length
        && a->scheme == b->scheme && a->scheme_length == b->scheme_length
        && (a->fields == NULL ? b->fields == NULL : b->fields != NULL && a->fields - afields == b->fields - bfields)
        && a->field_count == b->field_count && a->content_length == b->content_length && a->flags == b->flags
        && a->head_length == b->head_length && a->method_id == b->method_id && a->version == b->version
        && a->target_form == b->target_form && a->error == b->error && a->reserved0 == b->reserved0
        && a->reserved1 == b->reserved1 && a->connection == b->connection;
}

/* LLVMFuzzerTestOneInput: libFuzzer's entry, once per input. Always returns 0. */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static httpasm_field h3[MAX_FIELDS], h2[MAX_FIELDS], first_fields[2][MAX_FIELDS];
    static const uint8_t at_sign[1] = { '@' };
    static httpasm_request first[2];
    static int first_result[2];
    static const uint32_t limits[2] = { 0, HTTPASM_H1_RAW_TARGETS };
    if (size > FUZZ_MAX)
        return 0;
    const uint8_t *input = fuzz_place(data, size);
    for (size_t t = 0; t < FUZZ_TIERS; t++) {
        httpasm_cpu_limit(fuzz_caps[t]);
        uint32_t count = 0;
        for (int raw = 0; raw < 2; raw++) {
            count = parse_fields(input, size, h3);
            parse_fields(input, size, h2);
            for (uint32_t i = 0; i < count; i++) {
                if (is_host(&h2[i])) {
                    if (h2[i].value_length == 0)
                        h2[i].value = at_sign, h2[i].value_length = 1;
                    break;
                }
            }
            httpasm_request q3, q2;
            memset(&q3, 0xA5, sizeof q3);           /* every byte must be written, garbage or not */
            memset(&q2, 0xA5, sizeof q2);
            int r3 = httpasm_h3_request(h3, count, &q3, limits[raw]);
            int r2 = httpasm_h2_request(h2, count, &q2, limits[raw]);
            q2.version = 30;
            if (r2 == 0 && q2.authority == NULL && mandatory_authority(q2.scheme, q2.scheme_length)) {
                r2 = -HTTPASM_ERROR_H2_MISSING;
                q2.error = HTTPASM_ERROR_H2_MISSING;
            }
            FUZZ_CHECK(r3 == r2, "flags %u: HTTP/3 answers %d where HTTP/2's derived answer is %d", limits[raw], r3, r2);
            FUZZ_CHECK(same_view(&q3, h3, &q2, h2), "flags %u: HTTP/3's request view differs from HTTP/2's derived one", limits[raw]);
            for (uint32_t i = 0; i < count; i++)
                FUZZ_CHECK(h3[i].id == h2[i].id && h3[i].flags == h2[i].flags, "record %u: id %u flags %u, HTTP/2's %u %u", i,
                           h3[i].id, h3[i].flags, h2[i].id, h2[i].flags);
            if (t == 0) {
                first[raw] = q3;
                first_result[raw] = r3;
                memcpy(first_fields[raw], h3, count * sizeof h3[0]);
            } else {
                FUZZ_CHECK(r3 == first_result[raw], "flags %u, tier %zu: %d, v1: %d", limits[raw], t + 1, r3, first_result[raw]);
                FUZZ_CHECK(memcmp(&q3, &first[raw], sizeof q3) == 0 && memcmp(h3, first_fields[raw], count * sizeof h3[0]) == 0,
                           "flags %u, tier %zu's request differs from v1's", limits[raw], t + 1);
            }
        }

        /* The same list as a trailer section (fresh records), both versions. */
        parse_fields(input, size, h3);
        parse_fields(input, size, h2);
        int t3 = httpasm_h3_trailers(h3, count);
        int t2 = httpasm_h2_trailers(h2, count);
        FUZZ_CHECK(t3 == t2, "trailers: HTTP/3 %d, HTTP/2 %d", t3, t2);
        for (uint32_t i = 0; i < count; i++)
            FUZZ_CHECK(h3[i].id == h2[i].id && h3[i].flags == h2[i].flags, "trailers: record %u differs", i);
    }
    return 0;
}
