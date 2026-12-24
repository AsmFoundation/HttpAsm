/*
 * challenge.c - fuzzes semantics/challenge.asm (M5's client, C5): the input as the values of an answer's WWW-Authenticate and
 * Proxy-Authenticate fields, a line each (LF is no octet of a value), against auth.h's reference. For every value, at every CPU tier
 * (fuzz.h), it requires:
 *   - each httpasm_challenge_next's answer and offset the reference's, and every field of a challenge;
 *   - the parameters of its text the reference's, each with its id, its flags and its value, the quoted-pairs undone, written into a
 *     room of exactly its octets and into a shorter one;
 *   - the same of httpasm_auth_param_next over the value as an Authentication-Info value;
 *   - what cannot be read answered so again, and the end the end;
 *   - no read past the value, nor past a challenge's text: each sits against an inaccessible page;
 * and of httpasm_auth_choose over all the lines, odd ones a proxy's, for every set of schemes: the challenge that is the strongest by
 * the reference's reading (a Digest challenge's strength is httpasm_digest_strength's, which credentials.c holds to its own).
 */
#include "auth.h"

/* parameters: the walk of httpasm_auth_param_next over v[0..n) against the reference's. Returns 1 when it came to the end. */
static int parameters(const uint8_t *v, size_t n, size_t tier)
{
    static uint8_t meant[FUZZ_MAX + 1];
    size_t offset = 0, at = 0;
    for (;;) {
        httpasm_auth_param got;
        ref_param want;
        memset(&got, 0xA5, sizeof got);
        int expected = ref_next(v, n, &at, &want), answer = httpasm_auth_param_next(v, n, &offset, &got);
        FUZZ_CHECK(answer == expected && offset == at, "tier %zu: a parameter answered %d at %zu, the reference says %d at %zu", tier, answer, offset, expected, at);
        if (answer <= 0) {
            FUZZ_CHECK(httpasm_auth_param_next(v, n, &offset, &got) == answer && offset == at, "tier %zu: another answer the second time", tier);
            return answer == 0;
        }
        FUZZ_CHECK(got.name == v + want.name && got.name_length == want.name_length && got.value == v + want.value && got.value_length == want.value_length
                       && got.id == (uint32_t)want.id && got.flags == (uint32_t)(want.quoted | want.escaped << 1),
                   "tier %zu: the parameter before %zu: name %zu+%u, value %zu+%u, id %u, flags %u; the reference's %zu+%zu, %zu+%zu, %d, %d", tier, at,
                   (size_t)(got.name - v), got.name_length, (size_t)(got.value - v), got.value_length, got.id, got.flags, want.name, want.name_length, want.value,
                   want.value_length, want.id, want.quoted | want.escaped << 1);
        size_t length = ref_value(v, &want, meant);
        for (int half = 0; half < 2; half++) {
            size_t room = half ? length / 2 : length;
            uint8_t *out = auth_room(2, room);
            FUZZ_CHECK(httpasm_auth_param_value(&got, out, room) == length && memcmp(out, meant, room) == 0, "tier %zu: a value of %zu octets, in room for %zu", tier, length, room);
        }
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    enum { LINES = 32 };
    if (size > FUZZ_MAX)
        return 0;
    for (size_t t = 0; t < FUZZ_TIERS; t++) {
        httpasm_cpu_limit(fuzz_caps[t]);
        httpasm_field fields[LINES];
        uint32_t count = 0;
        uint32_t best[2][16];                               /* for each kind of field and set of schemes: the best's rank */
        const uint8_t *best_at[2][16];
        memset(best, 0, sizeof best);
        memset(best_at, 0, sizeof best_at);
        for (size_t start = 0; start <= size;) {
            const uint8_t *end = start < size ? memchr(data + start, '\n', size - start) : NULL;
            size_t n = (end != NULL ? (size_t)(end - data) : size) - start;
            const uint8_t *v = auth_place(0, data + start, n);
            int proxy = (int)(count & 1);
            int keep = count < LINES;
            if (keep) {
                memset(&fields[count], 0, sizeof fields[count]);
                fields[count].id = proxy ? HTTPASM_FIELD_PROXY_AUTHENTICATE : HTTPASM_FIELD_WWW_AUTHENTICATE;
                fields[count].value = data + start;         /* (the input's own octets: the values of all lines at once) */
                fields[count].value_length = (uint32_t)n;
                count++;
            }
            parameters(v, n, t);
            size_t offset = 0, at = 0;
            for (;;) {
                httpasm_challenge got;
                ref_challenge want;
                memset(&got, 0xA5, sizeof got);
                int expected = ref_challenge_at(v, n, &at, &want), answer = httpasm_challenge_next(v, n, &offset, &got);
                FUZZ_CHECK(answer == expected && offset == at, "tier %zu: answered %d at %zu, the reference says %d at %zu", t, answer, offset, expected, at);
                if (answer <= 0) {
                    FUZZ_CHECK(httpasm_challenge_next(v, n, &offset, &got) == answer && offset == at, "tier %zu: another answer the second time", t);
                    break;
                }
                FUZZ_CHECK(got.scheme == v + want.scheme && got.scheme_length == want.scheme_length && got.id == (uint32_t)want.id
                               && got.text == (want.has_text ? v + want.text : NULL) && got.text_length == want.text_length && got.flags == (uint32_t)want.token68,
                           "tier %zu: the challenge before %zu: scheme %zu+%u (%u), text %zu+%u, flags %u; the reference's %zu+%zu (%d), %zu+%zu, %d", t, at,
                           (size_t)(got.scheme - v), got.scheme_length, got.id, got.text ? (size_t)(got.text - v) : 0, got.text_length, got.flags, want.scheme,
                           want.scheme_length, want.id, want.text, want.text_length, want.token68);
                if (!want.token68 && want.has_text)
                    FUZZ_CHECK(parameters(auth_place(1, got.text, got.text_length), got.text_length, t), "tier %zu: a challenge's text whose parameters break off", t);
                uint32_t rank = (uint32_t)want.id * 4;
                if (want.id == HTTPASM_AUTH_DIGEST) {
                    int strength = httpasm_digest_strength(&got);
                    FUZZ_CHECK(strength >= 0 && strength <= 2, "tier %zu: a strength of %d", t, strength);
                    rank = strength == 0 ? 0 : rank + (uint32_t)strength;
                }
                if (keep)
                    for (uint32_t schemes = 0; schemes < 16; schemes++)
                        if ((schemes & (uint32_t)want.id) != 0 && rank > best[proxy][schemes]) {
                            best[proxy][schemes] = rank;
                            best_at[proxy][schemes] = data + start + want.scheme;
                        }
            }
            if (end == NULL)
                break;
            start += n + 1;
        }
        for (int proxy = 0; proxy < 2; proxy++)
            for (uint32_t schemes = 0; schemes < 16; schemes++) {
                httpasm_challenge got;
                memset(&got, 0xA5, sizeof got);
                uint32_t answer = httpasm_auth_choose(fields, count, proxy ? HTTPASM_FIELD_PROXY_AUTHENTICATE : HTTPASM_FIELD_WWW_AUTHENTICATE, schemes, &got);
                FUZZ_CHECK(answer == best[proxy][schemes] >> 2 && (answer == 0 || (got.id == answer && got.scheme == best_at[proxy][schemes]
                                                                                  && (got.flags & HTTPASM_CHALLENGE_PROXY) == (proxy ? HTTPASM_CHALLENGE_PROXY : 0u))),
                           "tier %zu: of schemes %#x scheme %#x is chosen; the reference's strongest has rank %u", t, schemes, answer, best[proxy][schemes]);
            }
    }
    httpasm_cpu_limit(HTTPASM_CPU_CAP_V4);
    return 0;
}
