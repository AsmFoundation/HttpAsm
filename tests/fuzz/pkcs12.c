/*
 * pkcs12.c - fuzzes M3 step 5: httpasm_pkcs12_load (asn1/pkcs12.asm), httpasm_private_key_load_encrypted
 * (asn1/pbe.asm) and httpasm_pkcs12_password. The input's first octet chooses the password (its low
 * three bits: one of eight, the empty one among them) and the flags (bit 3: HTTPASM_PKCS12_ALLOW_NO_MAC);
 * the rest is the file. For every input, at every CPU tier (fuzz.h), it requires:
 *   - the load's answer a kind (1-7), 0, or -1, -2, -4, -5 - or -3 only when the file holds more than
 *     the 16 certificates the arrays take (count then says how many) - the same at every tier with
 *     the same report, key octets and certificates' octets;
 *   - on a kind or 0: at most 16 certificates, each inside the room's first `length` octets (where
 *     the records go) and not empty, the chain within them and HTTPASM_PKCS12_CHAIN_MAX (0 without a
 *     key), the MAC kind known (none only under the flag), a key bag counted behind a kind, the key's
 *     own kind the answer;
 *   - on a refusal: the key all zeros, the chain 0;
 *   - always: the work within work_max, and the room's two work areas all zeros (a decrypted
 *     SafeContents wiped), the room ending against an inaccessible page (a write past it crashes);
 *   - the encrypted-key loader's answer a kind or -1, -2, -4, -5, the key zeros on a refusal, the
 *     same at every tier with the same key octets;
 *   - httpasm_pkcs12_password over the whole input as text: -1 exactly when it is not UTF-8 (a
 *     reference decoder here), else the reference's UTF-16BE and the terminator, octet for octet;
 *   - no read past the input: it sits against an inaccessible page.
 */
#include "fuzz.h"

enum { CERTS = 16, WORK_MAX = 50000 };

/* The passwords the first octet chooses among (the fixtures', the factory's, RFC 9879's, empty). */
static const char *const passwords[8] = { "P12 pass", "", "1234", "scheme pass", "K8 pass", "m", "pw", "\xC3\xA9t\xC3\xA9 \xF0\x9F\x94\x91" };

static httpasm_private_key keys[FUZZ_TIERS], encrypted_keys[FUZZ_TIERS];
static httpasm_pkcs12 reports[FUZZ_TIERS];
static int answers[FUZZ_TIERS], encrypted_answers[FUZZ_TIERS];
static uint8_t copies[FUZZ_TIERS][FUZZ_MAX];         /* each tier's certificates, back to back */
static size_t copied[FUZZ_TIERS];

/* zeros: whether n octets at p are all zero. */
static int zeros(const void *p, size_t n)
{
    const uint8_t *b = p;
    for (size_t i = 0; i < n; i++)
        if (b[i] != 0)
            return 0;
    return 1;
}

/* utf16: the reference - UTF-8 text to RFC 7292 B.1's BMPString (UTF-16BE, surrogate pairs past
 * U+FFFF, then 00 00) in out; returns its octets, or -1 for text that is not UTF-8 (any octet no
 * sequence starts with, a cut or broken sequence, an overlong form, a surrogate, past U+10FFFF). */
static long utf16(const uint8_t *s, size_t n, uint8_t *out)
{
    size_t o = 0;
    for (size_t i = 0; i < n;) {
        uint32_t c = s[i], need, min;
        if (c < 0x80) { need = 0; min = 0; }
        else if (c >= 0xC2 && c < 0xE0) { need = 1; min = 0x80; c &= 0x1F; }
        else if (c >= 0xE0 && c < 0xF0) { need = 2; min = 0x800; c &= 0x0F; }
        else if (c >= 0xF0 && c < 0xF5) { need = 3; min = 0x10000; c &= 0x07; }
        else return -1;
        if (i + need >= n)
            return -1;                         /* the sequence cut by the end (need 0: i < n already) */
        for (uint32_t k = 1; k <= need; k++) {
            if ((s[i + k] & 0xC0) != 0x80)
                return -1;
            c = (c << 6) | (s[i + k] & 0x3F);
        }
        if (c < min || (c >= 0xD800 && c <= 0xDFFF) || c > 0x10FFFF)
            return -1;
        if (c >= 0x10000) {
            uint32_t v = c - 0x10000, hi = 0xD800 | (v >> 10), lo = 0xDC00 | (v & 0x3FF);
            out[o++] = (uint8_t)(hi >> 8); out[o++] = (uint8_t)hi;
            out[o++] = (uint8_t)(lo >> 8); out[o++] = (uint8_t)lo;
        } else {
            out[o++] = (uint8_t)(c >> 8); out[o++] = (uint8_t)c;
        }
        i += need + 1;
    }
    out[o++] = 0;
    out[o++] = 0;
    return (long)o;
}

/* password: httpasm_pkcs12_password over the input held to the reference. */
static void password(const uint8_t *in, size_t len)
{
    static uint8_t ours[2 * FUZZ_MAX + 2], theirs[2 * FUZZ_MAX + 2];
    long want = utf16(in, len, theirs);
    int64_t got = httpasm_pkcs12_password(ours, 2 * len + 2, in, len);
    FUZZ_CHECK(got == want, "password: %lld octets, the reference %ld", (long long)got, want);
    FUZZ_CHECK(want < 0 || memcmp(ours, theirs, (size_t)want) == 0, "password: the octets differ");
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 1 || size > FUZZ_MAX)
        return 0;
    const char *pw = passwords[data[0] & 7];
    uint32_t flags = (data[0] & 8) ? HTTPASM_PKCS12_ALLOW_NO_MAC : 0;
    size_t len = size - 1;
    const uint8_t *in = fuzz_place(data + 1, len);
    uint8_t *room = fuzz_out(3 * len + 1);
    const uint8_t *certificates[CERTS];
    size_t lengths[CERTS];
    for (size_t t = 0; t < FUZZ_TIERS; t++) {
        httpasm_cpu_limit(fuzz_caps[t]);
        httpasm_pkcs12 *p = &reports[t];
        memset(p, 0, sizeof *p);
        memset(room, 0xA5, 3 * len + 1);
        p->room = room;
        p->capacity = 3 * len + 1;
        p->certificates = certificates;
        p->lengths = lengths;
        p->count = CERTS;
        p->work_max = WORK_MAX;
        p->flags = flags;
        memset(&keys[t], 0x5A, sizeof keys[t]);
        int a = answers[t] = httpasm_pkcs12_load(p, &keys[t], in, len, (const uint8_t *)pw, strlen(pw));
        FUZZ_CHECK(a >= -5 && a <= 7, "answer %d", a);
        FUZZ_CHECK(a != -3 || p->count > CERTS, "-3 with %zu certificates", p->count);
        FUZZ_CHECK(p->work <= WORK_MAX, "work %llu", (unsigned long long)p->work);
        FUZZ_CHECK(zeros(room + len, 2 * len), "the work areas were not wiped");
        copied[t] = 0;
        if (a >= 0) {
            FUZZ_CHECK(p->count <= CERTS && p->chain <= p->count && p->chain <= HTTPASM_PKCS12_CHAIN_MAX, "count %zu chain %zu", p->count, p->chain);
            FUZZ_CHECK(a > 0 || p->chain == 0, "a chain without a key");
            FUZZ_CHECK(p->mac <= 2 && (p->mac != 0 || flags), "mac %u", p->mac);
            FUZZ_CHECK(a == 0 || (p->keys >= 1 && keys[t].kind == (uint32_t)a), "kind %u, answer %d, keys %u", keys[t].kind, a, p->keys);
            for (size_t i = 0; i < p->count; i++) {
                FUZZ_CHECK(lengths[i] > 0 && fuzz_within(certificates[i], lengths[i], room, len), "certificate %zu outside its records", i);
                memcpy(copies[t] + copied[t], certificates[i], lengths[i]);
                copied[t] += lengths[i];
            }
        } else {
            FUZZ_CHECK(zeros(&keys[t], sizeof keys[t]), "a refused file's key not zeroed");
            FUZZ_CHECK(p->chain == 0, "a refusal with a chain");
        }
        memset(&encrypted_keys[t], 0x5A, sizeof encrypted_keys[t]);
        int e = encrypted_answers[t] = httpasm_private_key_load_encrypted(&encrypted_keys[t], in, len, (const uint8_t *)pw, strlen(pw));
        FUZZ_CHECK((e >= 1 && e <= 7) || e == -1 || e == -2 || e == -4 || e == -5, "encrypted key: %d", e);
        FUZZ_CHECK(e > 0 || zeros(&encrypted_keys[t], sizeof encrypted_keys[t]), "a refused encrypted key not zeroed");
    }
    for (size_t t = 1; t < FUZZ_TIERS; t++) {
        FUZZ_CHECK(answers[t] == answers[0] && encrypted_answers[t] == encrypted_answers[0], "tier %zu answers otherwise", t);
        FUZZ_CHECK(reports[t].count == reports[0].count && reports[t].chain == reports[0].chain && reports[t].work == reports[0].work
                   && reports[t].mac == reports[0].mac && reports[t].mac_hash == reports[0].mac_hash
                   && reports[t].encryptions == reports[0].encryptions && reports[t].keys == reports[0].keys
                   && reports[t].skipped == reports[0].skipped, "tier %zu reports otherwise", t);
        FUZZ_CHECK(copied[t] == copied[0] && memcmp(copies[t], copies[0], copied[0]) == 0, "tier %zu's certificates differ", t);
        FUZZ_CHECK(memcmp(&keys[t], &keys[0], sizeof keys[0]) == 0, "tier %zu's key differs", t);
        FUZZ_CHECK(memcmp(&encrypted_keys[t], &encrypted_keys[0], sizeof encrypted_keys[0]) == 0, "tier %zu's encrypted key differs", t);
    }
    httpasm_cpu_limit(HTTPASM_CPU_CAP_V4);
    password(data, size);
    return 0;
}
