/*
 * tls12_record.c - fuzzes TLS 1.2's record layer (tls/record12.asm; M3 step 9a): httpasm_tls12_record_length over
 * what a connection reads, httpasm_tls12_open over hostile records, and httpasm_tls12_seal and open together over the
 * suites, contents, types, limits and sequence numbers an input picks.
 *
 * The input: octet 0 picks the suite (of the six; its top bit keeps the sequence number below 2^16, where the keys
 * start), octets 1-8 the sequence number, octet 9 the content type, octet 10 the key's limit (its top bit set: (its
 * other bits) * 128 + 1 octets, a peer's record_size_limit; clear: 2^14), octet 11 the octet a forgery changes, the
 * rest both the content to seal and a record as read from the wire, opened under the suite's key. The keys are both
 * directions' of one fixed master secret and pair of randoms (httpasm_tls12_record_keys; Tls12RecordTests'
 * WritesTheFuzzersSeeds seals the seeds' records under the same client key, so mutations start from records that
 * verify). For every input, at every CPU tier (fuzz.h), it requires:
 *   - the framing a model's: 0 until the header and its fragment are there, the record's length then,
 *     record_overflow past 2^14 + 2048 octets of fragment whatever the type;
 *   - an opened wire record either refused with one of the opener's alerts or (a seed's record, or a forgery that
 *     never comes) a plaintext of at most the key's limit at its place - after the header, and the explicit nonce
 *     under AES-GCM - the sequence number advanced only then;
 *   - a sealed record of exactly 5 + the explicit nonce + content + 16 octets, AES-GCM's explicit nonce the sequence
 *     number, or a refusal the limits explain (type 0, a content over the limit or 2^14, each AEAD's last record),
 *     opened back by a reader at the same sequence number and limit to the same content;
 *   - the same record with one octet changed refused: decode_error for the length's octets, bad_record_mac anywhere
 *     else (the type and version too: the additional data covers them; the explicit nonce: the nonce is made of it);
 *   - the same answers and octets at every tier;
 *   - no read past the input: it sits against an inaccessible page.
 */
#include "fuzz.h"

static const int suites[6] = {
    HTTPASM_TLS_ECDHE_ECDSA_AES_128_GCM_SHA256, HTTPASM_TLS_ECDHE_RSA_AES_128_GCM_SHA256,
    HTTPASM_TLS_ECDHE_ECDSA_AES_256_GCM_SHA384, HTTPASM_TLS_ECDHE_RSA_AES_256_GCM_SHA384,
    HTTPASM_TLS_ECDHE_ECDSA_CHACHA20_POLY1305_SHA256, HTTPASM_TLS_ECDHE_RSA_CHACHA20_POLY1305_SHA256,
};
/* The key material: the master secret's octets are 0x00..0x2F, the client random's 0x40..0x5F and the server
   random's 0x60..0x7F (Tls12RecordTests.WritesTheFuzzersSeeds makes the same keys from the same octets). */
static uint8_t master[48], client_random[32], server_random[32];

static httpasm_tls13_record_key writer, reader, unused;
static uint8_t sealed[FUZZ_TIERS][HTTPASM_TLS_RECORD_HEADER + HTTPASM_TLS12_EXPLICIT_NONCE + HTTPASM_TLS_PLAINTEXT_MAX
                                  + HTTPASM_TLS_TAG + 64];
static uint8_t wire[FUZZ_MAX + 16];

/* model_length: httpasm_tls12_record_length's answer by the rules (RFC 5246 6.2.3). */
static int64_t model_length(const uint8_t *in, size_t n)
{
    if (n < 5)
        return 0;
    size_t length = (size_t)in[3] << 8 | in[4];
    if (length > HTTPASM_TLS12_CIPHERTEXT_MAX)
        return -HTTPASM_TLS_ALERT_RECORD_OVERFLOW;
    return n >= 5 + length ? (int64_t)(5 + length) : 0;
}

/* refused: whether an answer is one the opener may give for a refusal. */
static int refused(int64_t answer)
{
    return answer == -HTTPASM_TLS_ALERT_BAD_RECORD_MAC || answer == -HTTPASM_TLS_ALERT_RECORD_OVERFLOW
        || answer == -HTTPASM_TLS_ALERT_DECODE_ERROR || answer == -HTTPASM_TLS_ALERT_INTERNAL_ERROR;
}

/* keyed: a fresh copy of the suite's client key (the seeds' records are the client's), at a sequence number and
   limit. */
static void keyed(httpasm_tls13_record_key *key, int suite, uint64_t sequence, uint32_t limit)
{
    FUZZ_CHECK(httpasm_tls12_record_keys(suite, master, client_random, server_random, key, &unused) == 0, "keys");
    key->sequence = sequence;
    key->limit = limit;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t n)
{
    if (n > FUZZ_MAX || n < 12)
        return 0;
    for (int i = 0; i < 48; i++)
        master[i] = (uint8_t)i;
    for (int i = 0; i < 32; i++) {
        client_random[i] = (uint8_t)(0x40 + i);
        server_random[i] = (uint8_t)(0x60 + i);
    }
    int suite = suites[data[0] % 6];
    int gcm = suite != HTTPASM_TLS_ECDHE_ECDSA_CHACHA20_POLY1305_SHA256
        && suite != HTTPASM_TLS_ECDHE_RSA_CHACHA20_POLY1305_SHA256;
    size_t explicit_nonce = gcm ? HTTPASM_TLS12_EXPLICIT_NONCE : 0;
    uint64_t sequence = 0;
    for (int i = 1; i <= 8; i++)
        sequence = sequence << 8 | data[i];
    if (data[0] & 0x80)
        sequence &= 0xFFFF;                     /* (half the inputs near 0, where the keys start) */
    int type = data[9];
    uint32_t limit = data[10] & 0x80 ? (uint32_t)(data[10] & 0x7F) * 128 + 1 : HTTPASM_TLS_PLAINTEXT_MAX;
    size_t forge = data[11];
    const uint8_t *content = data + 12;
    size_t length = n - 12;
    int64_t first_sealed = 0, first_wire = 0;
    for (size_t t = 0; t < FUZZ_TIERS; t++) {
        httpasm_cpu_limit(fuzz_caps[t]);
        uint8_t *in = fuzz_place(data, n);

        /* the framing, of the record part */
        int64_t framed = httpasm_tls12_record_length(in + 12, length);
        FUZZ_CHECK(framed == model_length(content, length), "framed %lld, model %lld", (long long)framed,
                   (long long)model_length(content, length));

        /* the record part as a wire record, opened (the opener writes: a copy) */
        keyed(&reader, suite, sequence, limit);
        memcpy(wire, content, length);
        uint8_t *plain = NULL;
        int64_t opened = httpasm_tls12_open(&reader, wire, length, &plain);
        FUZZ_CHECK(refused(opened) || (opened >= 0 && opened <= (int64_t)limit && plain == wire + 5 + explicit_nonce),
                   "a wire record answered %lld", (long long)opened);
        FUZZ_CHECK(reader.sequence == sequence + (opened >= 0), "the sequence number moved on a refusal");
        FUZZ_CHECK(opened >= 0 || plain == NULL, "a refusal wrote the plaintext's place");
        if (t == 0)
            first_wire = opened;
        FUZZ_CHECK(opened == first_wire, "tier %zu opened the wire record otherwise", t);

        /* seal what the input picks, then open it back */
        keyed(&writer, suite, sequence, limit);
        int64_t made = httpasm_tls12_seal(&writer, type, content, length, sealed[t], sizeof sealed[t]);
        int over = type == 0 || length > HTTPASM_TLS_PLAINTEXT_MAX || length > limit;
        int exhausted = !over && (gcm ? sequence >= HTTPASM_TLS_GCM_RECORDS : sequence == UINT64_MAX);
        if (over) {
            FUZZ_CHECK(made == -1, "sealed past a limit: %lld", (long long)made);
            FUZZ_CHECK(writer.sequence == sequence, "a refusal moved the sequence number");
        } else if (exhausted) {
            FUZZ_CHECK(made == -2, "sealed past the key's last record: %lld", (long long)made);
            FUZZ_CHECK(writer.sequence == sequence, "a refusal moved the sequence number");
        } else {
            size_t whole = 5 + explicit_nonce + length + 16;
            FUZZ_CHECK(made == (int64_t)whole, "sealed %lld octets, not %zu", (long long)made, whole);
            FUZZ_CHECK(writer.sequence == sequence + 1, "the writer's sequence number");
            FUZZ_CHECK(sealed[t][0] == type && sealed[t][1] == 3 && sealed[t][2] == 3
                       && ((size_t)sealed[t][3] << 8 | sealed[t][4]) == whole - 5, "the header");
            for (size_t i = 0; i < explicit_nonce; i++)
                FUZZ_CHECK(sealed[t][5 + i] == (uint8_t)(sequence >> (56 - 8 * i)), "the explicit nonce's octet %zu", i);
            if (t == 0)
                first_sealed = made;
            FUZZ_CHECK(made == first_sealed && memcmp(sealed[t], sealed[0], (size_t)made) == 0, "tier %zu sealed otherwise", t);
            keyed(&reader, suite, sequence, limit);
            memcpy(wire, sealed[t], (size_t)made);
            plain = NULL;
            int64_t back = httpasm_tls12_open(&reader, wire, (size_t)made, &plain);
            FUZZ_CHECK(back == (int64_t)length && plain == wire + 5 + explicit_nonce && memcmp(plain, content, length) == 0,
                       "opened back %lld, not %zu", (long long)back, length);

            /* one octet changed: refused, with the alert its place names (a changed length octet never equals the
               record's: decode_error comes first) */
            size_t at = forge % (size_t)made;
            memcpy(wire, sealed[t], (size_t)made);
            wire[at] ^= (uint8_t)(1 + (data[n - 1] % 255));
            keyed(&reader, suite, sequence, limit);
            plain = NULL;
            int64_t forged = httpasm_tls12_open(&reader, wire, (size_t)made, &plain);
            int64_t expected = at == 3 || at == 4 ? -HTTPASM_TLS_ALERT_DECODE_ERROR : -HTTPASM_TLS_ALERT_BAD_RECORD_MAC;
            FUZZ_CHECK(forged == expected, "octet %zu changed: %lld, not %lld", at, (long long)forged, (long long)expected);
            FUZZ_CHECK(plain == NULL && reader.sequence == sequence, "a forgery moved the reader");
        }
    }
    httpasm_cpu_limit(HTTPASM_CPU_ALL);
    return 0;
}
