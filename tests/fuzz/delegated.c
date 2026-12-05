/*
 * delegated.c - fuzzes RFC 9345's delegated credentials (tls/delegated.asm, tls/config.asm; M2 step
 * 4f3): a credential's octets handed to a configuration's init - httpasm_tls13_server_config_init
 * and httpasm_tls13_client_config_init with the input as .dc - which reads it whole, checks its
 * schemes, its key, its expiry against the leaf and the leaf's extensions, verifies the
 * delegation's signature over its three parts, matches its key to .dc_key, and builds the second
 * Certificate message around it. The leaf and the keys are tests/native/delegation.h's (an
 * Ed25519 leaf that may delegate, a P-256 credential key); setup makes one valid credential with
 * the maker, for each role.
 *
 * The input: the fuzz hash's lowest bit picks the input as the credential whole, or the valid
 * credential (the next bit: the server's or the client's) with the input written over it from an
 * offset the hash picks (cut to the credential's length), so mutations reach the checks past the
 * syntax - the schemes, the key, the times, the signature. For every input, at every CPU tier, it
 * requires:
 *   - each init's answer 0 or -1 (a credential never makes another), the same at every tier, and
 *     never both roles taking one credential (the delegation signs one role's context) - once init
 *     had the room it asked for: a first call gets 2,048 octets, as a caller sizing for a usual
 *     chain would, and a credential whose messages need more answers -3 with certificate_length
 *     past that (an honest -3), then the call again in exactly that room answers (httpasm.h's
 *     two-call protocol; M3 step 10d's campaign reached a 1,342-octet credential that needs it);
 *   - an accepted credential parsing by the model (the RFC's struct, every length whole), its
 *     scheme one the credential may use (ecdsa_*, ed25519, ed448, rsa_pss_pss_*: never rsae) and
 *     the configuration's .dc_schemes its two schemes, .dc_expiry the leaf's notBefore plus its
 *     valid_time and before the leaf's notAfter, its key the fixture's (the only one .dc_key
 *     matches), and the second Certificate message the model's (the first with the extension in
 *     the leaf's entry);
 *   - no read past the input: it sits against an inaccessible page.
 */
#include "fuzz.h"
#include "../native/delegation.h"

static httpasm_private_key leaf_key, dc_key;
static uint8_t valid[2][512];                       /* [0] the server's credential, [1] the client's */
static size_t valid_n[2];
static uint8_t credential[FUZZ_MAX];                /* the input's credential (a copy: placed below) */
static uint8_t certificates[FUZZ_TIERS][2][2048];   /* each init's first room, a usual caller's guess */
static int answers[FUZZ_TIERS][2];

/* grown: the room init's second call gets after -3 (M3 step 10d: the campaign's 30 minutes reached a
 * 1,342-octet credential, whose two Certificate messages need more than 2,048 octets) - exactly the
 * certificate_length init asked for, grown as inputs need it and kept for the next. */
static uint8_t *grown;
static size_t grown_room;

/* room_for: init's documented protocol after -3 (httpasm.h: "config->certificate_length then holds
 * the octets needed") - the need must pass the capacity refused (an honest -3), and the room comes
 * back exactly that large, so the second call proves init fits in what it asked for.
 *   needed  certificate_length after -3; refused  the capacity that call had.
 *   Returns the room (grown's); aborts through FUZZ_CHECK on a dishonest -3, or when no memory. */
static uint8_t *room_for(size_t needed, size_t refused)
{
    FUZZ_CHECK(needed > refused, "-3 asking for %zu octets when %zu were given", needed, refused);
    if (needed > grown_room) {
        free(grown);
        grown = malloc(needed);
        if (grown == NULL)
            abort();
        grown_room = needed;
    }
    return grown;
}

/* fuzz_dc_clock: the configurations' clock (the fixtures' time: an hour past the leaf's notBefore). */
static uint64_t fuzz_dc_clock(void *context)
{
    (void)context;
    return DC_NOW_MS;
}

/* fuzz_dc_draw: the maker's and the configurations' random source: a counter (the same octets at
 * every tier). */
static int fuzz_dc_draw(void *context, uint8_t *out, size_t n)
{
    static uint64_t counter;
    (void)context;
    for (size_t i = 0; i < n; i++)
        out[i] = (uint8_t)((++counter * 0x9E3779B97F4A7C15ull) >> 56);
    return 0;
}

/* setup: the keys loaded and one valid credential made per role, once. Aborts on any refusal. */
static void setup(void)
{
    if (httpasm_private_key_load(&leaf_key, dc_leaf_key_der, sizeof dc_leaf_key_der) != HTTPASM_KEY_ED25519
        || httpasm_private_key_load(&dc_key, dc_key_der, sizeof dc_key_der) != HTTPASM_KEY_P256)
        abort();
    for (int role = 0; role < 2; role++) {
        httpasm_tls_delegation d;
        memset(&d, 0, sizeof d);
        d.certificate = dc_leaf_der;
        d.certificate_length = sizeof dc_leaf_der;
        d.certificate_key = &leaf_key;
        d.public_key = dc_spki_der;
        d.public_key_length = sizeof dc_spki_der;
        d.algorithm = HTTPASM_TLS_SCHEME_ED25519;
        d.dc_cert_verify_algorithm = HTTPASM_TLS_SCHEME_ECDSA_SECP256R1_SHA256;
        d.valid_time = DC_VALID_TIME;
        d.role = (uint32_t)role;
        d.random = fuzz_dc_draw;
        int64_t n = httpasm_tls_delegated_credential_make(valid[role], sizeof valid[role], &d);
        if (n <= 0)
            abort();
        valid_n[role] = (size_t)n;
    }
}

/* model: a DelegatedCredential's fields from dc[0..n) by the RFC's struct, every length whole.
 * Returns 0 with the fields, or -1. */
static int model(const uint8_t *dc, size_t n, uint32_t *valid_time, uint16_t *scheme, size_t *key_at, size_t *key_n,
                 uint16_t *algorithm)
{
    if (n < 9)
        return -1;
    *valid_time = (uint32_t)dc[0] << 24 | (uint32_t)dc[1] << 16 | (uint32_t)dc[2] << 8 | dc[3];
    *scheme = (uint16_t)(dc[4] << 8 | dc[5]);
    size_t key = (size_t)dc[6] << 16 | (size_t)dc[7] << 8 | dc[8];
    if (key == 0 || n < 9 + key + 4)
        return -1;
    *key_at = 9;
    *key_n = key;
    *algorithm = (uint16_t)(dc[9 + key] << 8 | dc[10 + key]);
    size_t signature = (size_t)dc[11 + key] << 8 | dc[12 + key];
    return signature != 0 && 13 + key + signature == n ? 0 : -1;
}

/* accepted_holds: the checks of a configuration that took the credential dc[0..n): its out
 * fields (either role's: the same at the same offsets), passed by value so one routine serves
 * both structs.
 *   certificate, certificate_length  its Certificate message (the second follows it);
 *   expiry, schemes  .dc_expiry and .dc_schemes; dc, n  the credential. */
static void accepted_holds(const uint8_t *certificate, size_t certificate_length, uint64_t expiry, uint64_t schemes,
                           const uint8_t *dc, size_t n)
{
    uint32_t valid_time;
    uint16_t scheme, algorithm;
    size_t key_at, key_n;
    FUZZ_CHECK(model(dc, n, &valid_time, &scheme, &key_at, &key_n, &algorithm) == 0, "an accepted credential the model does not read");
    FUZZ_CHECK(scheme == 0x0403 || scheme == 0x0503 || scheme == 0x0603 || scheme == 0x0807 || scheme == 0x0808
               || (scheme >= 0x0809 && scheme <= 0x080B), "an accepted credential's scheme %04x", scheme);
    FUZZ_CHECK(schemes == ((uint64_t)scheme | (uint64_t)algorithm << 16), "dc_schemes %llx", (unsigned long long)schemes);
    FUZZ_CHECK(expiry == DC_LEAF_NOT_BEFORE + valid_time, "dc_expiry %llu", (unsigned long long)expiry);
    FUZZ_CHECK(key_n == sizeof dc_spki_der && memcmp(dc + key_at, dc_spki_der, key_n) == 0, "an accepted credential of another key");
    /* the second message: the first with the leaf entry's extensions holding the credential */
    const uint8_t *first = certificate, *second = certificate + certificate_length;
    size_t leaf = sizeof dc_leaf_der;
    FUZZ_CHECK(certificate_length == 4 + 1 + 3 + 3 + leaf + 2, "the first message's length");
    FUZZ_CHECK(memcmp(second + 8, first + 8, 3 + leaf) == 0, "the second message's leaf entry");
    const uint8_t *ext = second + 8 + 3 + leaf;
    FUZZ_CHECK(((size_t)ext[0] << 8 | ext[1]) == 4 + n && ext[2] == 0 && ext[3] == 34 && ((size_t)ext[4] << 8 | ext[5]) == n
               && memcmp(ext + 6, dc, n) == 0, "the second message's extension");
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t n)
{
    static int ready;
    if (!ready) {
        setup();
        ready = 1;
    }
    if (n > FUZZ_MAX || n == 0)
        return 0;
    uint64_t hash = fuzz_hash(data, n);
    /* the credential: the input whole, or a valid one with the input written over it */
    size_t length = n;
    if (hash & 1) {
        int role = (int)(hash >> 1 & 1);
        length = valid_n[role];
        memcpy(credential, valid[role], length);
        size_t at = (size_t)(hash >> 8) % length;
        size_t k = n < length - at ? n : length - at;
        memcpy(credential + at, data, k);
    } else {
        memcpy(credential, data, n);
    }
    const uint8_t *chain[1] = { dc_leaf_der };
    size_t lengths[1] = { sizeof dc_leaf_der };
    for (size_t t = 0; t < FUZZ_TIERS; t++) {
        httpasm_cpu_limit(fuzz_caps[t]);
        uint8_t *in = fuzz_place(credential, length);
        for (int role = 0; role < 2; role++) {
            static httpasm_tls13_server_config server;
            static httpasm_tls13_client_config client;
            memset(&server, 0, sizeof server);
            memset(&client, 0, sizeof client);
            if (role == 0) {
                server.key = &leaf_key;
                server.random = fuzz_dc_draw;
                server.time = fuzz_dc_clock;
                server.dc = in;
                server.dc_length = length;
                server.dc_key = &dc_key;
                answers[t][0] = httpasm_tls13_server_config_init(&server, chain, lengths, 1, certificates[t][0], sizeof certificates[t][0]);
                if (answers[t][0] == -3) {
                    /* (10d) too large for the first room: called again in the room it asked for, whose
                       answer stands (the same configuration, as httpasm.h's two-call protocol has it) */
                    size_t needed = server.certificate_length;
                    answers[t][0] = httpasm_tls13_server_config_init(&server, chain, lengths, 1, room_for(needed, sizeof certificates[t][0]), needed);
                }
                if (answers[t][0] == 0)
                    accepted_holds(server.certificate, server.certificate_length, server.dc_expiry, server.dc_schemes, in, length);
            } else {
                client.key = &leaf_key;
                client.random = fuzz_dc_draw;
                client.time = fuzz_dc_clock;
                client.dc = in;
                client.dc_length = length;
                client.dc_key = &dc_key;
                answers[t][1] = httpasm_tls13_client_config_init(&client, chain, lengths, 1, certificates[t][1], sizeof certificates[t][1]);
                if (answers[t][1] == -3) {
                    /* (10d) as the server's: the room it asked for, then its answer */
                    size_t needed = client.certificate_length;
                    answers[t][1] = httpasm_tls13_client_config_init(&client, chain, lengths, 1, room_for(needed, sizeof certificates[t][1]), needed);
                }
                if (answers[t][1] == 0)
                    accepted_holds(client.certificate, client.certificate_length, client.dc_expiry, client.dc_schemes, in, length);
            }
            FUZZ_CHECK(answers[t][role] == 0 || answers[t][role] == -1, "role %d: init answered %d", role, answers[t][role]);
            FUZZ_CHECK(answers[t][role] == answers[0][role], "tier %zu, role %d: another answer", t, role);
        }
        /* one credential is one role's: the two inits never both take it */
        FUZZ_CHECK(!(answers[t][0] == 0 && answers[t][1] == 0), "both roles took one credential");
    }
    httpasm_cpu_limit(HTTPASM_CPU_ALL);
    return 0;
}
