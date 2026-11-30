/*
 * ech.c - fuzzes Encrypted Client Hello's server side (RFC 9849; M2 step 4f5): tls/ech.asm's
 * rebuilding of ClientHelloInner from EncodedClientHelloInner (5.1: the padding, the session id,
 * ech_outer_extensions' references and their order, the room) and everything the server engine
 * then does with the inner hello - the surface an ECH server exposes past its decryption, which
 * random octets in an encrypted_client_hello never reach (they do not open: tls_server.c's
 * configuration [1] holds an ECH key for those).
 *
 * The input is the decrypted EncodedClientHelloInner a hostile client chose. The harness seals it
 * - the library's own HPKE (httpasm_hpke_setup_sender with a fixed ikm, httpasm_hpke_seal) - into
 * a ClientHelloOuter to the server's ECH key, built from a fixed template: server_name (the
 * public_name), supported_versions, supported_groups (x25519), key_share (an x25519 share),
 * signature_algorithms (ed25519), psk_key_exchange_modes, record_size_limit, then
 * encrypted_client_hello (HKDF-SHA256, AES-128-GCM, config_id 7, enc, the payload) - so an
 * input's ech_outer_extensions find real extensions to name. The hash's low bit makes TCP cut the
 * record where the hash says. The server: tls_server.c's Ed25519 fuzz key and certificate, the
 * library's groups and suites, an X25519 ECH key (a fuzz key) with its config and retry list, a
 * counter as the random source. For every input, at every CPU tier, it requires:
 *   - each call's answer one receive may give (tls_server.c's contract), events NONE alone (the
 *     input cannot key a Finished), and after a failure the same failure again, nothing more out;
 *   - a hello taken whole leaves ECH accepted (it opened by construction: anything else the
 *     server does not like it refuses with an alert);
 *   - the output a sequence of whole records a server may send;
 *   - the same answers, events and output at every tier;
 *   - no read past the outer hello (against an inaccessible page) and no write past the
 *     connection's memory (between guard pages).
 * Inputs over 15,000 octets are skipped: the outer hello stays one record.
 */
#include "fuzz.h"

/* The fuzz key: PKCS#8 Ed25519, and a certificate for it (tls_server.c's pair). */
static const uint8_t key_der[48] = {
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
    0x05, 0x55, 0x06, 0x5a, 0xde, 0x7a, 0x65, 0xe3, 0x96, 0x71, 0x53, 0x36, 0x26, 0x7d, 0x7b, 0x22,
    0xc8, 0x82, 0xde, 0x0a, 0xa2, 0xd4, 0x8a, 0xc0, 0x61, 0x68, 0xee, 0x4e, 0x6e, 0x82, 0xa8, 0x41,
};
static const uint8_t cert_der[312] = {
    0x30, 0x82, 0x01, 0x34, 0x30, 0x81, 0xe7, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x14, 0x4b, 0xd7,
    0x09, 0x49, 0xd0, 0xc0, 0xda, 0x8f, 0x6a, 0xb7, 0x51, 0x2a, 0x28, 0x13, 0x87, 0x8a, 0x3e, 0x94,
    0x3f, 0xe2, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x30, 0x0f, 0x31, 0x0d, 0x30, 0x0b, 0x06,
    0x03, 0x55, 0x04, 0x03, 0x0c, 0x04, 0x66, 0x75, 0x7a, 0x7a, 0x30, 0x20, 0x17, 0x0d, 0x32, 0x36,
    0x31, 0x31, 0x32, 0x38, 0x30, 0x34, 0x32, 0x35, 0x34, 0x31, 0x5a, 0x18, 0x0f, 0x32, 0x31, 0x32,
    0x36, 0x31, 0x31, 0x30, 0x34, 0x30, 0x34, 0x32, 0x35, 0x34, 0x31, 0x5a, 0x30, 0x0f, 0x31, 0x0d,
    0x30, 0x0b, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x04, 0x66, 0x75, 0x7a, 0x7a, 0x30, 0x2a, 0x30,
    0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00, 0x43, 0xdf, 0x9b, 0xa0, 0x7b, 0xcb, 0xf6,
    0xd3, 0x6f, 0x1f, 0x2d, 0x95, 0xe6, 0x84, 0xa4, 0xf1, 0x5e, 0x5a, 0x34, 0xa3, 0x60, 0xf8, 0x54,
    0x64, 0x3a, 0xd4, 0xc9, 0x53, 0x34, 0xcd, 0x2a, 0x19, 0xa3, 0x53, 0x30, 0x51, 0x30, 0x1d, 0x06,
    0x03, 0x55, 0x1d, 0x0e, 0x04, 0x16, 0x04, 0x14, 0xb9, 0x3c, 0xa5, 0x04, 0x44, 0xe6, 0x1f, 0x04,
    0x43, 0x15, 0xba, 0x69, 0x64, 0xd7, 0xf6, 0xeb, 0xe9, 0xba, 0x58, 0x90, 0x30, 0x1f, 0x06, 0x03,
    0x55, 0x1d, 0x23, 0x04, 0x18, 0x30, 0x16, 0x80, 0x14, 0xb9, 0x3c, 0xa5, 0x04, 0x44, 0xe6, 0x1f,
    0x04, 0x43, 0x15, 0xba, 0x69, 0x64, 0xd7, 0xf6, 0xeb, 0xe9, 0xba, 0x58, 0x90, 0x30, 0x0f, 0x06,
    0x03, 0x55, 0x1d, 0x13, 0x01, 0x01, 0xff, 0x04, 0x05, 0x30, 0x03, 0x01, 0x01, 0xff, 0x30, 0x05,
    0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x41, 0x00, 0x1f, 0xdd, 0x64, 0x30, 0x0f, 0x64, 0x6b, 0xb9,
    0xee, 0x3a, 0x8b, 0xd2, 0x47, 0x5e, 0xb4, 0x84, 0xb9, 0x80, 0xbf, 0x58, 0xe4, 0x8e, 0xaa, 0x8d,
    0x90, 0x65, 0xea, 0x58, 0xb1, 0x19, 0xce, 0x52, 0x4a, 0x5b, 0x4f, 0x95, 0x26, 0x93, 0x22, 0x4e,
    0x04, 0x59, 0x01, 0x8d, 0x30, 0x03, 0x03, 0xbd, 0x58, 0x2d, 0x9e, 0x5e, 0x72, 0x0a, 0x13, 0xf5,
    0xc7, 0x1e, 0xed, 0xc8, 0x82, 0x0c, 0x5b, 0x0b,
};

static const uint8_t ech_sk[32] = {                 /* the server's ECH key (X25519): a fuzz key */
    0x61, 0x0e, 0xc8, 0x4f, 0x1b, 0x22, 0x9d, 0x70, 0x38, 0x55, 0xa7, 0x0c, 0x13, 0x9f, 0x44, 0xe2,
    0x5a, 0x80, 0x07, 0xbd, 0x2e, 0x63, 0x91, 0xd4, 0x7c, 0x0f, 0x36, 0xaa, 0x58, 0x1d, 0xc9, 0x40,
};
static const uint8_t ech_ikm[32] = {                /* the harness's ephemeral key material: fixed */
    0x1d, 0x93, 0x40, 0x77, 0xa5, 0x0b, 0xe6, 0x2c, 0x88, 0x31, 0x5f, 0xd0, 0x6e, 0x14, 0xb7, 0x29,
    0x03, 0xca, 0x7d, 0x52, 0x9e, 0x46, 0xf1, 0x0a, 0x65, 0xbb, 0x27, 0x80, 0x3c, 0xde, 0x18, 0x99,
};

static httpasm_private_key key;
static httpasm_tls13_server_config config;
static uint8_t certificate[400];
static uint8_t ech_config[128];                     /* the ECHConfig, by httpasm_tls_ech_config_make */
static size_t ech_config_n;
static uint8_t retry[2 + 128];                      /* its ECHConfigList: the retry configs */
static httpasm_tls_ech_key ech_key;
static uint8_t *memory;
static httpasm_tls13_connection connection;
static uint64_t counter;

enum { INPUT_MAX = 15000 };                         /* an outer hello of one record holds it */
static uint8_t hello_record[5 + 4 + 512 + INPUT_MAX + 16];
static size_t hello_n;

/* draw: the random source, a counter's octets: the same at every tier for the same input.
 *   context  unused; out, length  where the octets go. Returns 0 (it never fails). */
static int draw(void *context, uint8_t *out, size_t length)
{
    (void)context;
    for (size_t i = 0; i < length; i++)
        out[i] = (uint8_t)((++counter * 0x9E3779B97F4A7C15ull) >> 56);
    return 0;
}

/* guarded: `size` octets (a multiple of 16) ending exactly against an inaccessible page, with
 * another before them (tls_server.c's), so a write past the connection's memory faults.
 *   size  the octets. Returns their start; aborts when the pages cannot be mapped. */
static uint8_t *guarded(size_t size)
{
    size_t pages = (size + FUZZ_PAGE - 1) / FUZZ_PAGE;
    uint8_t *map = mmap(NULL, (pages + 2) * FUZZ_PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (map == MAP_FAILED || mprotect(map, FUZZ_PAGE, PROT_NONE) != 0
        || mprotect(map + (pages + 1) * FUZZ_PAGE, FUZZ_PAGE, PROT_NONE) != 0)
        abort();
    return map + (pages + 1) * FUZZ_PAGE - size;
}

/* setup: the key, the ECH key's config and retry list, the configuration and its memory, once.
 * Aborts on any refusal (the fuzzer would test nothing). */
static void setup(void)
{
    if (httpasm_private_key_load(&key, key_der, sizeof key_der) != HTTPASM_KEY_ED25519)
        abort();
    static const uint16_t suites[2] = { HTTPASM_HPKE_KDF_SHA256, HTTPASM_HPKE_AEAD_AES128_GCM };
    httpasm_tls_ech_config_params params = {
        .config_id = 7, .maximum_name_length = 32, .kem = HTTPASM_HPKE_KEM_X25519_SHA256,
        .suite_count = 1, .suites = suites, .key = ech_sk, .key_length = sizeof ech_sk,
        .public_name = (const uint8_t *)"public.example", .public_name_length = 14,
    };
    int64_t made = httpasm_tls_ech_config_make(ech_config, sizeof ech_config, &params);
    if (made <= 0)
        abort();
    ech_config_n = (size_t)made;
    retry[0] = (uint8_t)(ech_config_n >> 8), retry[1] = (uint8_t)ech_config_n;
    memcpy(retry + 2, ech_config, ech_config_n);
    ech_key = (httpasm_tls_ech_key){ ech_config, ech_config_n, ech_sk, sizeof ech_sk };
    const uint8_t *chain[1] = { cert_der };
    size_t lengths[1] = { sizeof cert_der };
    config.key = &key;
    config.random = draw;
    config.ech_keys = &ech_key;
    config.ech_key_count = 1;
    config.ech_retry = retry;
    config.ech_retry_length = 2 + ech_config_n;
    if (httpasm_tls13_server_config_init(&config, chain, lengths, 1, certificate, sizeof certificate) != 0)
        abort();
    memory = guarded(config.memory);
}

/* put: octets appended at a cursor.
 *   at  the cursor (advanced); p, n  the octets. */
static void put(uint8_t **at, const void *p, size_t n)
{
    memcpy(*at, p, n);
    *at += n;
}

/* seal: the outer hello's record around an input (the file's header): the template, then
 * encrypted_client_hello whose payload is Seal(the hello but its header with the payload zeroed,
 * the input) under SetupBaseS(the config's key, "tls ech" || 0 || ECHConfig) with the fixed ikm.
 *   data, n  the input (INPUT_MAX at most). Fills hello_record, hello_n; aborts when HPKE refuses. */
static void seal(const uint8_t *data, size_t n)
{
    static const uint8_t template[] = {
        0x00, 0x00, 0x00, 0x13, 0x00, 0x11, 0x00, 0x00, 0x0e, 'p', 'u', 'b', 'l', 'i', 'c', '.', 'e', 'x', 'a', 'm', 'p', 'l', 'e',
        0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04,                           /* supported_versions */
        0x00, 0x0a, 0x00, 0x04, 0x00, 0x02, 0x00, 0x1d,                     /* supported_groups: x25519 */
        0x00, 0x33, 0x00, 0x26, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20,         /* key_share: x25519, u = 9 */
        0x09, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0x00, 0x0d, 0x00, 0x04, 0x00, 0x02, 0x08, 0x07,                     /* signature_algorithms: ed25519 */
        0x00, 0x2d, 0x00, 0x02, 0x01, 0x01,                                 /* psk_key_exchange_modes */
        0x00, 0x1c, 0x00, 0x02, 0x40, 0x01,                                 /* record_size_limit */
    };
    static uint8_t info[8 + 128];
    memcpy(info, "tls ech", 8);
    memcpy(info + 8, ech_config, ech_config_n);
    httpasm_hpke_params params = {
        .kem = HTTPASM_HPKE_KEM_X25519_SHA256, .kdf = HTTPASM_HPKE_KDF_SHA256, .aead = HTTPASM_HPKE_AEAD_AES128_GCM,
        .info = info, .info_length = 8 + ech_config_n,
        .peer = ech_config + 9, .peer_length = 32,               /* (FE0D, length, config_id, kem, the key's length) */
        .ikm = ech_ikm, .ikm_length = sizeof ech_ikm,
    };
    static httpasm_hpke_context context;
    uint8_t enc[32];
    if (httpasm_hpke_setup_sender(&context, &params, enc, sizeof enc) != 32)
        abort();
    uint8_t *body = hello_record + 9, *at = body;
    put(&at, "\x03\x03", 2);
    for (int i = 0; i < 32; i++)
        *at++ = (uint8_t)(0xA0 + i);                             /* random */
    *at++ = 32;
    for (int i = 0; i < 32; i++)
        *at++ = (uint8_t)(0x50 ^ i);                             /* legacy_session_id */
    put(&at, "\x00\x06\x13\x01\x13\x02\x13\x03\x01\x00", 10);  /* suites, compression */
    size_t extensions = sizeof template + 4 + 10 + 32 + 2 + n + 16;
    *at++ = (uint8_t)(extensions >> 8), *at++ = (uint8_t)extensions;
    put(&at, template, sizeof template);
    size_t ech_data = 10 + 32 + 2 + n + 16;
    uint8_t head[] = { 0xfe, 0x0d, (uint8_t)(ech_data >> 8), (uint8_t)ech_data, 0, 0, 1, 0, 1, 7, 0, 32 };
    put(&at, head, sizeof head);
    put(&at, enc, sizeof enc);
    *at++ = (uint8_t)((n + 16) >> 8), *at++ = (uint8_t)(n + 16);
    uint8_t *payload = at;
    memset(payload, 0, n + 16);
    at += n + 16;
    size_t body_n = (size_t)(at - body);
    static uint8_t sealed[INPUT_MAX + 16];
    if (httpasm_hpke_seal(&context, body, body_n, data, n, sealed) != (int64_t)(n + 16))
        abort();
    memcpy(payload, sealed, n + 16);
    httpasm_hpke_wipe(&context);
    uint8_t *h = hello_record;
    size_t message = 4 + body_n;
    h[0] = 22, h[1] = 3, h[2] = 3, h[3] = (uint8_t)(message >> 8), h[4] = (uint8_t)message;
    h[5] = 1, h[6] = (uint8_t)(body_n >> 16), h[7] = (uint8_t)(body_n >> 8), h[8] = (uint8_t)body_n;
    hello_n = 5 + message;
}

/* What one tier saw: each call's answer and event, and the output. */
enum { CALLS_MAX = 4096, OUTPUT_MAX = 1 << 20 };
static int64_t answers[FUZZ_TIERS][CALLS_MAX];
static uint32_t events[FUZZ_TIERS][CALLS_MAX];
static size_t calls[FUZZ_TIERS];
static uint8_t output[FUZZ_TIERS][OUTPUT_MAX];
static size_t output_n[FUZZ_TIERS];

/* take: the output queued, appended to the tier's and taken off the connection.
 *   t  the tier. */
static void take(size_t t)
{
    const uint8_t *out;
    size_t n = httpasm_tls13_output(&connection, &out);
    FUZZ_CHECK(output_n[t] + n <= OUTPUT_MAX, "output past %d octets", OUTPUT_MAX);
    memcpy(output[t] + output_n[t], out, n);
    output_n[t] += n;
    httpasm_tls13_output_done(&connection, n);
}

/* check_records: the output a sequence of whole records a server may send (tls_server.c's).
 *   o, n  the output. */
static void check_records(const uint8_t *o, size_t n)
{
    size_t at = 0;
    while (at < n) {
        FUZZ_CHECK(n - at >= 5, "a record header cut at %zu", at);
        unsigned type = o[at], length = (unsigned)o[at + 3] << 8 | o[at + 4];
        FUZZ_CHECK(type >= 20 && type <= 23, "a record of type %u", type);
        FUZZ_CHECK(o[at + 1] == 3 && o[at + 2] == 3, "legacy_record_version %02x%02x", o[at + 1], o[at + 2]);
        FUZZ_CHECK(length <= (type == 23 ? 16384u + 256 : 16384u) && length > 0, "a record of %u octets", length);
        FUZZ_CHECK(n - at - 5 >= length, "a record cut");
        if (type == 21)
            FUZZ_CHECK(length == 2 && o[at + 5] == 2, "a plaintext alert of %u octets, level %u", length, o[at + 5]);
        if (type == 20)
            FUZZ_CHECK(length == 1 && o[at + 5] == 1, "a change_cipher_spec");
        at += 5 + length;
    }
}

/* LLVMFuzzerTestOneInput: an EncodedClientHelloInner, sealed into an outer hello and served at
 * every tier (the file's header).
 *   data, n  the input. Returns 0. */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t n)
{
    static int ready;
    if (n > INPUT_MAX)
        return 0;
    if (!ready) {
        setup();
        ready = 1;
    }
    seal(data, n);
    uint64_t hash = fuzz_hash(data, n);
    size_t cuts[16];
    size_t k = (hash & 1) ? fuzz_cuts(hash >> 1, hello_n, cuts, 16) : 0;
    for (size_t t = 0; t < FUZZ_TIERS; t++) {
        httpasm_cpu_limit(fuzz_caps[t]);
        counter = 0;
        calls[t] = 0;
        output_n[t] = 0;
        FUZZ_CHECK(httpasm_tls13_server_init(&connection, &config, memory, config.memory) == 0, "init");
        uint8_t *in = fuzz_place(hello_record, hello_n);
        size_t at = 0;
        int failed = 0;
        uint32_t alert = 0;
        for (size_t c = 0; c <= k && !failed; c++) {
            size_t have = c < k ? cuts[c] : hello_n;        /* what TCP delivered so far */
            while (at < have && !failed) {
                httpasm_tls13_event e;
                int64_t r = httpasm_tls13_receive(&connection, in + at, have - at, &e);
                FUZZ_CHECK(calls[t] < CALLS_MAX, "calls");
                answers[t][calls[t]] = r;
                events[t][calls[t]] = e.kind | e.alert << 8 | e.flags << 16;
                calls[t]++;
                take(t);
                if (r == 0) {
                    FUZZ_CHECK(e.kind == HTTPASM_TLS_EVENT_NONE, "0 with event %u", e.kind);
                    break;                                  /* a record not whole: more octets */
                }
                if (r < 0) {
                    FUZZ_CHECK(r == -1 && e.kind == HTTPASM_TLS_EVENT_FAILED, "answer %lld, event %u", (long long)r, e.kind);
                    failed = 1;
                    alert = e.alert;
                    break;
                }
                FUZZ_CHECK((size_t)r <= have - at, "consumed %lld of %zu", (long long)r, have - at);
                FUZZ_CHECK(e.kind == HTTPASM_TLS_EVENT_NONE, "event %u", e.kind);
                at += (size_t)r;
            }
        }
        if (failed) {
            /* a failed connection answers the same again, and says nothing more */
            httpasm_tls13_event e;
            int64_t again = httpasm_tls13_receive(&connection, in, hello_n, &e);
            FUZZ_CHECK(again == -1 && e.kind == HTTPASM_TLS_EVENT_FAILED && e.alert == alert,
                       "after the failure: %lld, alert %u", (long long)again, e.alert);
            const uint8_t *out;
            FUZZ_CHECK(httpasm_tls13_output(&connection, &out) == 0, "output after the failure");
        } else {
            /* the hello taken whole: ECH settled, accepted (the input opened, rebuilt and read) */
            FUZZ_CHECK(httpasm_tls13_ech(&connection, NULL, NULL) == HTTPASM_TLS_ECH_ACCEPTED,
                       "ECH %d after a hello it opened", httpasm_tls13_ech(&connection, NULL, NULL));
        }
        check_records(output[t], output_n[t]);
        httpasm_tls13_wipe(&connection);
        if (t > 0) {
            FUZZ_CHECK(calls[t] == calls[0] && memcmp(answers[t], answers[0], calls[0] * sizeof answers[0][0]) == 0
                       && memcmp(events[t], events[0], calls[0] * sizeof events[0][0]) == 0, "tier %zu answered otherwise", t);
            FUZZ_CHECK(output_n[t] == output_n[0] && memcmp(output[t], output[0], output_n[0]) == 0, "tier %zu sent other octets", t);
        }
    }
    httpasm_cpu_limit(HTTPASM_CPU_ALL);
    return 0;
}
