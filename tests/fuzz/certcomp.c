/*
 * certcomp.c - fuzzes TLS certificate compression's receiving side (RFC 8879; tls/compression.asm,
 * tls/client.asm, tls/server.asm; M2 step 4g): a CompressedCertificate a hostile peer chose,
 * taken by the library's engine - its fields read, its algorithm judged against what was
 * offered, its uncompressed_length against max_message, its data decoded by zlib, Brotli or
 * Zstandard into the peer-chain span with exactly the announced room, and the decoded body read
 * as the Certificate it stands for. Random octets never reach that: the message travels under the
 * handshake's keys (tls_server.c and tls_client.c stop at the encryption).
 *
 * So the harness makes the library seal it: a client and a server of the library's own
 * (tls_server.c's Ed25519 fuzz key and certificate for both, client authentication required,
 * every algorithm enabled on both sides, max_message 128 KiB, a counter as the random source)
 * handshake in memory, and the sending side's configuration has the input written into its
 * precompressed slot - .compressed, zstd's slot the only one with a length - so its engine puts
 * the input in its flight in the Certificate's place, protected and hashed like any message, and
 * the receiving engine takes it. The fuzz hash's lowest bit picks the direction (the server's
 * Certificate to the client, or the client's to the server); its next bit, the input's role:
 * the CompressedCertificate's body whole (algorithm, uncompressed_length, the data's length, the
 * data), or the library's own valid body in the algorithm the hash's next bits pick, with the
 * input written over it from an offset the hash picks (cut to the body's length), so mutations
 * reach past the fields into the decoders and the Certificate reader. For every input, at every
 * CPU tier, it requires:
 *   - each call's answer one receive may give (an octet count, or -1 with EVENT_FAILED), never
 *     internal_error (the memory holds every message the input can make), and after a failure
 *     the same failure again, nothing more out;
 *   - a receiver that completes reports a peer chain and the input's algorithm
 *     (httpasm_tls13_compression's received);
 *   - the same answers, events and octets moved at every tier;
 *   - no write past either connection's memory (each between inaccessible pages: the decoders
 *     write into the peer-chain span, the reassembly span holds the message).
 * Inputs over 64 KiB less the body's head are skipped.
 */
#include "fuzz.h"

/* tls_server.c's fuzz key (PKCS#8 Ed25519) and its certificate */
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

enum {
    MAX_MESSAGE = 128 * 1024,                       /* both sides' max_message: a decoded body up to it */
    BUFFER = 80 * 1024,                             /* each configuration's buffer: the messages init
                                                       makes, then room for the input's message */
    EXTRA = 160 * 1024,                             /* memory past each configuration's own: the output
                                                       span holds a flight carrying the input */
    BODY_MAX = FUZZ_MAX - 4,
};

static httpasm_private_key key;
static httpasm_tls13_server_config server_config;
static httpasm_tls13_client_config client_config;
static uint8_t server_buffer[BUFFER], client_buffer[BUFFER];
static uint8_t valid[3][1024];                      /* the library's own bodies: zlib, brotli, zstd */
static size_t valid_n[3];
static uint8_t *server_memory, *client_memory;
static httpasm_tls13_connection server, client;
static uint64_t counter;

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
 * another before them (tls_server.c's). Aborts when the pages cannot be mapped. */
static uint8_t *guarded(size_t size)
{
    size_t pages = (size + FUZZ_PAGE - 1) / FUZZ_PAGE;
    uint8_t *map = mmap(NULL, (pages + 2) * FUZZ_PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (map == MAP_FAILED || mprotect(map, FUZZ_PAGE, PROT_NONE) != 0
        || mprotect(map + (pages + 1) * FUZZ_PAGE, FUZZ_PAGE, PROT_NONE) != 0)
        abort();
    return map + (pages + 1) * FUZZ_PAGE - size;
}

/* place: a CompressedCertificate (type 25, the body's uint24 length, the body) written where a
 * configuration's precompressed messages start, and its slots set so the engine sends it: zstd's
 * slot its length, every other 0 (the message sits at .compressed: no slot before it has octets).
 *   compressed  the configuration's .compressed; lengths  its .compressed_lengths; body, n  the
 *   body (n <= BODY_MAX). */
static void place(const uint8_t *compressed, uint32_t *lengths, const uint8_t *body, size_t n)
{
    uint8_t *at = (uint8_t *)compressed;            /* (the configuration's: our buffer) */
    at[0] = HTTPASM_TLS_COMPRESSED_CERTIFICATE;
    at[1] = (uint8_t)(n >> 16), at[2] = (uint8_t)(n >> 8), at[3] = (uint8_t)n;
    memcpy(at + 4, body, n);
    for (int i = 0; i < HTTPASM_TLS_COMPRESSED_MESSAGES; i++)
        lengths[i] = 0;
    lengths[2] = (uint32_t)(4 + n);
}

/* setup: the key, both configurations (every algorithm), the library's three valid bodies (read
 * out of the server configuration's slots before any input overwrites them), the memories.
 * Aborts on any refusal (the fuzzer would test nothing). */
static void setup(void)
{
    if (httpasm_private_key_load(&key, key_der, sizeof key_der) != HTTPASM_KEY_ED25519)
        abort();
    const uint8_t *chain[1] = { cert_der };
    size_t lengths[1] = { sizeof cert_der };
    server_config.key = &key;
    server_config.random = draw;
    server_config.flags = HTTPASM_TLS_CLIENT_AUTH_REQUIRE;
    server_config.max_message = MAX_MESSAGE;
    server_config.compression = HTTPASM_TLS_COMPRESS_ALL;
    client_config.key = &key;
    client_config.random = draw;
    client_config.max_message = MAX_MESSAGE;
    client_config.compression = HTTPASM_TLS_COMPRESS_ALL;
    if (httpasm_tls13_server_config_init(&server_config, chain, lengths, 1, server_buffer, sizeof server_buffer) != 0
        || httpasm_tls13_client_config_init(&client_config, chain, lengths, 1, client_buffer, sizeof client_buffer) != 0)
        abort();
    const uint8_t *at = server_config.compressed;
    for (int a = 0; a < 3; a++) {
        size_t m = server_config.compressed_lengths[a];
        if (m <= 4 || m - 4 > sizeof valid[a])
            abort();
        memcpy(valid[a], at + 4, m - 4);
        valid_n[a] = m - 4;
        at += m;
    }
    /* the input's message must fit after the messages init made (its place: .compressed) */
    if ((size_t)(server_config.compressed - server_buffer) + 4 + BODY_MAX > sizeof server_buffer
        || (size_t)(client_config.compressed - client_buffer) + 4 + BODY_MAX > sizeof client_buffer)
        abort();
    server_memory = guarded(server_config.memory + EXTRA);
    client_memory = guarded(client_config.memory + EXTRA);
}

/* What one tier saw: each call's answer and event, and the octets moved. */
enum { CALLS_MAX = 1024, MOVED_MAX = 1 << 19 };
static int64_t answers[FUZZ_TIERS][CALLS_MAX];
static uint32_t events[FUZZ_TIERS][CALLS_MAX];
static size_t calls[FUZZ_TIERS];
static uint8_t moved[FUZZ_TIERS][MOVED_MAX];
static size_t moved_n[FUZZ_TIERS];

/* pump: one side's whole output fed to the other, record by record (copied: receive opens records
 * in place), each answer and event recorded for the tier and held to the contract.
 *   t  the tier; from, to  the connections. Returns 1 while the receiver lives, 0 once it failed
 *   (its alert in *alert). */
static int pump(size_t t, httpasm_tls13_connection *from, httpasm_tls13_connection *to, uint32_t *alert)
{
    static uint8_t wire[MOVED_MAX];
    const uint8_t *queued;
    size_t n = httpasm_tls13_output(from, &queued);
    FUZZ_CHECK(n <= sizeof wire && moved_n[t] + n <= MOVED_MAX, "%zu octets out", n);
    memcpy(wire, queued, n);
    memcpy(moved[t] + moved_n[t], queued, n);
    moved_n[t] += n;
    httpasm_tls13_output_done(from, n);
    for (size_t at = 0; at < n;) {
        httpasm_tls13_event e;
        int64_t r = httpasm_tls13_receive(to, wire + at, n - at, &e);
        FUZZ_CHECK(calls[t] < CALLS_MAX, "calls");
        answers[t][calls[t]] = r;
        events[t][calls[t]] = e.kind | e.alert << 8 | e.flags << 16;
        calls[t]++;
        if (r < 0) {
            FUZZ_CHECK(r == -1 && e.kind == HTTPASM_TLS_EVENT_FAILED, "answer %lld, event %u", (long long)r, e.kind);
            FUZZ_CHECK(e.alert != HTTPASM_TLS_ALERT_INTERNAL_ERROR, "internal_error: the memory holds every message");
            *alert = e.alert;
            /* a failed connection answers the same again, and says nothing more */
            httpasm_tls13_event again;
            FUZZ_CHECK(httpasm_tls13_receive(to, wire, n, &again) == -1 && again.alert == e.alert, "after the failure");
            return 0;
        }
        FUZZ_CHECK(r > 0 && (size_t)r <= n - at, "consumed %lld of %zu", (long long)r, n - at);
        at += (size_t)r;
    }
    return 1;
}

/* LLVMFuzzerTestOneInput: the CompressedCertificate's body (the file's header), at every tier.
 *   data, n  the input. Returns 0. */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t n)
{
    static int ready;
    static uint8_t body[BODY_MAX];
    if (n > BODY_MAX)
        return 0;
    if (!ready) {
        setup();
        ready = 1;
    }
    uint64_t hash = fuzz_hash(data, n);
    int to_server = (int)(hash & 1);                /* the client's Certificate (1) or the server's (0) */
    size_t length = n;
    if (hash & 2) {
        /* the library's valid body in one algorithm, the input written over it from an offset */
        size_t a = (size_t)((hash >> 2) % 3);
        size_t at = valid_n[a] ? (size_t)((hash >> 4) % valid_n[a]) : 0;
        memcpy(body, valid[a], valid_n[a]);
        size_t k = n < valid_n[a] - at ? n : valid_n[a] - at;
        memcpy(body + at, data, k);
        length = valid_n[a];
    } else if (n != 0) {
        memcpy(body, data, n);
    }
    /* the sender's slot holds the input; the other side's none (its Certificate goes as it is) */
    if (to_server) {
        place(client_config.compressed, client_config.compressed_lengths, body, length);
        memset(server_config.compressed_lengths, 0, sizeof server_config.compressed_lengths);
    } else {
        place(server_config.compressed, server_config.compressed_lengths, body, length);
        memset(client_config.compressed_lengths, 0, sizeof client_config.compressed_lengths);
    }
    uint32_t algorithm = length >= 2 ? (uint32_t)body[0] << 8 | body[1] : 0;
    for (size_t t = 0; t < FUZZ_TIERS; t++) {
        httpasm_cpu_limit(fuzz_caps[t]);
        counter = 0;
        calls[t] = 0;
        moved_n[t] = 0;
        FUZZ_CHECK(httpasm_tls13_client_init(&client, &client_config, client_memory, client_config.memory + EXTRA, NULL) == 0, "client init");
        FUZZ_CHECK(httpasm_tls13_server_init(&server, &server_config, server_memory, server_config.memory + EXTRA) == 0, "server init");
        uint32_t alert = 0;
        int live = pump(t, &client, &server, &alert)        /* the hello */
                   && pump(t, &server, &client, &alert)     /* the server's flight: its Certificate */
                   && pump(t, &client, &server, &alert);    /* the client's: its Certificate, Finished */
        if (live) {
            /* both completed: the receiver took the input's message as a Certificate */
            httpasm_tls13_connection *receiver = to_server ? &server : &client;
            uint32_t received = 0;
            httpasm_tls13_compression(receiver, NULL, &received);
            FUZZ_CHECK(received == algorithm, "completed, the received algorithm %u, the input's %u", received, algorithm);
            FUZZ_CHECK(httpasm_tls13_peer_certificates(receiver, NULL, NULL) > 0, "completed without a peer chain");
            FUZZ_CHECK(httpasm_tls13_negotiated(&server, NULL, NULL, NULL) == 2 && httpasm_tls13_negotiated(&client, NULL, NULL, NULL) == 2,
                       "completed, not connected");
        }
        httpasm_tls13_wipe(&client);
        httpasm_tls13_wipe(&server);
        if (t > 0) {
            FUZZ_CHECK(calls[t] == calls[0] && memcmp(answers[t], answers[0], calls[0] * sizeof answers[0][0]) == 0
                       && memcmp(events[t], events[0], calls[0] * sizeof events[0][0]) == 0, "tier %zu answered otherwise", t);
            FUZZ_CHECK(moved_n[t] == moved_n[0] && memcmp(moved[t], moved[0], moved_n[0]) == 0, "tier %zu moved other octets", t);
        }
    }
    httpasm_cpu_limit(HTTPASM_CPU_ALL);
    return 0;
}
