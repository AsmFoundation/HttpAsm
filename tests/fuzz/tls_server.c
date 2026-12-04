/*
 * tls_server.c - fuzzes TLS 1.3's server engine (tls/engine.asm, tls/server.asm, tls/kex.asm,
 * tls/sign.asm): a server connection fed the octets a hostile client sends before it has
 * authenticated anything - its ClientHellos and whatever follows, in records cut where the input
 * says - the surface every server exposes to the whole network.
 *
 * The input is the client's octet stream; the fuzz hash (fuzz.h) picks where TCP cuts it, so the
 * engine sees records whole, cut, and several at once, and its lowest bit picks the server's
 * group policy (by share, or HTTPASM_TLS_SERVER_GROUP_ORDER: every retry path). The server: an
 * Ed25519 key and certificate (fixed below: a fuzz key, nothing else signs with it), the
 * library's 13 groups and 3 suites, a random source that is a counter (the same octets at every
 * tier, so outputs compare), and 4e's: ticket keys, a fixed clock, a replay filter started afresh
 * at every tier, 1,024 octets of 0-RTT allowed - so a hello's pre_shared_key is walked, its
 * identities opened as tickets and its binder judged. The hash's next two bits may put a prefix
 * before the input, made in setup by the library's own client against this server: a 0-RTT
 * resumption's first flight (its hello offering a ticket this server sealed, change_cipher_spec,
 * an early record), or a plain resumption's hello; the input then fuzzes what a server takes
 * after it accepted a PSK (and 0-RTT). 4f's: configuration [0] lists protocols (h2, http/1.1:
 * a hello's ALPN chosen from, or no_application_protocol) and keeps a key log (each secret read
 * whole), and (4g) compresses its Certificate in every algorithm - a hello's compress_certificate
 * read, its flight's CompressedCertificate chosen by it - and (7c) staples its leaf's OCSP
 * response: a hello's status_request is read (its CertificateStatusRequest's syntax: decode_error
 * otherwise) and, naming ocsp, takes the stapled twin, plain or compressed, into the flight;
 * [1] has an SNI callback - a name beginning "x" refused with unrecognized_name, one
 * beginning "s" switched to [0], any other kept - so a hello's server_name reaches the copy, the
 * callback and the switch. 4f5's: configuration [1] holds an ECH key (X25519, its config and retry
 * list), so a hello's encrypted_client_hello is judged - its syntax, an inner one from the
 * network refused, an outer one opened by no key (random octets do not open: tests/fuzz/ech.c
 * seals inputs that do) rejected with retry configs. (M3 step 9b) A hello offering TLS 1.2 and not
 * 1.3 takes the server down tls/server12.asm's path: the seeds' tls12-* streams
 * (Tls12ServerTests.WritesTheFuzzersSeeds) carry such hellos in each shape its negotiation branches
 * on, then a ClientKeyExchange of a valid share, ChangeCipherSpec and a Finished no input can make
 * right - the server's whole TLS 1.2 flight, its exchange and its check of the client's flight
 * under the fuzzer (its own ChangeCipherSpec, after a Finished that verifies, stays out of reach).
 * For every input, at every CPU tier, it requires:
 *   - each call's answer one receive may give: the octets of one record (no more than given), 0
 *     only when no record is whole and with no event, -1 with EVENT_FAILED; the events only
 *     those a client that cannot key may cause (NONE, CLOSED; and EARLY_DATA, the prefix's own
 *     early record; DATA and CONNECTED need the client's Finished, which no input can make
 *     without the handshake keys);
 *   - after a failure, every call answering -1 again with the same alert, and nothing more out;
 *   - the output a sequence of whole records of the types a server sends (handshake, alert,
 *     change_cipher_spec, application_data), each within TLS 1.3's lengths, a plaintext alert
 *     two octets with level fatal, a change_cipher_spec the one octet 1;
 *   - the same answers, events and output octets at every tier;
 *   - no read past the input (it sits against an inaccessible page, copied afresh at each tier:
 *     the engine opens records in place) and no write past the connection's memory (its spans,
 *     reassembly then output, end against an inaccessible page and start after another: the
 *     assembly is not AddressSanitizer's, so the pages are what catch it).
 */
#include "fuzz.h"

/* The fuzz key: PKCS#8 Ed25519 (openssl genpkey), and a certificate for it (openssl req -x509). */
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

/* (7c) The certificate's OCSP response, which configuration [0] staples: good, SHA-256 CertID,
 * signed by the certificate's own key (it is self-signed: its issuer's key), by key hash, no
 * nonce or certificates, from 2026-12-03 for 100 years (openssl ocsp -index ... -rsigner cert
 * -rkey key -ndays 36500 -resp_no_certs -resp_key_id). tls_post.c staples the same octets. */
static const uint8_t staple_der[303] = {
    0x30, 0x82, 0x01, 0x2b, 0x0a, 0x01, 0x00, 0xa0, 0x82, 0x01, 0x24, 0x30, 0x82, 0x01, 0x20, 0x06,
    0x09, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01, 0x04, 0x82, 0x01, 0x11, 0x30, 0x82,
    0x01, 0x0d, 0x30, 0x81, 0xc0, 0xa2, 0x16, 0x04, 0x14, 0xb9, 0x3c, 0xa5, 0x04, 0x44, 0xe6, 0x1f,
    0x04, 0x43, 0x15, 0xba, 0x69, 0x64, 0xd7, 0xf6, 0xeb, 0xe9, 0xba, 0x58, 0x90, 0x18, 0x0f, 0x32,
    0x30, 0x32, 0x36, 0x31, 0x32, 0x30, 0x33, 0x30, 0x32, 0x35, 0x39, 0x35, 0x30, 0x5a, 0x30, 0x81,
    0x94, 0x30, 0x81, 0x91, 0x30, 0x69, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03,
    0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20, 0x28, 0x4d, 0xa6, 0xd6, 0xfc, 0x47, 0x21, 0xd8, 0xaa,
    0x3b, 0x0d, 0x2f, 0x96, 0x5d, 0x38, 0x5f, 0x0c, 0xc4, 0xea, 0x68, 0x5c, 0x08, 0x96, 0x54, 0x24,
    0x92, 0x86, 0x35, 0xb2, 0xf7, 0xf2, 0x77, 0x04, 0x20, 0x3d, 0xd4, 0x75, 0x50, 0xe5, 0x88, 0xca,
    0xf5, 0x19, 0x7f, 0xf3, 0x43, 0x9f, 0xd0, 0xe1, 0xe8, 0x23, 0xd5, 0x6c, 0x38, 0x8e, 0xbc, 0xb5,
    0x7e, 0x39, 0x56, 0x08, 0xed, 0xbd, 0xc5, 0xba, 0x92, 0x02, 0x14, 0x4b, 0xd7, 0x09, 0x49, 0xd0,
    0xc0, 0xda, 0x8f, 0x6a, 0xb7, 0x51, 0x2a, 0x28, 0x13, 0x87, 0x8a, 0x3e, 0x94, 0x3f, 0xe2, 0x80,
    0x00, 0x18, 0x0f, 0x32, 0x30, 0x32, 0x36, 0x31, 0x32, 0x30, 0x33, 0x30, 0x32, 0x35, 0x39, 0x35,
    0x30, 0x5a, 0xa0, 0x11, 0x18, 0x0f, 0x32, 0x31, 0x32, 0x36, 0x31, 0x31, 0x30, 0x39, 0x30, 0x32,
    0x35, 0x39, 0x35, 0x30, 0x5a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x41, 0x00, 0x7d,
    0x78, 0x3a, 0xe6, 0xe7, 0x98, 0x27, 0x22, 0x0d, 0x2b, 0xad, 0x4b, 0x47, 0xf7, 0xa3, 0x71, 0x12,
    0xf5, 0x39, 0x31, 0x4f, 0xe6, 0x24, 0x06, 0x30, 0xfe, 0x90, 0x03, 0x19, 0xb8, 0xf8, 0x79, 0x39,
    0xa8, 0x79, 0xfd, 0x7a, 0xd5, 0x0b, 0xcf, 0x19, 0x26, 0x79, 0xeb, 0xee, 0x95, 0x35, 0xa1, 0x16,
    0x05, 0x39, 0x82, 0x94, 0x0f, 0x29, 0x8c, 0x6c, 0x1c, 0x8b, 0xa7, 0x2d, 0xa8, 0xe0, 0x07,
};

static httpasm_private_key key;
static httpasm_tls13_server_config configs[2];     /* [0] by share, [1] the server's group order */
static httpasm_tls13_ticket_keys ticket_keys;       /* 4e: one fixed key (a fuzz key) */
static uint8_t replay_memory[64 + 8 * 64];          /* the 0-RTT replay filter: afresh at every tier */
static uint8_t prefixes[2][4096];                   /* [0] a 0-RTT resumption's first flight, [1] a plain resumption's hello */
static size_t prefix_n[2];
/* the Certificate message, and (4g) [0]'s compressed ones - with (7c) [0]'s stapled twin and its
   compressed ones, room the encoders' bounds need (init's -3 below it) */
static uint8_t certificates[2][8192];
static uint8_t *memories[2];                        /* each config's memory, between guard pages */
static httpasm_tls13_connection connection;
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
 * another before them, so a write past the output span's end faults at once and one far below
 * the reassembly span's start faults too.
 *   size  the octets. Returns their start; aborts when the pages cannot be mapped. */
static uint8_t *guarded(size_t size)
{
    size_t pages = (size + FUZZ_PAGE - 1) / FUZZ_PAGE;
    uint8_t *map = mmap(NULL, (pages + 2) * FUZZ_PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (map == MAP_FAILED || mprotect(map, FUZZ_PAGE, PROT_NONE) != 0
        || mprotect(map + (pages + 1) * FUZZ_PAGE, FUZZ_PAGE, PROT_NONE) != 0)
        abort();
    /* the end exact (the output span's, where a flight or a record would run over); below the
       start lie the page's slack octets, then the leading guard: only a write of more than the
       slack below is caught there (the reassembly span writes from its start up) */
    return map + (pages + 1) * FUZZ_PAGE - size;
}

/* fuzz_clock: the configurations' clock (4e), a fixed instant: every tier judges the same ages.
 *   context  unused. Returns 2027-01-01T00:00:00Z in milliseconds. */
static uint64_t fuzz_clock(void *context)
{
    (void)context;
    return 1798761600000ull;
}

/* fuzz_sni: configuration [1]'s SNI callback (4f): "x..." refused (unrecognized_name), "s..."
 * switched to configuration [0], others (and none) kept: deterministic, the same at every tier.
 *   context  unused; name, length  the host_name (NULL, 0: none); config  the switch's.
 *   Returns 0 or 112. */
static int fuzz_sni(void *context, const uint8_t *name, size_t length, const httpasm_tls13_server_config **config)
{
    (void)context;
    if (length > 0 && name[0] == 'x')
        return HTTPASM_TLS_ALERT_UNRECOGNIZED_NAME;
    if (length > 0 && name[0] == 's')
        *config = &configs[0];
    return 0;
}

static volatile uint64_t fuzz_logged;               /* (the key log's lines, read whole) */

/* fuzz_keylog: configuration [0]'s key log (4f): every octet of each line read, so a line past
 * its bounds would fault; nothing kept.
 *   context  unused; label  the label; random  32 octets; secret, length  the secret. */
static void fuzz_keylog(void *context, const char *label, const uint8_t random[32], const uint8_t *secret, size_t length)
{
    (void)context;
    uint64_t sum = strlen(label) + random[31];
    for (size_t i = 0; i < length; i++)
        sum += secret[i];
    fuzz_logged += sum;
}

/* (4f5) an ECH key (X25519, a fuzz key), its ECHConfig made at setup, and its retry list */
static const uint8_t ech_sk[32] = {
    0x61, 0x0e, 0xc8, 0x4f, 0x1b, 0x22, 0x9d, 0x70, 0x38, 0x55, 0xa7, 0x0c, 0x13, 0x9f, 0x44, 0xe2,
    0x5a, 0x80, 0x07, 0xbd, 0x2e, 0x63, 0x91, 0xd4, 0x7c, 0x0f, 0x36, 0xaa, 0x58, 0x1d, 0xc9, 0x40,
};
static uint8_t ech_config[128];
static size_t ech_config_n;
static uint8_t ech_list[2 + 128];

/* make_ech: the ECHConfig of ech_sk (config_id 7, HKDF-SHA256 with AES-128-GCM, maximum name
 * length 32, public_name public.example) and its ECHConfigList. Aborts when the maker refuses. */
static void make_ech(void)
{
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
    ech_list[0] = (uint8_t)(ech_config_n >> 8), ech_list[1] = (uint8_t)ech_config_n;
    memcpy(ech_list + 2, ech_config, ech_config_n);
}

/* reset_replay: the replay filter started afresh (a generation past its start: 0-RTT is not
 * refused for that), so a tier sees the prefix's hello as new as the first tier did. */
static void reset_replay(void)
{
    if (httpasm_tls13_replay_init((httpasm_tls13_replay *)replay_memory, sizeof replay_memory, 10000, fuzz_clock(NULL) - 20000) != 0)
        abort();
}

/* pump: one side's whole output fed to the other, record by record (copied: receive opens records
 * in place). A session saved from the first TICKET event the receiver reports, when asked.
 *   from, to  the connections; session, session_n  where a ticket's session goes (NULL: none
 *   wanted). Returns the octets moved; aborts when the receiver fails. */
static size_t pump(httpasm_tls13_connection *from, httpasm_tls13_connection *to, uint8_t *session, size_t *session_n)
{
    static uint8_t wire[1 << 16];
    const uint8_t *queued;
    size_t n = httpasm_tls13_output(from, &queued);
    if (n > sizeof wire)
        abort();
    memcpy(wire, queued, n);
    httpasm_tls13_output_done(from, n);
    for (size_t at = 0; at < n;) {
        httpasm_tls13_event e;
        int64_t r = httpasm_tls13_receive(to, wire + at, n - at, &e);
        if (r <= 0)
            abort();
        if (e.kind == HTTPASM_TLS_EVENT_TICKET && session != NULL && *session_n == 0) {
            int64_t saved = httpasm_tls13_session_save(to, 0, session, 512);
            *session_n = saved > 0 ? (size_t)saved : 0;
        }
        at += (size_t)r;
    }
    return n;
}

/* make_prefixes: the two prefixes, by the library's own client (the defaults, the clock) against
 * configs[0]: a full handshake for a ticket, then the resumptions' first flights (0-RTT with a
 * 5-octet early record; plain), taken off the client unsent. The counter runs on: the inputs'
 * runs reset it. Aborts when anything is refused. */
static void make_prefixes(void)
{
    static httpasm_tls13_client_config client_config;
    static httpasm_tls13_connection client, server;
    static uint8_t client_memory[64 * 1024], server_memory[64 * 1024], session[512];
    size_t session_n = 0;
    client_config.random = draw;
    client_config.time = fuzz_clock;
    if (httpasm_tls13_client_config_init(&client_config, NULL, NULL, 0, NULL, 0) != 0
        || client_config.memory > sizeof client_memory || configs[0].memory > sizeof server_memory)
        abort();
    reset_replay();
    if (httpasm_tls13_client_init(&client, &client_config, client_memory, client_config.memory, NULL) != 0
        || httpasm_tls13_server_init(&server, &configs[0], server_memory, configs[0].memory) != 0)
        abort();
    pump(&client, &server, NULL, NULL);             /* the hello */
    pump(&server, &client, NULL, NULL);             /* the flight */
    pump(&client, &server, NULL, NULL);             /* the client's Finished: tickets queued */
    pump(&server, &client, session, &session_n);    /* the tickets */
    httpasm_tls13_wipe(&client);
    httpasm_tls13_wipe(&server);
    if (session_n == 0)
        abort();
    for (int p = 0; p < 2; p++) {
        const uint8_t *queued;
        if (httpasm_tls13_client_init(&client, &client_config, client_memory, client_config.memory,
                                      &(httpasm_tls13_client_options){ .session = session, .session_length = session_n,
                                                                       .flags = p == 0 ? HTTPASM_TLS_RESUME_EARLY_DATA : 0 }) != 0
            || (p == 0 && httpasm_tls13_send(&client, (const uint8_t *)"early", 5) != 5))
            abort();
        prefix_n[p] = httpasm_tls13_output(&client, &queued);
        if (prefix_n[p] > sizeof prefixes[p])
            abort();
        memcpy(prefixes[p], queued, prefix_n[p]);
        httpasm_tls13_wipe(&client);
    }
    memset(session, 0, sizeof session);
}

/* setup: the key, the ticket key, the two configurations and their memories, and the prefixes,
 * once. Aborts on any refusal (the fuzzer would test nothing). */
static void setup(void)
{
    if (httpasm_private_key_load(&key, key_der, sizeof key_der) != HTTPASM_KEY_ED25519)
        abort();
    static const uint8_t name[16] = { 'h', 't', 't', 'p', 'a', 's', 'm', ' ', 'f', 'u', 'z', 'z', 0, 0, 0, 1 };
    static const uint8_t secret[32] = { 0x5e, 0xc2, 0xe7, 0x01, 0x23, 0x45, 0x67, 0x89, 0x9a, 0xbc, 0xde, 0xf0, 0x0f, 0x1e, 0x2d, 0x3c,
                                        0x4b, 0x5a, 0x69, 0x78, 0x87, 0x96, 0xa5, 0xb4, 0xc3, 0xd2, 0xe1, 0xf0, 0x11, 0x22, 0x33, 0x44 };
    if (httpasm_tls13_ticket_keys_add(&ticket_keys, name, secret) != 0)
        abort();
    const uint8_t *chain[1] = { cert_der };
    size_t lengths[1] = { sizeof cert_der };
    make_ech();
    static httpasm_tls_ech_key ech_key;
    ech_key = (httpasm_tls_ech_key){ ech_config, ech_config_n, ech_sk, sizeof ech_sk };
    for (int i = 0; i < 2; i++) {
        configs[i].key = &key;
        configs[i].random = draw;
        configs[i].flags = i ? HTTPASM_TLS_SERVER_GROUP_ORDER : 0;
        configs[i].time = fuzz_clock;
        configs[i].ticket_keys = &ticket_keys;
        configs[i].replay = (httpasm_tls13_replay *)replay_memory;
        configs[i].max_early_data = 1024;
        static const uint8_t protocols[] = { 2, 'h', '2', 8, 'h', 't', 't', 'p', '/', '1', '.', '1' };
        if (i == 0) {
            configs[i].alpn = protocols;
            configs[i].alpn_length = sizeof protocols;
            configs[i].keylog = fuzz_keylog;
            configs[i].compression = HTTPASM_TLS_COMPRESS_ALL;  /* (4g: a hello's compress_certificate
                                                                   read, the flight's message chosen) */
            /* (7c) the leaf's staple: a hello's status_request read (ocsp or another type, its
               responder list and request_extensions walked), the stapled twin sent - compressed
               too - when it names ocsp */
            static const uint8_t *const staples[1] = { staple_der };
            static const size_t staple_lengths[1] = { sizeof staple_der };
            configs[i].ocsp = staples;
            configs[i].ocsp_lengths = staple_lengths;
        } else {
            configs[i].sni = fuzz_sni;
            configs[i].ech_keys = &ech_key;             /* (4f5) */
            configs[i].ech_key_count = 1;
            configs[i].ech_retry = ech_list;
            configs[i].ech_retry_length = 2 + ech_config_n;
        }
        if (httpasm_tls13_server_config_init(&configs[i], chain, lengths, 1, certificates[i], sizeof certificates[i]) != 0)
            abort();
        memories[i] = guarded(configs[i].memory);
    }
    make_prefixes();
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

/* check_records: the output a sequence of whole records a server may send.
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

/* LLVMFuzzerTestOneInput: the client's octets, at every tier (the file's header).
 *   data, n  the input. Returns 0. */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t n)
{
    static int ready;
    if (n > FUZZ_MAX)
        return 0;
    if (!ready) {
        setup();
        ready = 1;
    }
    uint64_t hash = fuzz_hash(data, n);
    const httpasm_tls13_server_config *config = &configs[hash & 1];
    uint8_t *memory = memories[hash & 1];
    unsigned mode = (unsigned)(hash >> 1) & 3;              /* 2: the 0-RTT prefix, 3: the plain one */
    size_t cuts[16];
    size_t k = fuzz_cuts(hash >> 3, n, cuts, 16);
    for (size_t t = 0; t < FUZZ_TIERS; t++) {
        httpasm_cpu_limit(fuzz_caps[t]);
        counter = 0;
        calls[t] = 0;
        output_n[t] = 0;
        reset_replay();
        FUZZ_CHECK(httpasm_tls13_server_init(&connection, config, memory, config->memory) == 0, "init");
        int failed = 0;
        uint32_t alert = 0;
        if (mode >= 2) {
            /* the prefix, whole records (copied: receive opens them in place): the PSK taken, with
               0-RTT and its early record for the first */
            static uint8_t prefix[4096];
            const size_t p = mode - 2;
            memcpy(prefix, prefixes[p], prefix_n[p]);
            for (size_t at = 0; at < prefix_n[p];) {
                httpasm_tls13_event e;
                int64_t r = httpasm_tls13_receive(&connection, prefix + at, prefix_n[p] - at, &e);
                FUZZ_CHECK(r > 0 && (e.kind == HTTPASM_TLS_EVENT_NONE || e.kind == HTTPASM_TLS_EVENT_EARLY_DATA),
                           "the prefix: %lld, event %u, alert %u", (long long)r, e.kind, e.alert);
                FUZZ_CHECK(calls[t] < CALLS_MAX, "calls");
                answers[t][calls[t]] = r;
                events[t][calls[t]] = e.kind | e.alert << 8 | e.flags << 16;
                calls[t]++;
                take(t);
                at += (size_t)r;
            }
            FUZZ_CHECK(httpasm_tls13_resumed(&connection, NULL) == 1, "the prefix was not resumed");
        }
        uint8_t *in = fuzz_place(data, n);
        size_t at = 0;
        for (size_t c = 0; c <= k && !failed; c++) {
            size_t have = c < k ? cuts[c] : n;              /* what TCP delivered so far */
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
                FUZZ_CHECK(e.kind == HTTPASM_TLS_EVENT_NONE || e.kind == HTTPASM_TLS_EVENT_CLOSED, "event %u", e.kind);
                FUZZ_CHECK(!(mode < 2 && httpasm_tls13_resumed(&connection, NULL) > 0), "a PSK taken from the input alone");
                at += (size_t)r;
            }
        }
        if (failed) {
            /* a failed connection answers the same again, and says nothing more */
            httpasm_tls13_event e;
            int64_t again = httpasm_tls13_receive(&connection, in, n, &e);
            FUZZ_CHECK(again == -1 && e.kind == HTTPASM_TLS_EVENT_FAILED && e.alert == alert,
                       "after the failure: %lld, alert %u", (long long)again, e.alert);
            const uint8_t *out;
            FUZZ_CHECK(httpasm_tls13_output(&connection, &out) == 0, "output after the failure");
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
