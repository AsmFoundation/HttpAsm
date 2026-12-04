/*
 * tls12_post.c - fuzzes what a TLS 1.2 connection takes after its handshake (M3 step 9d): the records of a peer that
 * completed a TLS 1.2 handshake - a client any server lets finish, or the server any client is pointed at - sealed under
 * the connection's real record keys, so their contents reach the engine's TLS 1.2 post-handshake reading:
 * tls/engine.asm's record dispatch over TLS 1.2's records (its first-octet type check, application data and empty
 * records, alerts by level, change_cipher_spec, handshake messages gathered across records, the bound on records that
 * bring nothing), tls/server12.asm's refusal of a renegotiation's ClientHello and tls/client12.asm's of a HelloRequest
 * (a warning no_renegotiation, NONE's HTTPASM_TLS_EVENT_RENEGOTIATION), everything else unexpected_message. tls_post.c
 * is TLS 1.3's; tls_server.c and tls_client.c stop at the encryption, so random octets never reach any of this.
 *
 * Setup: a server of the library's own with tls_server.c's Ed25519 fuzz key and certificate, TLS 1.2 alone
 * (HTTPASM_TLS_TLS12_ONLY), x25519 alone, one TLS 1.3 suite per configuration (its TLS 1.2 twin for an EdDSA key,
 * ECDHE_ECDSA with AES-128-GCM, AES-256-GCM or ChaCha20-Poly1305: each AEAD's records), no ticket keys (no
 * NewSessionTicket: the handshake ends at the server's Finished); a client of the library's own offering TLS 1.2 beside
 * 1.3 (the library's default) and all three suites; both with a key log; a counter as the random source, a fixed clock.
 * They handshake in memory once per CPU tier and suite, and both connections, their memories and the counter are saved:
 * each input starts from that state, restored by copy. The key log hands the harness the master secret (RFC 9850's
 * CLIENT_RANDOM line, both sides' checked to agree, at every tier); the server's random is read off its ServerHello; and
 * httpasm_tls12_record_keys makes both directions' record keys from them, at sequence number 1 (each side's Finished
 * was its key's record 0, RFC 5246 6.1).
 *
 * The input: the fuzz hash's lowest bit picks the receiver (the server, the client's records sealed to it; or the
 * client, the server's); the next two the suite; the next whether the receiver sent its close_notify first
 * (httpasm_tls13_close); the next two the input's role: 0 and 3 records as written, 1 the template's records then the
 * input's, 2 the input's records then a close_notify. The template is valid post-handshake traffic - application data, a
 * renegotiation request (a client's ClientHello to a server, the server's HelloRequest to a client), a warning
 * (unrecognized_name, user_canceled), application data again - so mutations start from records that are taken. An
 * input's records are each [type][length, 2 octets little-endian] and the content (cut to what is left and to 2^14),
 * sealed by the harness as TLS 1.2 seals them (httpasm_tls12_seal: type 0, which the sealer refuses, passed over), at
 * most 512 of them; then the wire goes to the receiver cut where the hash says (fuzz_cuts), against an inaccessible page.
 *
 * A model of the receiving rules, written apart from the assembly from RFC 5246 and the engine's documented choices,
 * says for each record exactly what must happen - TLS 1.2's rules leave nothing open:
 *   - after the peer's close_notify: every record taken and ignored (NONE), of any type (RFC 5246 7.2.1);
 *   - a type outside 20-23: unexpected_message (6: "an unexpected record type"), at the record's first octet;
 *   - change_cipher_spec after the handshake: unexpected_message (7.1: only where the handshake waits for it);
 *   - application data: inside a handshake message, unexpected_message (no interleaving: the engine's choice, as
 *     BoringSSL's); empty, a record that brings nothing; otherwise DATA, exactly the record's content, in place;
 *   - an alert: no octets, unexpected_message; other than two, decode_error; close_notify (either level): CLOSED;
 *     user_canceled (either level) or any warning-level alert: a record that brings nothing; any other: FAILED with
 *     the alert as the peer's, answered by nothing;
 *   - a handshake record: empty, unexpected_message; else its octets gathered into messages (a header split across
 *     records too), a message whose header claims more than max_message (16,384) illegal_parameter at the header; each
 *     whole message, the receiver's: a server takes a ClientHello (a renegotiation, whatever its body) and a client a
 *     HelloRequest (its body empty, else decode_error) as a record that brings nothing, with a warning no_renegotiation
 *     answered and NONE's RENEGOTIATION flag set for the record - any other message unexpected_message;
 *   - records that bring nothing are taken 32 in a row at most (TE_IGNORED_MAX: the 33rd unexpected_message), DATA
 *     resetting the count.
 * And for every input, at every CPU tier:
 *   - each call's answer one receive may give: the octets of exactly the next record (0 only when it is not whole, with
 *     no event; a record of an unknown type fails at its first octet, whole or not), -1 with FAILED at the record the
 *     model fails, and after a failure -1 again with the same alert and nothing more out;
 *   - the receiver's output whole TLS 1.2 records under its own write key, alerts alone: when it was told to close, its
 *     close_notify and nothing after it (RFC 9846 6.1, 5246 7.2.1: "the sender will not send any more messages" - no
 *     warning, no error alert); otherwise one warning no_renegotiation for each renegotiation request taken, in order,
 *     and its own failure's alert last when it failed by its own (none when the peer's alert ended it);
 *   - the same answers, events and output at every tier;
 *   - no write past the receiver's memory (between inaccessible pages) and no read past the wire.
 */
#include "fuzz.h"

/* tls_server.c's fuzz key (PKCS#8 Ed25519) and its self-signed certificate (CN=fuzz) */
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
    SUITES = 3,
    ROLE_SERVER = 0,                    /* conns[s][ROLE_SERVER] */
    ROLE_CLIENT = 1,
    RECORDS_MAX = 512,                  /* an input's records at most (the rest is passed over) */
    TEMPLATE_RECORDS = 4,
    SEALED_MAX = RECORDS_MAX + TEMPLATE_RECORDS + 1,        /* the records one input seals */
    WIRE_MAX = 256 * 1024,              /* their octets: FUZZ_MAX of content, 5 + 8 + 16 a record */
    CALLS_MAX = 4096,
    OUTPUT_MAX = 64 * 1024,             /* the receiver's own records (alerts of 31 octets at most) */
    CONTENT_MAX = 16384,                /* 2^14: a record's plaintext (RFC 5246 6.2.1) */
    MESSAGE_MAX = HTTPASM_TLS_MESSAGE_DEFAULT,  /* the configurations' max_message: the reassembly's bound */
    IGNORED_MAX = 32,                   /* TE_IGNORED_MAX: records that bring nothing, in a row */
    USER_CANCELED = 90,
};

/* The TLS 1.3 suites the configurations list - each stands for its TLS 1.2 twin of the key's kind (an Ed25519 key:
 * ECDHE_ECDSA) - and those twins, whose records the harness seals. */
static const uint16_t suite_codes[SUITES] = {
    HTTPASM_TLS_AES_128_GCM_SHA256, HTTPASM_TLS_AES_256_GCM_SHA384, HTTPASM_TLS_CHACHA20_POLY1305_SHA256,
};
static const uint16_t twin_codes[SUITES] = {
    HTTPASM_TLS_ECDHE_ECDSA_AES_128_GCM_SHA256, HTTPASM_TLS_ECDHE_ECDSA_AES_256_GCM_SHA384,
    HTTPASM_TLS_ECDHE_ECDSA_CHACHA20_POLY1305_SHA256,
};

static httpasm_private_key key;
static httpasm_tls13_server_config server_configs[SUITES];
static httpasm_tls13_client_config client_config;
static uint8_t server_messages[SUITES][1024];
static httpasm_tls13_connection conns[SUITES][2] __attribute__((aligned(64)));
static uint8_t *memories[SUITES][2];
static size_t memory_sizes[SUITES][2];
static httpasm_tls13_connection saved[FUZZ_TIERS][SUITES][2] __attribute__((aligned(64)));
static uint8_t *saved_memories[FUZZ_TIERS][SUITES][2];
static uint64_t saved_counters[FUZZ_TIERS][SUITES];
/* each suite's handshake secrets as the key log and the ServerHello gave them: the master secret and both randoms
 * (the same at every tier: the counter is the random source, restarted for each handshake) */
static uint8_t masters[SUITES][HTTPASM_TLS12_MASTER];
static uint8_t client_randoms[SUITES][32], server_randoms[SUITES][32];
static int master_set[SUITES];
static int logging = -1;                /* the suite whose handshake the key log hears (-1: none) */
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

/* fuzz_clock: both configurations' clock, a fixed instant.
 *   context  unused. Returns 2027-01-01T00:00:00Z in milliseconds. */
static uint64_t fuzz_clock(void *context)
{
    (void)context;
    return 1798761600000ull;
}

/* fuzz_keylog: both configurations' key log: the TLS 1.2 master secret kept for the harness (RFC 9850's CLIENT_RANDOM
 * line, its random the client's), and the second time it is heard - the other side's line, or another tier's handshake
 * - required to be the same octets under the same random.
 *   context  unused; label  the label; random  the client's random; secret, length  the master secret. Aborts on a
 *   secret that is not 48 octets or one that differs (the harness would seal under keys the receiver does not hold). */
static void fuzz_keylog(void *context, const char *label, const uint8_t random[32], const uint8_t *secret, size_t length)
{
    (void)context;
    if (strcmp(label, "CLIENT_RANDOM") != 0 || logging < 0)
        return;
    if (length != HTTPASM_TLS12_MASTER)
        abort();
    if (master_set[logging]) {
        if (memcmp(masters[logging], secret, length) != 0 || memcmp(client_randoms[logging], random, 32) != 0)
            abort();
        return;
    }
    memcpy(masters[logging], secret, length);
    memcpy(client_randoms[logging], random, 32);
    master_set[logging] = 1;
}

/* guarded: `size` octets ending exactly against an inaccessible page, with another before them (tls_server.c's): a
 * write past a connection's memory faults at once.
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

/* setup_pump: one side's whole output fed to the other during setup (copied: receive opens records in place); the
 * first ServerHello's random kept when `random` is not NULL (the flight's first record is the ServerHello: its random
 * after the record header, the message header and the version).
 *   from, to  the connections; random  where the ServerHello's random goes, or NULL. Aborts when the receiver fails or
 *   does not take a record whole (setup's traffic is the library's own: it must go through). */
static void setup_pump(httpasm_tls13_connection *from, httpasm_tls13_connection *to, uint8_t *random)
{
    static uint8_t wire[1 << 16];
    const uint8_t *queued;
    size_t n = httpasm_tls13_output(from, &queued);
    if (n > sizeof wire || n < 5 + 4 + 2 + 32)
        abort();
    memcpy(wire, queued, n);
    httpasm_tls13_output_done(from, n);
    if (random != NULL) {
        if (wire[0] != HTTPASM_TLS_CONTENT_HANDSHAKE || wire[5] != HTTPASM_TLS_SERVER_HELLO)
            abort();
        memcpy(random, wire + 5 + 4 + 2, 32);
    }
    for (size_t at = 0; at < n;) {
        httpasm_tls13_event e;
        int64_t r = httpasm_tls13_receive(to, wire + at, n - at, &e);
        if (r <= 0)
            abort();
        at += (size_t)r;
    }
}

/* restore: a connection and its memory as the tier's handshake left them.
 *   t  the tier; s  the suite; role  ROLE_SERVER or ROLE_CLIENT. */
static void restore(size_t t, int s, int role)
{
    memcpy(&conns[s][role], &saved[t][s][role], sizeof conns[s][role]);
    memcpy(memories[s][role], saved_memories[t][s][role], memory_sizes[s][role]);
}

/* handshake: one suite's whole TLS 1.2 handshake at the current tier, both connections then saved with their memories
 * and the counter. Aborts when anything is refused, when either side is not connected in TLS 1.2 under the suite's
 * twin with nothing queued, or when the key log did not give the master secret.
 *   t  the tier (the saved state's index); s  the suite. */
static void handshake(size_t t, int s)
{
    httpasm_tls13_connection *server = &conns[s][ROLE_SERVER], *client = &conns[s][ROLE_CLIENT];
    counter = 0;
    logging = s;
    if (httpasm_tls13_server_init(server, &server_configs[s], memories[s][ROLE_SERVER], memory_sizes[s][ROLE_SERVER]) != 0
        || httpasm_tls13_client_init(client, &client_config, memories[s][ROLE_CLIENT], memory_sizes[s][ROLE_CLIENT], NULL) != 0)
        abort();
    uint8_t random[32];
    setup_pump(client, server, NULL);       /* the hello */
    setup_pump(server, client, random);     /* the server's flight, through ServerHelloDone */
    setup_pump(client, server, NULL);       /* ClientKeyExchange, ChangeCipherSpec, Finished */
    setup_pump(server, client, NULL);       /* ChangeCipherSpec, Finished */
    uint32_t suite = 0;
    const uint8_t *queued;
    if (httpasm_tls13_negotiated(server, &suite, NULL, NULL) != 2 || suite != twin_codes[s]
        || httpasm_tls13_negotiated(client, NULL, NULL, NULL) != 2 || httpasm_tls13_version(server) != 0x0303
        || httpasm_tls13_version(client) != 0x0303 || httpasm_tls13_output(server, &queued) != 0
        || httpasm_tls13_output(client, &queued) != 0 || !master_set[s])
        abort();
    if (t == 0)
        memcpy(server_randoms[s], random, 32);
    else if (memcmp(server_randoms[s], random, 32) != 0)
        abort();                            /* (the counter restarted: every tier's handshake is the same) */
    logging = -1;
    for (int role = 0; role < 2; role++) {
        memcpy(&saved[t][s][role], &conns[s][role], sizeof conns[s][role]);
        saved_memories[t][s][role] = malloc(memory_sizes[s][role]);
        if (saved_memories[t][s][role] == NULL)
            abort();
        memcpy(saved_memories[t][s][role], memories[s][role], memory_sizes[s][role]);
    }
    saved_counters[t][s] = counter;
}

/* peer_keys: both directions' record keys of a suite's connection (RFC 5246 6.3, from the master secret and both
 * randoms), each at sequence number 1: each side's Finished went at 0 under its new key.
 *   s  the suite; client, server  the keys made (the client's records, the server's). Aborts when they cannot be
 *   made. */
static void peer_keys(int s, httpasm_tls13_record_key *client, httpasm_tls13_record_key *server)
{
    if (httpasm_tls12_record_keys(twin_codes[s], masters[s], client_randoms[s], server_randoms[s], client, server) != 0)
        abort();
    client->sequence = 1;
    server->sequence = 1;
}

/* setup: the key, both configurations, the guarded memories, and every suite's handshake at every tier. */
static void setup(void)
{
    if (httpasm_private_key_load(&key, key_der, sizeof key_der) != HTTPASM_KEY_ED25519)
        abort();
    const uint8_t *chain[1] = { cert_der };
    size_t lengths[1] = { sizeof cert_der };
    client_config.random = draw;
    client_config.time = fuzz_clock;
    client_config.groups[0] = HTTPASM_TLS_GROUP_X25519;
    client_config.group_count = 1;
    client_config.share_count = 1;
    for (int s = 0; s < SUITES; s++)
        client_config.suites[s] = suite_codes[s];
    client_config.suite_count = SUITES;
    client_config.max_message = MESSAGE_MAX;
    client_config.keylog = fuzz_keylog;
    if (httpasm_tls13_client_config_init(&client_config, NULL, NULL, 0, NULL, 0) != 0)
        abort();
    for (int s = 0; s < SUITES; s++) {
        httpasm_tls13_server_config *config = &server_configs[s];
        config->key = &key;
        config->random = draw;
        config->time = fuzz_clock;
        config->flags = HTTPASM_TLS_TLS12_ONLY;
        config->groups[0] = HTTPASM_TLS_GROUP_X25519;
        config->group_count = 1;
        config->suites[0] = suite_codes[s];
        config->suite_count = 1;
        config->max_message = MESSAGE_MAX;
        config->keylog = fuzz_keylog;
        if (httpasm_tls13_server_config_init(config, chain, lengths, 1, server_messages[s], sizeof server_messages[s]) != 0)
            abort();
        memory_sizes[s][ROLE_SERVER] = config->memory;
        memory_sizes[s][ROLE_CLIENT] = client_config.memory;
        memories[s][ROLE_SERVER] = guarded(config->memory);
        memories[s][ROLE_CLIENT] = guarded(client_config.memory);
    }
    for (size_t t = 0; t < FUZZ_TIERS; t++) {
        httpasm_cpu_limit(fuzz_caps[t]);
        for (int s = 0; s < SUITES; s++)
            handshake(t, s);
    }
    httpasm_cpu_limit(HTTPASM_CPU_ALL);
}

/* ---- One input's records, and the model's verdict on each. */

/* What the model says a record must bring. */
enum {
    EXPECT_NONE,                        /* taken: NONE (flags: the record's RENEGOTIATION) */
    EXPECT_DATA,                        /* taken: DATA, exactly the record's content */
    EXPECT_CLOSE,                       /* taken: CLOSED */
    EXPECT_FAIL,                        /* FAILED at this record by our own alert (its alert) */
    EXPECT_PEER_ALERT,                  /* FAILED by the peer's alert, the record's */
};

/* One record the harness seals: its type and content, and the model's verdict. */
typedef struct sealed_record {
    uint8_t type;
    const uint8_t *content;
    size_t length;
    int expect;
    uint32_t alert;                     /* EXPECT_FAIL's and EXPECT_PEER_ALERT's alert */
    uint32_t flags;                     /* EXPECT_NONE's event flags (HTTPASM_TLS_EVENT_RENEGOTIATION) */
} sealed_record;

static sealed_record recs[SEALED_MAX];
static size_t rec_n;

/* The model's state across an input's records. */
static struct {
    int closed;                         /* the peer's close_notify taken: everything after it ignored */
    int failed;                         /* a record failed: nothing after it is read */
    int ignored;                        /* records that brought nothing, in a row */
    uint8_t message[MESSAGE_MAX];       /* the handshake message being gathered */
    size_t message_n;
    size_t warnings;                    /* renegotiations refused with a warning (none when we closed first) */
} model;

/* model_nothing: one more record that brings nothing; whether the bound still holds (32 in a row). */
static int model_nothing(void)
{
    return ++model.ignored <= IGNORED_MAX;
}

/* model_message: one whole handshake message, as the receiver's role takes it after the handshake. Returns 0 (taken:
 * a renegotiation refused, *flags gaining RENEGOTIATION) or minus the alert it fails with.
 *   m, n  the message (header first); role  the receiver's; close_first  whether it closed first (no warning then);
 *   flags  the record's event flags. */
static int model_message(const uint8_t *m, size_t n, int role, int close_first, uint32_t *flags)
{
    if (role == ROLE_SERVER) {
        if (m[0] != HTTPASM_TLS_CLIENT_HELLO)
            return -HTTPASM_TLS_ALERT_UNEXPECTED_MESSAGE;      /* (no KeyUpdate, no post-handshake auth in TLS 1.2) */
    } else {
        if (m[0] != 0)
            return -HTTPASM_TLS_ALERT_UNEXPECTED_MESSAGE;      /* (a HelloRequest, 0, alone comes after it) */
        if (n != 4)
            return -HTTPASM_TLS_ALERT_DECODE_ERROR;            /* (RFC 5246 7.4.1.1: HelloRequest is empty) */
    }
    if (!model_nothing())
        return -HTTPASM_TLS_ALERT_UNEXPECTED_MESSAGE;
    if (!close_first)
        model.warnings++;
    *flags |= HTTPASM_TLS_EVENT_RENEGOTIATION;
    return 0;
}

/* model_handshake: a handshake record's octets gathered into messages, each whole one taken (the gathering of RFC
 * 5246 6.2.1: a message may span records, its header too). Returns 0 or minus the alert the record fails with.
 *   p, n  the content; role, close_first, flags  as model_message's. */
static int model_handshake(const uint8_t *p, size_t n, int role, int close_first, uint32_t *flags)
{
    while (n > 0) {
        /* the header first, octet by octet when it is split */
        while (model.message_n < 4 && n > 0) {
            model.message[model.message_n++] = *p++;
            n--;
        }
        if (model.message_n < 4)
            return 0;
        size_t total = 4 + ((size_t)model.message[1] << 16 | (size_t)model.message[2] << 8 | model.message[3]);
        if (total > MESSAGE_MAX)
            return -HTTPASM_TLS_ALERT_ILLEGAL_PARAMETER;       /* (refused at its header: never gathered) */
        size_t take = total - model.message_n < n ? total - model.message_n : n;
        memcpy(model.message + model.message_n, p, take);
        model.message_n += take;
        p += take;
        n -= take;
        if (model.message_n < total)
            return 0;
        model.message_n = 0;
        int r = model_message(model.message, total, role, close_first, flags);
        if (r < 0)
            return r;
    }
    return 0;
}

/* model_add: one record the harness will seal, with the model's verdict on it (and its state moved on).
 *   type, content, length  the record; role  the receiver's; close_first  whether it closed first. */
static void model_add(uint8_t type, const uint8_t *content, size_t length, int role, int close_first)
{
    if (rec_n >= SEALED_MAX)
        return;
    sealed_record *r = &recs[rec_n++];
    r->type = type;
    r->content = content;
    r->length = length;
    r->expect = EXPECT_NONE;
    r->alert = 0;
    r->flags = 0;
    if (model.failed)
        return;                             /* (never read: the harness stops at the failure) */
    if (model.closed)
        return;                             /* ignored after the peer's close_notify, whatever it is */
    int fail = 0;
    switch (type) {
    case HTTPASM_TLS_CONTENT_APPLICATION_DATA:
        if (model.message_n > 0)
            fail = HTTPASM_TLS_ALERT_UNEXPECTED_MESSAGE;       /* inside a handshake message */
        else if (length == 0)
            fail = model_nothing() ? 0 : HTTPASM_TLS_ALERT_UNEXPECTED_MESSAGE;
        else {
            r->expect = EXPECT_DATA;
            model.ignored = 0;
        }
        break;
    case HTTPASM_TLS_CONTENT_ALERT:
        if (length == 0)
            fail = HTTPASM_TLS_ALERT_UNEXPECTED_MESSAGE;
        else if (length != 2)
            fail = HTTPASM_TLS_ALERT_DECODE_ERROR;
        else if (content[1] == HTTPASM_TLS_ALERT_CLOSE_NOTIFY) {
            r->expect = EXPECT_CLOSE;
            model.closed = 1;
        } else if (content[1] == USER_CANCELED || content[0] == 1)
            fail = model_nothing() ? 0 : HTTPASM_TLS_ALERT_UNEXPECTED_MESSAGE;
        else {
            r->expect = EXPECT_PEER_ALERT;
            r->alert = content[1];
            model.failed = 1;
        }
        break;
    case HTTPASM_TLS_CONTENT_HANDSHAKE:
        if (length == 0)
            fail = HTTPASM_TLS_ALERT_UNEXPECTED_MESSAGE;       /* (RFC 5246 6.2.1: no empty handshake record) */
        else {
            int answer = model_handshake(content, length, role, close_first, &r->flags);
            if (answer < 0)
                fail = -answer;
        }
        break;
    default:
        /* change_cipher_spec after the handshake, and any type outside 20-23 */
        fail = HTTPASM_TLS_ALERT_UNEXPECTED_MESSAGE;
        break;
    }
    if (fail) {
        r->expect = EXPECT_FAIL;
        r->alert = (uint32_t)fail;
        model.failed = 1;
    }
}

/* model_input: an input's records ([type][length, 2 octets little-endian], the content cut to what is left and to
 * 2^14), each added; type 0, which the sealer refuses, passed over; RECORDS_MAX at most.
 *   data, n  the input; role, close_first  as model_add's. */
static void model_input(const uint8_t *data, size_t n, int role, int close_first)
{
    size_t at = 0, records = 0;
    while (at + 3 <= n && records < RECORDS_MAX) {
        uint8_t type = data[at];
        size_t length = (size_t)data[at + 1] | (size_t)data[at + 2] << 8;
        at += 3;
        if (length > n - at)
            length = n - at;
        if (length > CONTENT_MAX)
            length = CONTENT_MAX;
        if (type != 0) {
            model_add(type, data + at, length, role, close_first);
            records++;
        }
        at += length;
    }
}

/* The templates: valid post-handshake traffic for each receiver - data, a renegotiation request, a warning, data. */
static const uint8_t template_data[] = "GET / HTTP/1.1\r\nHost: fuzz\r\n\r\n";
static const uint8_t template_hello[] = {   /* a renegotiation's ClientHello (its body as any hello's) */
    HTTPASM_TLS_CLIENT_HELLO, 0, 0, 41, 3, 3, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20,
    21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 0, 0, 2, 0xC0, 0x2B, 1, 0,
};
static const uint8_t template_request[] = { 0, 0, 0, 0 };   /* HelloRequest */
static const uint8_t template_warning[2][2] = { { 1, 112 }, { 2, USER_CANCELED } };  /* the second: either level */

/* model_template: the receiver's template records added. */
static void model_template(int role, int close_first)
{
    model_add(HTTPASM_TLS_CONTENT_APPLICATION_DATA, template_data, sizeof template_data - 1, role, close_first);
    if (role == ROLE_SERVER)
        model_add(HTTPASM_TLS_CONTENT_HANDSHAKE, template_hello, sizeof template_hello, role, close_first);
    else
        model_add(HTTPASM_TLS_CONTENT_HANDSHAKE, template_request, sizeof template_request, role, close_first);
    model_add(HTTPASM_TLS_CONTENT_ALERT, template_warning[role], 2, role, close_first);
    model_add(HTTPASM_TLS_CONTENT_APPLICATION_DATA, template_data, sizeof template_data - 1, role, close_first);
}

/* ---- The receiver's answers and output, per tier. */

static int64_t answers[FUZZ_TIERS][CALLS_MAX];
static uint64_t events[FUZZ_TIERS][CALLS_MAX];
static size_t calls[FUZZ_TIERS];
static uint8_t output[FUZZ_TIERS][OUTPUT_MAX];
static size_t output_n[FUZZ_TIERS];

/* take: the receiver's queued output appended to the tier's and taken off the connection (after every call: a
 * warning never finds the output full).
 *   t  the tier; c  the receiver. */
static void take(size_t t, httpasm_tls13_connection *c)
{
    const uint8_t *out;
    size_t n = httpasm_tls13_output(c, &out);
    FUZZ_CHECK(output_n[t] + n <= OUTPUT_MAX, "output past %d octets", OUTPUT_MAX);
    memcpy(output[t] + output_n[t], out, n);
    output_n[t] += n;
    httpasm_tls13_output_done(c, n);
}

/* check_output: the receiver's records, opened under its own write key: whole TLS 1.2 alert records, each two octets
 * - when it was told to close, its close_notify alone (nothing after it, RFC 9846 6.1 and 5246 7.2.1: no warning, no
 * error alert); otherwise exactly `warnings` warnings no_renegotiation, then its own failure's alert at level fatal
 * when it failed by its own alert. Never application data or a handshake message.
 *   o, n  the output (copied: opened in place); s  the suite; role  the receiver's; closed  1 when it sent
 *   close_notify; warnings  the model's count; own_alert  its failure's alert, -1 when it did not fail by its own. */
static void check_output(const uint8_t *o, size_t n, int s, int role, int closed, size_t warnings, int own_alert)
{
    static uint8_t copy[OUTPUT_MAX];
    static httpasm_tls13_record_key ck __attribute__((aligned(64))), sk __attribute__((aligned(64)));
    memcpy(copy, o, n);
    peer_keys(s, &ck, &sk);
    httpasm_tls13_record_key *ours = role == ROLE_SERVER ? &sk : &ck;
    size_t seen_warnings = 0;
    int close_seen = 0, last_alert = -1;
    for (size_t at = 0; at < n;) {
        FUZZ_CHECK(n - at >= 5, "a record header cut at %zu", at);
        unsigned type = copy[at], length = (unsigned)copy[at + 3] << 8 | copy[at + 4];
        FUZZ_CHECK(type == HTTPASM_TLS_CONTENT_ALERT, "a record of type %u in our output", type);
        FUZZ_CHECK(copy[at + 1] == 3 && copy[at + 2] == 3, "record version %02x%02x", copy[at + 1], copy[at + 2]);
        FUZZ_CHECK(n - at - 5 >= length, "a record of %u octets past the output", length);
        FUZZ_CHECK(!close_seen, "a record after our close_notify");
        FUZZ_CHECK(last_alert < 0, "a record after our alert %d", last_alert);
        uint8_t *content;
        int64_t cl = httpasm_tls12_open(ours, copy + at, 5 + length, &content);
        FUZZ_CHECK(cl == 2, "our alert record opens to %lld octets", (long long)cl);
        if (content[1] == HTTPASM_TLS_ALERT_CLOSE_NOTIFY) {
            FUZZ_CHECK(closed && content[0] == 1, "a close_notify we were not told to send (level %u)", content[0]);
            close_seen = 1;
        } else if (content[1] == HTTPASM_TLS_ALERT_NO_RENEGOTIATION && content[0] == 1) {
            FUZZ_CHECK(!closed, "a warning no_renegotiation after our close_notify");
            seen_warnings++;
        } else {
            FUZZ_CHECK(content[0] == 2, "an alert %u at level %u", content[1], content[0]);
            last_alert = content[1];
        }
        at += 5 + length;
    }
    FUZZ_CHECK(close_seen == closed, "told to close: %d, close_notify sent: %d", closed, close_seen);
    FUZZ_CHECK(seen_warnings == warnings, "%zu warnings no_renegotiation, the model's %zu", seen_warnings, warnings);
    if (own_alert >= 0 && !closed)
        FUZZ_CHECK(last_alert == own_alert, "failed with %d, our last alert %d", own_alert, last_alert);
    else
        FUZZ_CHECK(last_alert < 0, "an alert %d (our failure %d, closed %d)", last_alert, own_alert, closed);
}

/* LLVMFuzzerTestOneInput: the peer's post-handshake records (the file's header), at every tier. */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t n)
{
    static int ready;
    static uint8_t sealed[WIRE_MAX];
    static size_t starts[SEALED_MAX], lengths[SEALED_MAX];
    static httpasm_tls13_record_key ck __attribute__((aligned(64))), sk __attribute__((aligned(64)));
    static uint8_t *wire_end;
    if (n > FUZZ_MAX)
        return 0;
    if (!ready) {
        setup();
        size_t pages = WIRE_MAX / FUZZ_PAGE;
        uint8_t *map = mmap(NULL, (pages + 1) * FUZZ_PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (map == MAP_FAILED || mprotect(map + pages * FUZZ_PAGE, FUZZ_PAGE, PROT_NONE) != 0)
            abort();
        wire_end = map + pages * FUZZ_PAGE;
        ready = 1;
    }
    uint64_t hash = fuzz_hash(data, n);
    int role = (hash & 1) ? ROLE_SERVER : ROLE_CLIENT;    /* the receiver */
    int s = (int)((hash >> 1) & 3) % SUITES;
    int close_first = (int)(hash >> 3) & 1;
    unsigned mode = (unsigned)(hash >> 4) & 3;

    /* the records and the model's verdicts: the same at every tier */
    rec_n = 0;
    memset(&model, 0, sizeof model);
    if (mode == 1)
        model_template(role, close_first);
    model_input(data, n, role, close_first);
    if (mode == 2) {
        static const uint8_t close_notify[2] = { 1, HTTPASM_TLS_ALERT_CLOSE_NOTIFY };
        model_add(HTTPASM_TLS_CONTENT_ALERT, close_notify, 2, role, close_first);
    }

    /* the records sealed by the harness as the peer: the receiver reads with the other side's write key */
    peer_keys(s, &ck, &sk);
    httpasm_tls13_record_key *peer = role == ROLE_SERVER ? &ck : &sk;
    size_t w = 0;
    for (size_t i = 0; i < rec_n; i++) {
        int64_t k = httpasm_tls12_seal(peer, recs[i].type, recs[i].content, recs[i].length, sealed + w, sizeof sealed - w);
        FUZZ_CHECK(k > 0, "sealing record %zu (type %u, %zu octets): %lld", i, recs[i].type, recs[i].length, (long long)k);
        starts[i] = w;
        lengths[i] = (size_t)k;
        w += (size_t)k;
    }
    uint8_t *wire = wire_end - w;
    memcpy(wire, sealed, w);
    /* where a record's plaintext lies, as the receiver opens it in place: after the header, and AES-GCM's explicit
       nonce */
    size_t plain_at = 5 + (twin_codes[s] == HTTPASM_TLS_ECDHE_ECDSA_CHACHA20_POLY1305_SHA256 ? 0 : HTTPASM_TLS12_EXPLICIT_NONCE);

    for (size_t t = 0; t < FUZZ_TIERS; t++) {
        httpasm_cpu_limit(fuzz_caps[t]);
        restore(t, s, role);
        counter = saved_counters[t][s];
        httpasm_tls13_connection *c = &conns[s][role];
        calls[t] = 0;
        output_n[t] = 0;
        if (close_first)
            FUZZ_CHECK(httpasm_tls13_close(c) == 0, "close");
        take(t, c);
        if (t > 0)
            memcpy(wire, sealed, w);        /* (the receiver opened the last tier's records in place) */

        /* the wire as TCP cuts it */
        size_t cuts[16];
        size_t k = fuzz_cuts(hash >> 24, w, cuts, 16);
        size_t at = 0, next = 0;
        int failed = 0, closed = 0, peer_failed = 0;
        uint32_t alert = 0;
        for (size_t cut = 0; cut <= k && !failed; cut++) {
            size_t have = cut < k ? cuts[cut] : w;
            while (at < have && !failed) {
                httpasm_tls13_event e;
                int64_t r = httpasm_tls13_receive(c, wire + at, have - at, &e);
                FUZZ_CHECK(calls[t] < CALLS_MAX, "calls");
                answers[t][calls[t]] = r;
                events[t][calls[t]] = (uint64_t)e.kind | (uint64_t)e.alert << 8 | (uint64_t)e.flags << 32;
                calls[t]++;
                take(t, c);
                FUZZ_CHECK(next < rec_n, "a call past the last record (at %zu of %zu)", at, w);
                const sealed_record *rec = &recs[next];
                if (r == 0) {
                    FUZZ_CHECK(e.kind == HTTPASM_TLS_EVENT_NONE, "0 with event %u", e.kind);
                    FUZZ_CHECK(have - at < lengths[next], "0 with record %zu whole (%zu of %zu)", next, have - at, lengths[next]);
                    break;
                }
                if (r < 0) {
                    FUZZ_CHECK(r == -1 && e.kind == HTTPASM_TLS_EVENT_FAILED, "answer %lld, event %u", (long long)r, e.kind);
                    FUZZ_CHECK(rec->expect == EXPECT_FAIL || rec->expect == EXPECT_PEER_ALERT,
                               "record %zu (type %u, %zu octets, expected %d) failed with %u", next, rec->type, rec->length,
                               rec->expect, e.alert);
                    FUZZ_CHECK(e.alert == rec->alert, "record %zu failed with %u, the model's %u", next, e.alert, rec->alert);
                    FUZZ_CHECK(((e.flags & HTTPASM_TLS_EVENT_PEER) != 0) == (rec->expect == EXPECT_PEER_ALERT),
                               "record %zu's alert %u: flags %u", next, e.alert, e.flags);
                    /* a record fails whole - but one of a type outside 20-23 at its first octet, whole or not */
                    FUZZ_CHECK(have - at >= lengths[next] || (rec->type < HTTPASM_TLS_CONTENT_CHANGE_CIPHER_SPEC
                                                              || rec->type > HTTPASM_TLS_CONTENT_APPLICATION_DATA),
                               "record %zu (type %u) failed before it was whole (%zu of %zu)", next, rec->type, have - at,
                               lengths[next]);
                    failed = 1;
                    alert = e.alert;
                    peer_failed = rec->expect == EXPECT_PEER_ALERT;
                    break;
                }
                FUZZ_CHECK(at == starts[next] && (size_t)r == lengths[next], "consumed %lld at %zu: record %zu is %zu at %zu",
                           (long long)r, at, next, lengths[next], starts[next]);
                FUZZ_CHECK(rec->expect != EXPECT_FAIL && rec->expect != EXPECT_PEER_ALERT,
                           "record %zu (type %u, %zu octets) taken: it must fail with %u", next, rec->type, rec->length, rec->alert);
                switch (rec->expect) {
                case EXPECT_DATA:
                    FUZZ_CHECK(e.kind == HTTPASM_TLS_EVENT_DATA && e.flags == 0 && e.length == rec->length
                                   && e.data == wire + at + plain_at && memcmp(e.data, rec->content, rec->length) == 0,
                               "record %zu: DATA of %zu octets expected, event %u of %zu", next, rec->length, e.kind, e.length);
                    break;
                case EXPECT_CLOSE:
                    FUZZ_CHECK(e.kind == HTTPASM_TLS_EVENT_CLOSED, "record %zu: CLOSED expected, event %u", next, e.kind);
                    closed = 1;
                    break;
                default:
                    FUZZ_CHECK(e.kind == HTTPASM_TLS_EVENT_NONE && e.flags == (closed ? 0 : rec->flags),
                               "record %zu (type %u): NONE with flags %u expected, event %u flags %u", next, rec->type,
                               closed ? 0 : rec->flags, e.kind, e.flags);
                    break;
                }
                at += (size_t)r;
                next++;
            }
        }
        /* the model's last word: the failure it named is the one met, or every record taken */
        size_t failing = rec_n;
        for (size_t i = 0; i < rec_n; i++)
            if (recs[i].expect == EXPECT_FAIL || recs[i].expect == EXPECT_PEER_ALERT) {
                failing = i;
                break;
            }
        if (failed) {
            FUZZ_CHECK(next == failing, "failed at record %zu, the model at %zu", next, failing);
            /* a failed connection answers the same again, and says nothing more */
            httpasm_tls13_event e;
            int64_t again = httpasm_tls13_receive(c, wire, w, &e);
            FUZZ_CHECK(again == -1 && e.kind == HTTPASM_TLS_EVENT_FAILED && e.alert == alert, "after the failure: %lld, alert %u",
                       (long long)again, e.alert);
            const uint8_t *out;
            FUZZ_CHECK(httpasm_tls13_output(c, &out) == 0, "output after the failure");
        } else {
            FUZZ_CHECK(failing == rec_n && next == rec_n, "%zu of %zu records taken, the model fails at %zu", next, rec_n, failing);
        }
        check_output(output[t], output_n[t], s, role, close_first, model.warnings, failed && !peer_failed ? (int)alert : -1);
        httpasm_tls13_wipe(c);
        if (t > 0) {
            FUZZ_CHECK(calls[t] == calls[0] && memcmp(answers[t], answers[0], calls[0] * sizeof answers[0][0]) == 0
                           && memcmp(events[t], events[0], calls[0] * sizeof events[0][0]) == 0,
                       "tier %zu answered otherwise", t);
            FUZZ_CHECK(output_n[t] == output_n[0] && memcmp(output[t], output[0], output_n[0]) == 0, "tier %zu sent other octets", t);
        }
    }
    httpasm_cpu_limit(HTTPASM_CPU_ALL);
    return 0;
}
