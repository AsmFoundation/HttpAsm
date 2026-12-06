/*
 * tls_quic.c - fuzzes TLS 1.3's QUIC mode (M4 step 3: tls/tls_quic.asm and the QUIC paths of tls/engine.asm,
 * tls/server.asm, tls/client.asm, tls/ticket.asm), both roles, fed the peer's CRYPTO data level by level as a QUIC
 * transport hands it over (httpasm_tls13_quic_receive) - a hostile peer's messages at any level, cut anywhere, after
 * any prefix of a real handshake.
 *
 * The input: its first octet's low three bits name the mode (below); then segments, each one call of
 * httpasm_tls13_quic_receive, until the input ends. A segment's first octet h says what it is:
 *   h < 0x40         level h & 3, then a 2-octet big-endian length and that many octets (cut to what remains);
 *   0x40 <= h < 0x80 a level past the range (4 + h - 0x40), length and octets as above: refused;
 *   0x80 <= h < 0xC0 a negative level ((int8_t)h), likewise refused;
 *   h >= 0xC0        the recorded peer's next chunk, at its recorded level (no octets of its own): the real
 *                    handshake this mode replays goes on, so a mutation's 1-octet "and then the peer's next
 *                    flight" reaches the states past a Finished no random octets can make.
 * The modes (the prefix replayed before the segments, recorded in setup by the library's own client and server, both
 * drawing their randomness from counters reset for every run, so the recording replays exactly):
 *   0  our server, fresh: the segments are the client's from its first octet;
 *   1  our server after a full handshake's ClientHello (the next recorded chunk: the client's Finished);
 *   2  our server connected (the ClientHello and the client's Finished replayed): 1-RTT's surface;
 *   3  our server after a 0-RTT resumption's ClientHello, accepted (its ticket from the full handshake's);
 *   4  our client, fresh: the segments are the server's from its first octet;
 *   5  our client after the server's hello (the next recorded chunks: the server's flight, its tickets);
 *   6  our client connected (the hello and the flight replayed): the tickets, and anything at 1-RTT;
 *   7  our client resuming with 0-RTT, after the server's hello accepting it.
 * The configurations: the server's an Ed25519 key (the TLS fuzzers' fuzz key), the library's groups and suites, ALPN
 * h3, ticket keys, a fixed clock, a replay filter started afresh for every run, 0-RTT allowed (0xffffffff on QUIC),
 * an early-data context; the client's ALPN h3, the clock, a server name. Both send fixed transport parameters.
 * For every input, at every CPU tier, it requires:
 *   - each call's answer: its length, all consumed, with an event the role may give (a server's NONE or CONNECTED; a
 *     client's NONE, CONNECTED or TICKET), 0 only for no octets, or -1 with EVENT_FAILED;
 *   - after a failure: every call answering -1 again with the same QUIC error, nothing queued (a failed QUIC
 *     connection drops its output), every secret forgotten (httpasm_tls13_quic_secret answers 0);
 *   - the output a sequence of chunks of a role's levels (Initial, Handshake, and a server's 1-RTT), 0x0303 after the
 *     level, at least one octet each and no more than a hello's bound, and each level's stream whole messages of the
 *     types the role sends there (no change_cipher_spec, EndOfEarlyData, KeyUpdate or post-handshake request ever);
 *   - the same answers, events, secrets' lengths and output octets at every tier;
 *   - no read past the input (each segment sits against an inaccessible page, copied afresh: the engine reads
 *     messages in place) and no write past the connection's memory (its spans end against an inaccessible page).
 * With HTTPASM_FUZZ_SEEDS set to a directory, setup also writes the seeds there: for each mode the recorded
 * continuation spelled out as explicit segments (so mutations start from real messages), and its 0xC0 form.
 */
#include "fuzz.h"

#include <errno.h>
#include <sys/stat.h>

/* The fuzz key: PKCS#8 Ed25519 and its self-signed certificate (tls_server.c's: a fuzz key, nothing else signs with
 * it). */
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

/* The transport parameters each role sends (opaque to TLS), and the server's early-data context. */
static const uint8_t client_params[] = { 0x04, 0x04, 0x80, 0x10, 0x00, 0x00, 0x0f, 0x04, 'c', 'l', 'n', 't' };
static const uint8_t server_params[] = { 0x04, 0x04, 0x80, 0x10, 0x00, 0x00, 0x0f, 0x04, 's', 'e', 'r', 'v' };
static const uint8_t context[] = "fuzz: h3 settings";
static const uint8_t h3[] = { 2, 'h', '3' };

static httpasm_private_key key;
static httpasm_tls13_server_config server_config;
static httpasm_tls13_client_config client_config;
static httpasm_tls13_ticket_keys ticket_keys;
static uint8_t replay_memory[64 + 8 * 64];
static uint8_t certificate[1024];
static uint8_t *server_memory, *client_memory;     /* between guard pages */
static httpasm_tls13_connection connection;
static uint64_t server_counter, client_counter;     /* each role's draws: reset for every connection */

/* The recordings (setup's): each mode's prefix and continuation, as chunks of one side. */
enum { CHUNKS_MAX = 16, RECORD_MAX = 32768 };
struct chunk {
    int level;
    size_t length;
    uint8_t octets[8192];
};
struct recording {
    size_t count;
    struct chunk chunks[CHUNKS_MAX];
};
/* What a client sent in a full handshake (its hello, its Finished) and in a 0-RTT resumption; what the server sent in
 * each (its hello, its flight, its tickets). */
static struct recording client_full, server_full, client_early, server_early;
static uint8_t session[1024];                       /* the client's session from the full handshake */
static size_t session_length;

/* draw: a role's random source, a counter's octets (the same at every tier, and in setup's recording).
 *   context  the role's counter; out, length  where the octets go. Returns 0. */
static int draw(void *context, uint8_t *out, size_t length)
{
    uint64_t *counter = context;
    for (size_t i = 0; i < length; i++)
        out[i] = (uint8_t)((++*counter * 0x9E3779B97F4A7C15ull) >> 56);
    return 0;
}

/* fuzz_clock: the configurations' clock, a fixed instant (2027-01-01T00:00:00Z, ms).
 *   context  unused. */
static uint64_t fuzz_clock(void *context)
{
    (void)context;
    return 1798761600000ull;
}

/* guarded: size octets ending against an inaccessible page, another page before them (tls_server.c's).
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

/* reset_replay: the replay filter started afresh, a generation past its start (0-RTT not refused for that). */
static void reset_replay(void)
{
    if (httpasm_tls13_replay_init((httpasm_tls13_replay *)replay_memory, sizeof replay_memory, 10000, fuzz_clock(NULL) - 20000) != 0)
        abort();
}

/* start: one connection of a role, its counter reset: our server, or our client (with the session and 0-RTT when
 * resuming). Returns the init's answer. */
static int start(httpasm_tls13_connection *c, int client, int resuming)
{
    if (!client) {
        server_counter = 0;
        return httpasm_tls13_quic_server_init(c, &server_config, server_memory, server_config.memory, server_params,
                                              sizeof server_params, context, sizeof context - 1);
    }
    client_counter = 0;
    httpasm_tls13_client_options options = { .server_name = "fuzz", .server_name_length = 4 };
    if (resuming) {
        options.session = session;
        options.session_length = session_length;
        options.flags = HTTPASM_TLS_RESUME_EARLY_DATA;
    }
    return httpasm_tls13_quic_client_init(c, &client_config, client_memory, client_config.memory, &options, client_params,
                                          sizeof client_params);
}

/* record: every chunk a connection queued, appended to a recording and taken.
 *   c  the connection; r  the recording. Aborts past the recording's room. */
static void record(httpasm_tls13_connection *c, struct recording *r)
{
    for (;;) {
        int level;
        const uint8_t *out;
        size_t n = httpasm_tls13_quic_output(c, &level, &out);
        if (n == 0)
            return;
        if (r->count == CHUNKS_MAX || n > sizeof r->chunks[0].octets)
            abort();
        r->chunks[r->count].level = level;
        r->chunks[r->count].length = n;
        memcpy(r->chunks[r->count].octets, out, n);
        r->count++;
        httpasm_tls13_quic_output_done(c, n);
    }
}

/* give: chunks [from, to) of a recording given to a connection, each one call (copied: read in place). A session is
 * saved from a TICKET event when asked. Returns the last answer's event kind; aborts when a call fails. */
static uint32_t give(httpasm_tls13_connection *c, const struct recording *r, size_t from, size_t to, int save)
{
    static uint8_t copy[8192];
    uint32_t kind = HTTPASM_TLS_EVENT_NONE;
    for (size_t i = from; i < to && i < r->count; i++) {
        httpasm_tls13_event e;
        memcpy(copy, r->chunks[i].octets, r->chunks[i].length);
        if (httpasm_tls13_quic_receive(c, r->chunks[i].level, copy, r->chunks[i].length, &e) != (int64_t)r->chunks[i].length)
            abort();
        if (e.kind == HTTPASM_TLS_EVENT_TICKET && save && session_length == 0) {
            int64_t saved = httpasm_tls13_session_save(c, 0, session, sizeof session);
            session_length = saved > 0 ? (size_t)saved : 0;
        }
        if (e.kind != HTTPASM_TLS_EVENT_NONE)
            kind = e.kind;
    }
    return kind;
}

/* handshake: a whole handshake between a client and a server of ours, recorded (each side's chunks), the client
 * resuming with 0-RTT when asked (accepted: aborts otherwise). */
static void handshake(int resuming, struct recording *from_client, struct recording *from_server)
{
    static httpasm_tls13_connection client, server;
    reset_replay();
    if (start(&client, 1, resuming) != 0 || start(&server, 0, 0) != 0)
        abort();
    record(&client, from_client);                   /* the hello */
    give(&server, from_client, 0, 1, 0);
    record(&server, from_server);                   /* its hello and flight */
    if (give(&client, from_server, 0, from_server->count, 0) != HTTPASM_TLS_EVENT_CONNECTED)
        abort();
    size_t before = from_client->count;
    record(&client, from_client);                   /* our Finished */
    if (give(&server, from_client, before, from_client->count, 0) != HTTPASM_TLS_EVENT_CONNECTED)
        abort();
    before = from_server->count;
    record(&server, from_server);                   /* its tickets */
    give(&client, from_server, before, from_server->count, !resuming);
    if (resuming) {
        uint8_t secret[48];
        if (httpasm_tls13_quic_secret(&server, HTTPASM_QUIC_EARLY, 0, secret, NULL) <= 0)
            abort();                                /* the 0-RTT not accepted: the recording would not show it */
    }
    httpasm_tls13_wipe(&client);
    httpasm_tls13_wipe(&server);
}

/* The modes: the role, whether resuming, the recordings the prefix comes from and goes on with, and how many of the
 * peer's chunks the prefix gives. */
struct mode {
    int client;
    int resuming;
    const struct recording *peer;
    size_t prefix;
};
static struct mode modes[8];

/* write_seeds: each mode's recorded continuation as explicit segments (and as 0xC0's) into a directory. */
static void write_seeds(const char *dir)
{
    if (mkdir(dir, 0755) != 0 && errno != EEXIST)
        abort();
    static uint8_t seed[RECORD_MAX * 2];
    for (int m = 0; m < 8; m++) {
        for (int form = 0; form < 2; form++) {
            size_t n = 0;
            seed[n++] = (uint8_t)m;
            for (size_t i = modes[m].prefix; i < modes[m].peer->count; i++) {
                const struct chunk *k = &modes[m].peer->chunks[i];
                if (form == 1) {
                    seed[n++] = 0xC0;
                    continue;
                }
                if (n + 3 + k->length > sizeof seed)
                    abort();
                seed[n++] = (uint8_t)k->level;
                seed[n++] = (uint8_t)(k->length >> 8);
                seed[n++] = (uint8_t)k->length;
                memcpy(seed + n, k->octets, k->length);
                n += k->length;
            }
            char path[512];
            snprintf(path, sizeof path, "%s/mode%d-%s.bin", dir, m, form == 0 ? "explicit" : "recorded");
            FILE *f = fopen(path, "wb");
            if (f == NULL || fwrite(seed, 1, n, f) != n || fclose(f) != 0)
                abort();
        }
    }
}

/* setup: the key, the configurations, the memories, and the recordings, once. Aborts on any refusal. */
static void setup(void)
{
    if (httpasm_private_key_load(&key, key_der, sizeof key_der) != HTTPASM_KEY_ED25519)
        abort();
    static const uint8_t name[16] = { 'q', 'u', 'i', 'c', ' ', 'f', 'u', 'z', 'z', 0, 0, 0, 0, 0, 0, 1 };
    static const uint8_t secret[32] = { 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00,
                                        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10 };
    if (httpasm_tls13_ticket_keys_add(&ticket_keys, name, secret) != 0)
        abort();
    const uint8_t *chain[1] = { cert_der };
    size_t lengths[1] = { sizeof cert_der };
    server_config.key = &key;
    server_config.random = draw;
    server_config.random_context = &server_counter;
    server_config.time = fuzz_clock;
    server_config.flags = HTTPASM_TLS_QUIC;
    server_config.alpn = h3;
    server_config.alpn_length = sizeof h3;
    server_config.ticket_keys = &ticket_keys;
    server_config.replay = (httpasm_tls13_replay *)replay_memory;
    server_config.max_early_data = 1024;
    if (httpasm_tls13_server_config_init(&server_config, chain, lengths, 1, certificate, sizeof certificate) != 0)
        abort();
    client_config.random = draw;
    client_config.random_context = &client_counter;
    client_config.time = fuzz_clock;
    client_config.flags = HTTPASM_TLS_QUIC | HTTPASM_TLS_CLIENT_EXACT_CLOCK;
    client_config.alpn = h3;
    client_config.alpn_length = sizeof h3;
    if (httpasm_tls13_client_config_init(&client_config, NULL, NULL, 0, NULL, 0) != 0)
        abort();
    server_memory = guarded(server_config.memory);
    client_memory = guarded(client_config.memory);
    handshake(0, &client_full, &server_full);
    if (session_length == 0)
        abort();
    handshake(1, &client_early, &server_early);
    modes[0] = (struct mode){ 0, 0, &client_full, 0 };
    modes[1] = (struct mode){ 0, 0, &client_full, 1 };
    modes[2] = (struct mode){ 0, 0, &client_full, client_full.count };
    modes[3] = (struct mode){ 0, 0, &client_early, 1 };
    modes[4] = (struct mode){ 1, 0, &server_full, 0 };
    modes[5] = (struct mode){ 1, 0, &server_full, 1 };
    /* connected: the hello and every chunk of the flight (the tickets, at 1-RTT, after) */
    size_t flight = 1;
    while (flight < server_full.count && server_full.chunks[flight].level != HTTPASM_QUIC_APPLICATION)
        flight++;
    modes[6] = (struct mode){ 1, 0, &server_full, flight };
    modes[7] = (struct mode){ 1, 1, &server_early, 1 };
    const char *seeds = getenv("HTTPASM_FUZZ_SEEDS");
    if (seeds != NULL && seeds[0] != '\0')
        write_seeds(seeds);
}

/* What one tier saw: each call's answer, event and secrets' lengths, and the output. */
enum { CALLS_MAX = 4096, OUTPUT_MAX = 1 << 18 };
static int64_t answers[FUZZ_TIERS][CALLS_MAX];
static uint64_t events[FUZZ_TIERS][CALLS_MAX];
static size_t calls[FUZZ_TIERS];
static uint8_t output[FUZZ_TIERS][OUTPUT_MAX];
static size_t output_n[FUZZ_TIERS];

/* take: the chunks queued, appended to the tier's output (each with its 5-octet header) and taken.
 *   t  the tier. */
static void take(size_t t)
{
    for (;;) {
        int level;
        const uint8_t *out;
        size_t n = httpasm_tls13_quic_output(&connection, &level, &out);
        if (n == 0) {
            FUZZ_CHECK(level == -1 && out == NULL, "an empty output with level %d", level);
            return;
        }
        FUZZ_CHECK(output_n[t] + 5 + n <= OUTPUT_MAX, "output past %d octets", OUTPUT_MAX);
        uint8_t *o = output[t] + output_n[t];
        o[0] = (uint8_t)level, o[1] = 3, o[2] = 3, o[3] = (uint8_t)(n >> 8), o[4] = (uint8_t)n;
        memcpy(o + 5, out, n);
        output_n[t] += 5 + n;
        httpasm_tls13_quic_output_done(&connection, n);
    }
}

/* secrets: the six secrets' answers packed (each 0, 32, 48 as 0..2, 2 bits), for the tiers' comparison. */
static uint64_t secrets(void)
{
    uint64_t packed = 0;
    for (int level = 1; level <= 3; level++)
        for (int write = 0; write <= 1; write++) {
            uint8_t secret[48];
            int n = httpasm_tls13_quic_secret(&connection, level, write, secret, NULL);
            FUZZ_CHECK(n == 0 || n == 32 || n == 48, "a secret of %d octets", n);
            packed = packed << 2 | (uint64_t)(n == 0 ? 0 : n == 32 ? 1 : 2);
        }
    return packed;
}

/* check_output: the tier's output - chunks of the role's levels, each level's stream whole messages of the types the
 * role sends there.
 *   o, n  the output (take's framing); client  the role. */
static void check_output(const uint8_t *o, size_t n, int client)
{
    static uint8_t streams[4][OUTPUT_MAX];
    size_t length[4] = { 0 };
    for (size_t at = 0; at < n;) {
        int level = o[at];
        size_t k = (size_t)o[at + 3] << 8 | o[at + 4];
        FUZZ_CHECK(level == 0 || level == 2 || (level == 3 && !client), "a chunk at level %d from the %s", level,
                   client ? "client" : "server");
        FUZZ_CHECK(k > 0, "an empty chunk");
        memcpy(streams[level] + length[level], o + at + 5, k);
        length[level] += k;
        at += 5 + k;
    }
    for (int level = 0; level < 4; level++) {
        for (size_t at = 0; at < length[level];) {
            const uint8_t *s = streams[level] + at;
            FUZZ_CHECK(length[level] - at >= 4, "a message header cut at level %d", level);
            size_t body = (size_t)s[1] << 16 | (size_t)s[2] << 8 | s[3];
            FUZZ_CHECK(length[level] - at - 4 >= body, "a message cut at level %d", level);
            unsigned type = s[0];
            int allowed;
            if (level == 0)
                allowed = client ? type == 1 : type == 2;           /* the hellos (a retry is a ServerHello) */
            else if (level == 2)
                allowed = client ? type == 11 || type == 25 || type == 15 || type == 20
                                 : type == 8 || type == 13 || type == 11 || type == 25 || type == 15 || type == 20;
            else
                allowed = !client && type == 4;                     /* tickets alone */
            FUZZ_CHECK(allowed, "a message of type %u at level %d from the %s", type, level, client ? "client" : "server");
            at += 4 + body;
        }
    }
}

/* LLVMFuzzerTestOneInput: the mode, then the peer's segments, at every tier (the file's header).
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
    if (n == 0)
        return 0;
    const struct mode *mode = &modes[data[0] & 7];
    for (size_t t = 0; t < FUZZ_TIERS; t++) {
        httpasm_cpu_limit(fuzz_caps[t]);
        calls[t] = 0;
        output_n[t] = 0;
        reset_replay();
        FUZZ_CHECK(start(&connection, mode->client, mode->resuming) == 0, "init");
        take(t);
        /* the prefix: the recorded chunks, each accepted */
        static uint8_t copy[8192];
        size_t next = 0;
        for (; next < mode->prefix; next++) {
            const struct chunk *k = &mode->peer->chunks[next];
            httpasm_tls13_event e;
            memcpy(copy, k->octets, k->length);
            int64_t r = httpasm_tls13_quic_receive(&connection, k->level, copy, k->length, &e);
            FUZZ_CHECK(r == (int64_t)k->length, "the prefix's chunk %zu: %lld, alert 0x%x", next, (long long)r, e.alert);
            take(t);
        }
        int failed = 0;
        uint32_t alert = 0;
        for (size_t at = 1; at < n && !failed;) {
            uint8_t h = data[at++];
            int level;
            const uint8_t *segment;
            size_t length;
            if (h >= 0xC0) {
                if (next >= mode->peer->count)
                    continue;                               /* nothing more was recorded */
                const struct chunk *k = &mode->peer->chunks[next++];
                level = k->level;
                segment = k->octets;
                length = k->length;
            } else {
                level = h < 0x40 ? h & 3 : h < 0x80 ? 4 + (h - 0x40) : (int)(int8_t)h;
                length = at + 2 <= n ? (size_t)data[at] << 8 | data[at + 1] : 0;
                at = at + 2 <= n ? at + 2 : n;
                if (length > n - at)
                    length = n - at;
                segment = data + at;
                at += length;
            }
            uint8_t *in = fuzz_place(segment, length);
            httpasm_tls13_event e;
            int64_t r = httpasm_tls13_quic_receive(&connection, level, in, length, &e);
            FUZZ_CHECK(calls[t] < CALLS_MAX, "calls");
            answers[t][calls[t]] = r;
            events[t][calls[t]] = (uint64_t)e.kind | (uint64_t)e.alert << 8 | (uint64_t)e.flags << 24 | secrets() << 40;
            calls[t]++;
            take(t);
            if (r < 0) {
                FUZZ_CHECK(r == -1 && e.kind == HTTPASM_TLS_EVENT_FAILED, "answer %lld, event %u", (long long)r, e.kind);
                failed = 1;
                alert = e.alert;
                break;
            }
            FUZZ_CHECK((size_t)r == length, "consumed %lld of %zu", (long long)r, length);
            FUZZ_CHECK(length != 0 || e.kind == HTTPASM_TLS_EVENT_NONE, "an event for no octets");
            FUZZ_CHECK(e.kind == HTTPASM_TLS_EVENT_NONE || e.kind == HTTPASM_TLS_EVENT_CONNECTED
                           || (mode->client && e.kind == HTTPASM_TLS_EVENT_TICKET),
                       "event %u from the %s", e.kind, mode->client ? "client" : "server");
        }
        if (failed) {
            /* a failed connection answers the same again, queues nothing, and holds no secret */
            httpasm_tls13_event e;
            uint8_t *in = fuzz_place(data, n);
            int64_t again = httpasm_tls13_quic_receive(&connection, HTTPASM_QUIC_INITIAL, in, n, &e);
            FUZZ_CHECK(again == -1 && e.kind == HTTPASM_TLS_EVENT_FAILED && e.alert == alert,
                       "after the failure: %lld, alert 0x%x", (long long)again, e.alert);
            int level;
            const uint8_t *out;
            FUZZ_CHECK(httpasm_tls13_quic_output(&connection, &level, &out) == 0, "output after the failure");
            FUZZ_CHECK(secrets() == 0, "a secret after the failure");
            FUZZ_CHECK(alert == 0x0a || alert == 0x08 || (alert >= 0x100 && alert <= 0x1ff), "a failure of 0x%x", alert);
        }
        check_output(output[t], output_n[t], mode->client);
        httpasm_tls13_wipe(&connection);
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
