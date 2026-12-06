/*
 * quic_conn.c - fuzzes the QUIC connection (M4 step 4a-2: quic/quic_conn.asm, quic_recv.asm, quic_send.asm,
 * quic_ack.asm, quic_crypto.asm), both roles, fed datagrams as a network hands them over (httpasm_quic_accept,
 * httpasm_quic_receive) - a hostile peer's datagrams, raw or sealed under the peer's real keys, after any prefix of a
 * real connection between our client and our server - each followed by the connection's own send and timers.
 *
 * The input: its first octet names the mode (below, its value mod 6); then segments until the input ends, each one
 * datagram given to the connection under test, after which it sends what it owes and runs its timers. A segment's
 * first octet h says what the datagram is:
 *   h < 0x80          raw: a 2-octet big-endian length and that many octets (cut to what remains);
 *   0x80 <= h < 0xC0  sealed: the level (h & 3: 0 Initial, 2 Handshake, 1 and 3 1-RTT), a 2-octet packet number, a
 *                     2-octet length and that many octets of frames, which the harness seals into one packet of that
 *                     level from the peer - the peer's IDs, its write key for the level as setup's recording made it -
 *                     an Initial padded to 1,200 octets (a server takes no Initial in a smaller datagram), and with
 *                     h & 4 a second sealed packet's segment coalesced after it in the same datagram (the next
 *                     segment, if sealed too);
 *   h >= 0xC0         the recorded peer's next datagram (no octets of its own), so a mutation's one octet goes on
 *                     through the real handshake's states.
 * Each datagram arrives 1 ms after the one before; the connection's send gets a guarded 16 KiB, its expire the time.
 * The modes (the prefix replayed before the segments: setup records a whole connection between our client and our
 * server, each drawing from a counter reset for every connection, and each delivery followed by the receiver's send -
 * so replaying one side's deliveries in order reproduces its states exactly):
 *   0  our server before any datagram: the first segment goes to accept (a refused one ends the input);
 *   1  our server after the client's first flight (accepted, its own flight sent);
 *   2  our server after every datagram of the client's (connected, confirmed);
 *   3  our client with its first flight sent;
 *   4  our client after the server's first flight;
 *   5  our client after every datagram of the server's (connected, confirmed, its token and tickets taken).
 * The configurations: the server's TLS an Ed25519 key (the TLS fuzzers' fuzz key), ALPN h3, ticket keys, a fixed
 * clock; its QUIC a reset key, an address token key, versions 1 and 2, grease_quic_bit; the client's versions 1 and 2,
 * its first flight in version 1; both with the tests' usual transport parameters.
 * For every input, at every CPU tier, it requires:
 *   - each receive's answer: -1 exactly when the connection was closed, else the events written (HTTPASM_QUIC_EVENTS_MIN
 *     at most), each of a kind the role gives (a server CONNECTED or CLOSED; a client also NEW_TOKEN and SESSION), and
 *     over the connection's life CONNECTED once at most and CLOSED once at most;
 *   - the state within HANDSHAKE..CLOSED and never going back;
 *   - each send's answer: -1 exactly when closed, else at most the room, and its burst saying how: count datagrams of
 *     size octets (1,200 at most), the last one possibly shorter, length in all;
 *   - the same answers, events, states and output octets at every tier;
 *   - no read past a datagram (each placed against an inaccessible page, copied afresh: packets are opened in place)
 *     and no write past the connection's memory or the output (each ends against an inaccessible page).
 * With HTTPASM_FUZZ_SEEDS set to a directory, setup also writes the seeds there: for each mode its recorded continuation
 * spelled out as raw segments, and its 0xC0 form.
 */
#include "fuzz.h"

#include <errno.h>
#include <sys/stat.h>

/* The fuzz key: PKCS#8 Ed25519 and its self-signed certificate (tls_quic.c's: a fuzz key, nothing else signs with it). */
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

static const uint8_t h3[] = { 2, 'h', '3' };
static const uint8_t reset_key[32] = { 0x52, 0x45, 0x53, 0x45, 0x54, 0x20, 0x6b, 0x65, 0x79, 0x20, 0x66, 0x6f, 0x72, 0x20, 0x66, 0x75,
                                       0x7a, 0x7a, 0x69, 0x6e, 0x67, 0x20, 0x6f, 0x6e, 0x6c, 0x79, 0x2e, 0x2e, 0x2e, 0x2e, 0x2e, 0x21 };
static const uint8_t token_octets[16] = { 't', 'o', 'k', 'e', 'n', 's', ' ', 'f', 'o', 'r', ' ', 'f', 'u', 'z', 'z', '!' };

/* The time setup's connection starts at (microseconds: the QUIC clock), and the step between datagrams. */
enum { START = 1000000000, STEP = 1000, OUT_ROOM = 16384, RECORDED_MAX = 64, DATAGRAM_MAX = 1500, MIN_DATAGRAM = 1200,
       SENDS_MAX = 64 };

static httpasm_private_key key;
static httpasm_tls13_server_config tls_server;
static httpasm_tls13_client_config tls_client;
static httpasm_tls13_ticket_keys ticket_keys;
static uint8_t certificate[1024];
static httpasm_aes_gcm_key token_key __attribute__((aligned(16)));
static httpasm_quic_config server_config, client_config;
static uint64_t server_counter, client_counter;     /* each role's draws: reset for every connection */
static httpasm_quic_connection under_test __attribute__((aligned(16)));
static uint8_t *memory_room;                        /* the larger role's memory, its end against a guard page */
static size_t room_size;
static uint8_t *out;                                /* the sends' room, against a guard page */

/* The recording (setup's): every datagram in the order it was delivered, its sender, and when. */
struct datagram {
    int from_client;
    uint64_t time;
    size_t length;
    uint8_t octets[DATAGRAM_MAX];
};
static struct datagram recorded[RECORDED_MAX];
static size_t recorded_count;

/* The peer's side as each mode's sealed segments need it: its IDs, and its write secrets by level (captured while
 * the recording ran: a level's secrets are forgotten once its keys are discarded). */
struct peer {
    uint8_t scid[20];                               /* the peer's own ID (the packets' Source ID) */
    size_t scid_length;
    uint8_t secret[4][48];                          /* by level; Initial's from the client's first Destination ID */
    uint32_t suite[4];
    int have[4];
};
static struct peer of_client, of_server;            /* the client as a server's peer, the server as a client's */
static uint8_t original_dcid[20];
static size_t original_dcid_length;

/* draw: a role's random source, a counter's octets (the same at every tier, and in setup's recording).
 *   context  the role's counter; out, length  where the octets go. Returns 0. */
static int draw(void *context, uint8_t *octets, size_t length)
{
    uint64_t *counter = context;
    for (size_t i = 0; i < length; i++)
        octets[i] = (uint8_t)((++*counter * 0x9E3779B97F4A7C15ull) >> 56);
    return 0;
}

/* fuzz_clock: TLS's clock, a fixed instant (2027-01-01T00:00:00Z, ms).
 *   context  unused. */
static uint64_t fuzz_clock(void *context)
{
    (void)context;
    return 1798761600000ull;
}

/* guarded: size octets ending against an inaccessible page, another page before them (tls_quic.c's).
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

/* The path every datagram comes on (its remote address the address tokens bind). */
static const httpasm_quic_path server_path = { .local = { .family = 2, .port = 443, .address = { 192, 0, 2, 1 } },
                                               .remote = { .family = 2, .port = 50000, .address = { 198, 51, 100, 7 } } };
static const httpasm_quic_path client_path = { .local = { .family = 2, .port = 50000, .address = { 198, 51, 100, 7 } },
                                               .remote = { .family = 2, .port = 443, .address = { 192, 0, 2, 1 } } };

/* params: the tests' usual transport parameters (QuicSide.DefaultParams: an idle timeout, flow control, three
 * unidirectional streams; the four with defaults left absent). */
static httpasm_quic_params params(void)
{
    httpasm_quic_params p;
    memset(&p, 0, sizeof p);
    p.max_idle_timeout = 30000;
    p.initial_max_data = 1 << 20;
    p.initial_max_stream_data_bidi_local = 1 << 18;
    p.initial_max_stream_data_bidi_remote = 1 << 18;
    p.initial_max_stream_data_uni = 1 << 18;
    p.initial_max_streams_bidi = 100;
    p.initial_max_streams_uni = 3;
    p.present = (1ull << 0x01) | (1ull << 0x04) | (1ull << 0x05) | (1ull << 0x06) | (1ull << 0x07) | (1ull << 0x08) | (1ull << 0x09);
    return p;
}

/* split: a send's burst cut into its datagrams, each appended to the recording from that sender at that time.
 *   octets, burst  the send's; from_client  the sender; time  when. Aborts past the recording's room. */
static void split(const uint8_t *octets, const httpasm_quic_burst *burst, int from_client, uint64_t time)
{
    size_t at = 0;
    while (at < burst->length) {
        size_t n = burst->length - at < burst->size ? burst->length - at : burst->size;
        if (recorded_count == RECORDED_MAX || n > DATAGRAM_MAX)
            abort();
        struct datagram *d = &recorded[recorded_count++];
        d->from_client = from_client;
        d->time = time;
        d->length = n;
        memcpy(d->octets, octets + at, n);
        at += n;
    }
}

/* capture: the write secrets a connection's TLS holds now (the connection's first member is its TLS connection),
 * each level's kept the first time it appears.
 *   c  the connection; p  where they go. */
static void capture(const httpasm_quic_connection *c, struct peer *p)
{
    for (int level = 1; level <= 3; level++) {
        if (p->have[level])
            continue;
        int n = httpasm_tls13_quic_secret((const httpasm_tls13_connection *)c, level, 1, p->secret[level], &p->suite[level]);
        if (n > 0)
            p->have[level] = 1;
    }
}

/* drive: one connection of a role taking a datagram (accept when it is a server's first), then sending what it owes
 * (its datagrams recorded when asked, else dropped). Returns the receive's answer (accept's for the first). */
static int64_t drive(httpasm_quic_connection *c, uint8_t *memory, int server, int first, const uint8_t *octets, size_t n,
                     uint64_t time, int record)
{
    static uint8_t copy[DATAGRAM_MAX];
    static uint8_t burst_out[OUT_ROOM];
    httpasm_quic_event events[HTTPASM_QUIC_EVENTS_MIN];
    int64_t answer;
    memcpy(copy, octets, n);
    if (server && first)
        answer = httpasm_quic_accept(c, &server_config, memory, server_config.memory, copy, n, &server_path, time);
    else
        answer = httpasm_quic_receive(c, copy, n, server ? &server_path : &client_path, 0, time, events,
                                      HTTPASM_QUIC_EVENTS_MIN);
    for (int round = 0; round < SENDS_MAX; round++) {
        httpasm_quic_burst burst;
        int64_t sent = httpasm_quic_send(c, burst_out, sizeof burst_out, time, &burst);
        if (sent <= 0)
            break;
        if (record)
            split(burst_out, &burst, !server, time);
    }
    httpasm_quic_expire(c, time, events, HTTPASM_QUIC_EVENTS_MIN);   /* (as run's turn does: the same states) */
    return answer;
}

/* record_connection: a whole connection between our client and our server, every datagram recorded in the order it
 * was delivered (a queue: each delivery followed by the receiver's send, appended), and each side's IDs and write
 * secrets kept for the sealed segments. Aborts unless both end connected. */
static void record_connection(void)
{
    static httpasm_quic_connection client, server;
    uint8_t *client_memory = malloc(client_config.memory), *server_memory = malloc(server_config.memory);
    if (client_memory == NULL || server_memory == NULL)
        abort();
    client_counter = server_counter = 0;
    httpasm_tls13_client_options options = { .server_name = "fuzz", .server_name_length = 4 };
    if (httpasm_quic_connect(&client, &client_config, client_memory, client_config.memory, &client_path, &options, START) != 0)
        abort();
    static uint8_t burst_out[OUT_ROOM];
    for (int round = 0; round < SENDS_MAX; round++) {
        httpasm_quic_burst burst;
        if (httpasm_quic_send(&client, burst_out, sizeof burst_out, START, &burst) <= 0)
            break;
        split(burst_out, &burst, 1, START);
    }
    if (recorded_count == 0)
        abort();
    httpasm_quic_header_view first;
    if (httpasm_quic_header(recorded[0].octets, recorded[0].length, 8, &first) != 0)
        abort();
    original_dcid_length = first.dcid_length;
    memcpy(original_dcid, first.dcid, first.dcid_length);
    int server_started = 0;
    uint64_t time = START;
    for (size_t next = 0; next < recorded_count; next++) {
        time += STEP;
        struct datagram *d = &recorded[next];
        d->time = time;
        if (d->from_client) {
            server_counter = server_started ? server_counter : 0;
            int64_t a = drive(&server, server_memory, 1, !server_started, d->octets, d->length, time, 1);
            if (!server_started && a != 0)
                abort();
            server_started = 1;
            capture(&server, &of_server);
        } else {
            drive(&client, client_memory, 0, 0, d->octets, d->length, time, 1);
            capture(&client, &of_client);
        }
    }
    if (httpasm_quic_state(&client) != HTTPASM_QUIC_STATE_CONNECTED || httpasm_quic_state(&server) != HTTPASM_QUIC_STATE_CONNECTED)
        abort();
    const uint8_t *id;
    of_client.scid_length = httpasm_quic_scid(&client, &id);
    memcpy(of_client.scid, id, of_client.scid_length);
    of_server.scid_length = httpasm_quic_scid(&server, &id);
    memcpy(of_server.scid, id, of_server.scid_length);
    uint8_t client_initial[32], server_initial[32];
    if (httpasm_quic_initial_secrets(HTTPASM_QUIC_V1, original_dcid, original_dcid_length, client_initial, server_initial) != 0)
        abort();
    memcpy(of_client.secret[0], client_initial, 32);
    memcpy(of_server.secret[0], server_initial, 32);
    of_client.suite[0] = of_server.suite[0] = HTTPASM_TLS_AES_128_GCM_SHA256;
    of_client.have[0] = of_server.have[0] = 1;
    httpasm_quic_wipe(&client);
    httpasm_quic_wipe(&server);
    free(client_memory);
    free(server_memory);
}

/* The modes: the role under test, and how many of the peer's recorded datagrams the prefix delivers (SIZE_MAX:
 * every one). */
struct mode {
    int server;
    size_t prefix;
};
static struct mode modes[6];

/* peer_datagrams: the recorded datagrams the role under test takes, in order: their indexes into recorded.
 *   server  the role; list  where the indexes go. Returns how many. */
static size_t peer_datagrams(int server, size_t *list)
{
    size_t n = 0;
    for (size_t i = 0; i < recorded_count; i++)
        if (recorded[i].from_client == server)
            list[n++] = i;
    return n;
}

/* write_seeds: each mode's recorded continuation as raw segments (and as 0xC0's) into a directory. */
static void write_seeds(const char *dir)
{
    if (mkdir(dir, 0755) != 0 && errno != EEXIST)
        abort();
    static uint8_t seed[RECORDED_MAX * (DATAGRAM_MAX + 3) + 1];
    for (int m = 0; m < 6; m++) {
        size_t list[RECORDED_MAX];
        size_t count = peer_datagrams(modes[m].server, list);
        for (int form = 0; form < 2; form++) {
            size_t n = 0;
            seed[n++] = (uint8_t)m;
            for (size_t i = modes[m].prefix; i < count; i++) {
                const struct datagram *d = &recorded[list[i]];
                if (form == 1) {
                    seed[n++] = 0xC0;
                    continue;
                }
                seed[n++] = 0x00;
                seed[n++] = (uint8_t)(d->length >> 8);
                seed[n++] = (uint8_t)d->length;
                memcpy(seed + n, d->octets, d->length);
                n += d->length;
            }
            char path[512];
            snprintf(path, sizeof path, "%s/mode%d-%s.bin", dir, m, form == 0 ? "raw" : "recorded");
            FILE *f = fopen(path, "wb");
            if (f == NULL || fwrite(seed, 1, n, f) != n || fclose(f) != 0)
                abort();
        }
    }
}

/* setup: the keys, the configurations, the recording and the modes, once. Aborts on any refusal. */
static void setup(void)
{
    if (httpasm_private_key_load(&key, key_der, sizeof key_der) != HTTPASM_KEY_ED25519)
        abort();
    static const uint8_t name[16] = { 'q', 'u', 'i', 'c', ' ', 'c', 'o', 'n', 'n', 0, 0, 0, 0, 0, 0, 1 };
    static const uint8_t secret[32] = { 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00,
                                        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10 };
    if (httpasm_tls13_ticket_keys_add(&ticket_keys, name, secret) != 0)
        abort();
    const uint8_t *chain[1] = { cert_der };
    size_t lengths[1] = { sizeof cert_der };
    tls_server.key = &key;
    tls_server.random = draw;
    tls_server.random_context = &server_counter;
    tls_server.time = fuzz_clock;
    tls_server.flags = HTTPASM_TLS_QUIC;
    tls_server.alpn = h3;
    tls_server.alpn_length = sizeof h3;
    tls_server.ticket_keys = &ticket_keys;
    if (httpasm_tls13_server_config_init(&tls_server, chain, lengths, 1, certificate, sizeof certificate) != 0)
        abort();
    tls_client.random = draw;
    tls_client.random_context = &client_counter;
    tls_client.time = fuzz_clock;
    tls_client.flags = HTTPASM_TLS_QUIC | HTTPASM_TLS_CLIENT_EXACT_CLOCK;
    tls_client.alpn = h3;
    tls_client.alpn_length = sizeof h3;
    if (httpasm_tls13_client_config_init(&tls_client, NULL, NULL, 0, NULL, 0) != 0)
        abort();
    if (httpasm_aes_gcm_init(&token_key, token_octets, sizeof token_octets) != 0)
        abort();
    server_config.flags = HTTPASM_QUIC_CF_SERVER | HTTPASM_QUIC_CF_GREASE_BIT;
    server_config.tls_server = &tls_server;
    server_config.params = params();
    server_config.versions[0] = HTTPASM_QUIC_V1;
    server_config.versions[1] = HTTPASM_QUIC_V2;
    server_config.random = draw;
    server_config.random_context = &server_counter;
    server_config.reset_key = reset_key;
    server_config.token_key = &token_key;
    if (httpasm_quic_config_init(&server_config) != 0)
        abort();
    client_config.tls_client = &tls_client;
    client_config.params = params();
    client_config.versions[0] = HTTPASM_QUIC_V1;
    client_config.versions[1] = HTTPASM_QUIC_V2;
    client_config.version = HTTPASM_QUIC_V1;
    client_config.random = draw;
    client_config.random_context = &client_counter;
    if (httpasm_quic_config_init(&client_config) != 0)
        abort();
    room_size = server_config.memory > client_config.memory ? server_config.memory : client_config.memory;
    memory_room = guarded(room_size);
    out = guarded(OUT_ROOM);
    record_connection();
    /* the prefixes: by the peer's datagrams delivered - none, the first flight (up to the receiver's first answer),
     * all */
    size_t list[RECORDED_MAX];
    size_t from_client = peer_datagrams(1, list), from_server = peer_datagrams(0, list);
    size_t client_first = 0, server_first = 0;
    for (size_t i = 0; i < recorded_count && recorded[i].from_client; i++)
        client_first++;                             /* the client's datagrams before the server's first */
    for (size_t i = 0, seen_server = 0; i < recorded_count; i++) {
        if (!recorded[i].from_client)
            seen_server = 1;
        else if (seen_server)
            break;
        if (!recorded[i].from_client)
            server_first++;                         /* the server's datagrams before the client's second flight */
    }
    if (client_first == 0 || server_first == 0)
        abort();
    modes[0] = (struct mode){ 1, 0 };
    modes[1] = (struct mode){ 1, client_first };
    modes[2] = (struct mode){ 1, from_client };
    modes[3] = (struct mode){ 0, 0 };
    modes[4] = (struct mode){ 0, server_first };
    modes[5] = (struct mode){ 0, from_server };
    const char *seeds = getenv("HTTPASM_FUZZ_SEEDS");
    if (seeds != NULL)
        write_seeds(seeds);
}

/* One run's observations, hashed (FNV-1a) for the tiers' comparison. */
static uint64_t mix(uint64_t h, const void *p, size_t n)
{
    const uint8_t *b = p;
    for (size_t i = 0; i < n; i++)
        h = (h ^ b[i]) * 0x100000001b3ull;
    return h;
}

/* The connection under test's life as the checks follow it. */
struct life {
    int state;                                      /* the last state seen */
    int connected, closed;                          /* the events seen */
    int started;                                    /* a server's accept took its first datagram */
    uint64_t hash;
};

/* observe: one call's events and the state after it, checked and hashed.
 *   l  the life; server  the role; answer  the call's; events  its events. */
static void observe(struct life *l, int server, int64_t answer, const httpasm_quic_event *events)
{
    int state = httpasm_quic_state(&under_test);
    FUZZ_CHECK(state >= HTTPASM_QUIC_STATE_HANDSHAKE && state <= HTTPASM_QUIC_STATE_CLOSED, "state %d", state);
    FUZZ_CHECK(state >= l->state, "the state went back from %d to %d", l->state, state);
    FUZZ_CHECK(answer >= -1 && answer <= HTTPASM_QUIC_EVENTS_MIN, "an answer of %lld", (long long)answer);
    for (int64_t i = 0; i < answer; i++) {
        uint32_t kind = events[i].kind;
        FUZZ_CHECK(kind >= HTTPASM_QUIC_EVENT_CONNECTED && kind <= HTTPASM_QUIC_EVENT_SESSION, "event kind %u", kind);
        FUZZ_CHECK(!server || kind == HTTPASM_QUIC_EVENT_CONNECTED || kind == HTTPASM_QUIC_EVENT_CLOSED,
                   "a server's event of kind %u", kind);
        if (kind == HTTPASM_QUIC_EVENT_CONNECTED) {
            FUZZ_CHECK(!l->connected, "CONNECTED twice");
            l->connected = 1;
        }
        if (kind == HTTPASM_QUIC_EVENT_CLOSED) {
            FUZZ_CHECK(!l->closed, "CLOSED twice");
            l->closed = 1;
        }
        l->hash = mix(l->hash, &events[i].kind, 4);
        l->hash = mix(l->hash, &events[i].flags, 4);
        l->hash = mix(l->hash, &events[i].a, 8);
        l->hash = mix(l->hash, &events[i].b, 8);
        if (events[i].data != NULL)
            l->hash = mix(l->hash, events[i].data, events[i].length);
    }
    l->hash = mix(l->hash, &answer, 8);
    l->hash = mix(l->hash, &state, 4);
    l->state = state;
}

/* turn: the connection under test sends what it owes and runs its timers, both checked and hashed.
 *   l  the life; server  the role; time  now. */
static void turn(struct life *l, int server, uint64_t time)
{
    for (int round = 0; round < SENDS_MAX; round++) {
        httpasm_quic_burst burst;
        int closed = httpasm_quic_state(&under_test) == HTTPASM_QUIC_STATE_CLOSED;
        int64_t sent = httpasm_quic_send(&under_test, out, OUT_ROOM, time, &burst);
        FUZZ_CHECK(closed ? sent == -1 : sent >= 0, "send answered %lld (closed: %d)", (long long)sent, closed);
        l->hash = mix(l->hash, &sent, 8);
        if (sent <= 0)
            break;
        FUZZ_CHECK(sent <= OUT_ROOM && burst.length == (uint64_t)sent && burst.size > 0 && burst.size <= MIN_DATAGRAM
                   && burst.count > 0 && (burst.count - 1) * burst.size < burst.length && burst.length <= burst.count * burst.size,
                   "a burst of %llu datagrams of %llu octets, %llu in all, for %lld", (unsigned long long)burst.count,
                   (unsigned long long)burst.size, (unsigned long long)burst.length, (long long)sent);
        l->hash = mix(l->hash, out, (size_t)sent);
    }
    httpasm_quic_event events[HTTPASM_QUIC_EVENTS_MIN];
    int closed = httpasm_quic_state(&under_test) == HTTPASM_QUIC_STATE_CLOSED;
    int64_t answer = httpasm_quic_expire(&under_test, time, events, HTTPASM_QUIC_EVENTS_MIN);
    FUZZ_CHECK(closed == (answer == -1), "expire answered %lld (closed: %d)", (long long)answer, closed);
    observe(l, server, answer, events);
}

/* deliver: one datagram to the connection under test (accept for a server's first), checked, then its turn.
 *   l  the life; server  the role; octets, n  the datagram; time  now. Returns 0, or -1 when a server's accept refused
 *   it (no connection: the input ends). */
static int deliver(struct life *l, int server, const uint8_t *octets, size_t n, uint64_t time)
{
    uint8_t *placed = fuzz_place(octets, n);
    httpasm_quic_event events[HTTPASM_QUIC_EVENTS_MIN];
    if (server && !l->started) {
        server_counter = 0;
        int answer = httpasm_quic_accept(&under_test, &server_config, memory_room + room_size - server_config.memory,
                                         server_config.memory, placed, n, &server_path, time);
        FUZZ_CHECK(answer >= -2 && answer <= 0, "accept answered %d", answer);
        l->hash = mix(l->hash, &answer, 4);
        if (answer == -1)
            return -1;
        l->started = 1;
        observe(l, server, 0, events);
    } else {
        int closed = httpasm_quic_state(&under_test) == HTTPASM_QUIC_STATE_CLOSED;
        int64_t answer = httpasm_quic_receive(&under_test, placed, n, server ? &server_path : &client_path, 0, time, events,
                                              HTTPASM_QUIC_EVENTS_MIN);
        FUZZ_CHECK(closed == (answer == -1), "receive answered %lld (closed: %d)", (long long)answer, closed);
        observe(l, server, answer, events);
    }
    turn(l, server, time);
    return 0;
}

/* seal: a packet of a level from the peer, its frames sealed under the peer's write key for the level, at
 * datagram[at]: a long header (Initial, Handshake) from the peer's ID, or a short one (1-RTT), to dcid; the number in two
 * octets; an Initial that a server takes first in its datagram padded with PADDING to fill 1,200 octets. Returns its
 * octets, or 0 when the peer has no key for the level or it does not fit (the segment then gives nothing).
 *   p  the peer; to_server  the role under test is the server; level, pn, frames, n  the packet's; dcid, dcid_length
 *   its Destination ID; datagram, at, room  where it goes. */
static size_t seal(const struct peer *p, int to_server, int level, uint16_t pn, const uint8_t *frames, size_t n,
                   const uint8_t *dcid, size_t dcid_length, uint8_t *datagram, size_t at, size_t room)
{
    if (!p->have[level])
        return 0;
    static httpasm_quic_key k __attribute__((aligned(16)));
    if (httpasm_quic_key_init(&k, HTTPASM_QUIC_V1, (int)p->suite[level], p->secret[level]) != 0)
        return 0;
    size_t header = level == 3 ? 1 + dcid_length + 2
                               : 1 + 4 + 1 + dcid_length + 1 + p->scid_length + (level == 0 ? 1 : 0) + 2 + 2;
    size_t payload = n < 2 ? 2 : n;                 /* the sample's octets: 4 with the number's 2 */
    if (level == 0 && to_server && at == 0 && header + payload + 16 < MIN_DATAGRAM)
        payload = MIN_DATAGRAM - header - 16;       /* PADDING after the frames */
    if (at + header + payload + 16 > room || payload + 2 + 16 > 0x3FFF)
        return 0;
    uint8_t *h = datagram + at;
    size_t i = 0;
    if (level == 3) {
        h[i++] = 0x41;                              /* a short header, a 2-octet number */
        memcpy(h + i, dcid, dcid_length);
        i += dcid_length;
    } else {
        h[i++] = (uint8_t)(level == 0 ? 0xC1 : 0xE1);   /* Initial or Handshake (version 1's types), 2-octet number */
        h[i++] = 0;
        h[i++] = 0;
        h[i++] = 0;
        h[i++] = 1;
        h[i++] = (uint8_t)dcid_length;
        memcpy(h + i, dcid, dcid_length);
        i += dcid_length;
        h[i++] = (uint8_t)p->scid_length;
        memcpy(h + i, p->scid, p->scid_length);
        i += p->scid_length;
        if (level == 0)
            h[i++] = 0;                             /* no token */
        size_t length = 2 + payload + 16;
        h[i++] = (uint8_t)(0x40 | (length >> 8));
        h[i++] = (uint8_t)length;
    }
    h[i++] = (uint8_t)(pn >> 8);
    h[i++] = (uint8_t)pn;
    memcpy(h + i, frames, n);
    memset(h + i + n, 0, payload - n);
    int64_t sealed = httpasm_quic_seal(&k, h, header, payload, pn);
    return sealed > 0 ? (size_t)sealed : 0;
}

/* run: one input at the current tier. Returns its observations' hash. */
static uint64_t run(const uint8_t *data, size_t size)
{
    const struct mode *m = &modes[data[0] % 6];
    const struct peer *p = m->server ? &of_client : &of_server;
    struct life l = { .state = HTTPASM_QUIC_STATE_HANDSHAKE, .hash = 0xcbf29ce484222325ull };
    size_t list[RECORDED_MAX];
    size_t count = peer_datagrams(m->server, list);
    uint64_t time = START;
    /* the prefix: the role's own start, then the peer's recorded datagrams as setup delivered them */
    memset(&under_test, 0, sizeof under_test);
    if (!m->server) {
        client_counter = 0;
        httpasm_tls13_client_options options = { .server_name = "fuzz", .server_name_length = 4 };
        if (httpasm_quic_connect(&under_test, &client_config, memory_room + room_size - client_config.memory, client_config.memory,
                                 &client_path, &options, START) != 0)
            abort();
        l.started = 1;
        for (int round = 0; round < SENDS_MAX; round++) {   /* the first flight, as setup's recording sent it */
            httpasm_quic_burst burst;
            if (httpasm_quic_send(&under_test, out, OUT_ROOM, START, &burst) <= 0)
                break;
        }
    }
    size_t next = 0;
    for (; next < m->prefix && next < count; next++) {
        const struct datagram *d = &recorded[list[next]];
        time = d->time;
        if (deliver(&l, m->server, d->octets, d->length, time) != 0)
            abort();                                /* the recording's own first datagram refused */
    }
    /* the segments */
    static uint8_t datagram[FUZZ_MAX + 2048];
    size_t at = 1;
    while (at < size) {
        uint8_t h = data[at++];
        size_t n = 0;
        time += STEP;
        if (h >= 0xC0) {
            if (next >= count)
                continue;
            const struct datagram *d = &recorded[list[next++]];
            memcpy(datagram, d->octets, d->length);
            n = d->length;
        } else if (h >= 0x80) {
            /* one sealed packet, and with h & 4 the next sealed segment's packet coalesced after it */
            int more = 1;
            while (more && at + 4 <= size) {
                int level = (h & 3) == 1 ? 3 : h & 3;
                uint16_t pn = (uint16_t)(data[at] << 8 | data[at + 1]);
                size_t length = (size_t)(data[at + 2] << 8 | data[at + 3]);
                at += 4;
                if (length > size - at)
                    length = size - at;
                const uint8_t *dcid = original_dcid;   /* a server not started yet: the client's first ID */
                size_t dcid_length = original_dcid_length;
                if (l.started)
                    dcid_length = httpasm_quic_scid(&under_test, &dcid);
                n += seal(p, m->server, level, pn, data + at, length, dcid, dcid_length, datagram, n, sizeof datagram);
                at += length;
                more = (h & 4) && at < size && data[at] >= 0x80 && data[at] < 0xC0;
                if (more)
                    h = data[at++];
            }
        } else {
            if (at + 2 > size)
                break;
            n = (size_t)(data[at] << 8 | data[at + 1]);
            at += 2;
            if (n > size - at)
                n = size - at;
            memcpy(datagram, data + at, n);
            at += n;
        }
        if (n == 0)
            continue;
        if (deliver(&l, m->server, datagram, n, time) != 0)
            break;
    }
    if (l.started)
        httpasm_quic_wipe(&under_test);
    return l.hash;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static int ready;
    if (!ready) {
        setup();
        ready = 1;
    }
    if (size == 0 || size > FUZZ_MAX)
        return 0;
    uint64_t first = 0;
    for (size_t t = 0; t < FUZZ_TIERS; t++) {
        httpasm_cpu_limit(fuzz_caps[t]);
        uint64_t h = run(data, size);
        if (t == 0)
            first = h;
        FUZZ_CHECK(h == first, "tier %zu observed otherwise than tier 0", t);
    }
    return 0;
}
