/*
 * tls_client.c - fuzzes TLS 1.3's client engine (tls/client.asm, tls/engine.asm, tls/kex.asm,
 * tls/sign.asm; M2 step 4d): a client connection fed the octets a hostile server (or anyone on the
 * path) sends before the client has authenticated anything - its ServerHellos, HelloRetryRequests,
 * change_cipher_specs, alerts and whatever follows, in records cut where the input says: the
 * surface a client exposes to every server it is pointed at.
 *
 * The input is the server's octet stream; the fuzz hash (fuzz.h) picks where TCP cuts it, so the
 * engine sees records whole, cut, and several at once, and its lowest bit picks the client's
 * configuration: x25519, secp256r1 and x448 with one share (x25519's), or the library's default
 * (13 groups, X25519MLKEM768's and x25519's shares) offering post_handshake_auth. The random
 * source is a counter (the same octets at every tier, so outputs compare; the seeds' session ids
 * echo its draws 33..64). 4e: both configurations have a clock, and the hash's next two bits may
 * make the client offer a session (built here: its PSK, a ticket, 0-RTT allowed) - 1 plainly, 2
 * with 0-RTT and five octets of early data sent at once - so a hostile ServerHello's
 * pre_shared_key, a retry dropping the PSK and a rejected or forged early_data meet the checks
 * of a resuming client. 4f5: configuration [0] keeps the ECH span, and the hash's top bits make
 * a client that offers no session offer ECH (to a fuzz config: the hostile server's answers then
 * settle it - its ServerHello's or retry's confirmation, retry configs in EncryptedExtensions) or
 * send GREASE (6.2: a retry's and EncryptedExtensions' extension read and ignored). (M3 step 9c)
 * A ServerHello without supported_versions takes a client offering TLS 1.2 down tls/client12.asm's
 * path: the seeds' tls12-* flights (Tls12ClientTests.WritesTheFuzzersSeeds) are signed over the
 * counter's client random - the same for both configurations: its draws 1..32 - so the fuzzer
 * starts past the ServerKeyExchange's signature, at the client's own flight (ClientKeyExchange,
 * a CertificateVerify when asked, ChangeCipherSpec, Finished) and what may follow it; the
 * server's Finished stays out of its reach (it needs the master secret). For every
 * input, at every CPU tier, it requires:
 *   - the ClientHello queued by init, the same at every tier;
 *   - each call's answer one receive may give: the octets of one record (no more than given), 0
 *     only when no record is whole and with no event, -1 with EVENT_FAILED; the events only those
 *     a server that cannot key may cause (NONE, CLOSED: CONNECTED and DATA need the server's
 *     Finished under keys the input cannot know);
 *   - after a failure, every call answering -1 again with the same alert, and nothing more out;
 *   - the output a sequence of whole records of the types a client sends (handshake, alert,
 *     change_cipher_spec, application_data), each within TLS 1.3's lengths, a plaintext alert two
 *     octets with level fatal, a change_cipher_spec the one octet 1;
 *   - the same answers, events and output octets at every tier;
 *   - no read past the input (it sits against an inaccessible page, copied afresh at each tier:
 *     the engine opens records in place) and no write past the connection's memory (its spans -
 *     reassembly, peer chain, output - end against an inaccessible page and start after another).
 */
#include "fuzz.h"

static httpasm_tls13_client_config configs[2];      /* [0] three groups, one share, protocols (4f); [1] the defaults */
static uint8_t session[HTTPASM_TLS_SESSION_HEADER + 32];  /* 4e: a session to offer (the header, a 32-octet ticket) */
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
    return map + (pages + 1) * FUZZ_PAGE - size;
}

/* fuzz_clock: the configurations' clock (4e), a fixed instant: every tier judges the same ages.
 *   context  unused. Returns 2027-01-01T00:00:00Z in milliseconds. */
static uint64_t fuzz_clock(void *context)
{
    (void)context;
    return 1798761600000ull;
}

/* put32, put64: a value's octets in native order (the session's header: only this library reads it).
 *   p  the place; v  the value. */
static void put32(uint8_t *p, uint32_t v) { memcpy(p, &v, 4); }
static void put64(uint8_t *p, uint64_t v) { memcpy(p, &v, 8); }

/* make_session: a session as httpasm_tls13_session_save writes one (tls/client.asm's layout:
 * version 3, 0-RTT allowed, AES-128-GCM-SHA256, a lifetime of 7,200 s, ticket_age_add, 1,024
 * octets of early data, received a second before the clock, a 32-octet PSK and no record limit,
 * a leaf hash, the server authenticated a second before the clock, 4f's server name and protocol
 * hashes zero (none: the fuzzed client names no server and offers no protocol), M3 6f's
 * reference-identity hash zero and no HTTPASM_TLS_TICKET_VERIFIED (these configs hold no trust
 * store, so the client never asks for one), then the ticket): a hostile server cannot open its
 * ticket, so only the client's checks of the answer matter, which need no real one. A version or
 * offset the library moved makes init refuse every input ("init" fails at once), which is how
 * 6f's move was caught: the header size below pins the layout at build time too. */
_Static_assert(HTTPASM_TLS_SESSION_HEADER == 218, "tls/client.asm's session layout moved: rewrite make_session");
static void make_session(void)
{
    session[0] = 3;                                 /* HTTPASM_TLS_SESSION_VERSION (httpasm_abi.inc) */
    session[1] = HTTPASM_TLS_TICKET_EARLY_DATA;
    session[2] = 0x01, session[3] = 0x13;           /* 0x1301, native order */
    put32(session + 4, 7200);
    put32(session + 8, 0x01020304);
    put32(session + 12, 1024);
    put64(session + 16, fuzz_clock(NULL) - 1000);
    session[24] = 32;
    for (int i = 0; i < 48; i++)
        session[32 + i] = i < 32 ? (uint8_t)(0x40 + i) : 0;
    for (int i = 0; i < 32; i++)
        session[80 + i] = (uint8_t)(0xC0 ^ i);
    put64(session + 112, fuzz_clock(NULL) - 1000);
    memset(session + 120, 0, 96);                   /* no server name, no protocol (4f), no identity (6f) */
    session[216] = 32, session[217] = 0;            /* the ticket's length, native order */
    for (int i = 0; i < 32; i++)
        session[HTTPASM_TLS_SESSION_HEADER + i] = (uint8_t)(0x70 + i);
}

/* setup: the two configurations and their memories, and the session, once. Aborts on any refusal
 * (the fuzzer would test nothing). */
static void setup(void)
{
    static const uint16_t few[3] = { HTTPASM_TLS_GROUP_X25519, HTTPASM_TLS_GROUP_SECP256R1, HTTPASM_TLS_GROUP_X448 };
    for (int i = 0; i < 2; i++) {
        configs[i].random = draw;
        if (i == 0) {
            memcpy(configs[i].groups, few, sizeof few);
            configs[i].group_count = 3;
            configs[i].share_count = 1;
            static const uint8_t protocols[] = { 2, 'h', '2', 8, 'h', 't', 't', 'p', '/', '1', '.', '1' };
            configs[i].alpn = protocols;                /* (4f: a server's ALPN judged against them) */
            configs[i].alpn_length = sizeof protocols;
            configs[i].flags = HTTPASM_TLS_CLIENT_ECH;  /* (4f5: its connections may offer ECH) */
        } else {
            /* (4f3: offering delegated_credential too - the hello's offer and its size; a
               server's credential sits under keys no input can make; 4g: compress_certificate
               likewise - a CompressedCertificate is certcomp.c's to fuzz, sealed by the library) */
            configs[i].flags = HTTPASM_TLS_CLIENT_POST_AUTH | HTTPASM_TLS_CLIENT_DELEGATED_CREDENTIALS;
            configs[i].compression = HTTPASM_TLS_COMPRESS_ALL;
        }
        configs[i].time = fuzz_clock;
        if (httpasm_tls13_client_config_init(&configs[i], NULL, NULL, 0, NULL, 0) != 0)
            abort();
        memories[i] = guarded(configs[i].memory);
    }
    make_session();
    make_ech();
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

/* check_records: the output a sequence of whole records a client may send: the initial
 * ClientHello first, in records of legacy_record_version 0x0301 (RFC 9846 5.1's SHOULD), and
 * every record after it 0x0303 (a second hello's too: 5.1's MUST; M3 step 9c: a TLS 1.2 flight's
 * too, RFC 5246 6.2.1's negotiated version). An alert is plaintext - two octets, level fatal - or,
 * after a change_cipher_spec of ours, TLS 1.2's sealed one (its type outside the AEAD: 18 octets
 * under ChaCha20-Poly1305, 26 under AES-GCM's explicit nonce); TLS 1.3 seals its alerts as
 * application_data, so a type-21 record of those lengths is TLS 1.2's alone.
 *   o, n  the output. */
static void check_records(const uint8_t *o, size_t n)
{
    size_t at = 0;
    size_t hello_left = 0;                      /* the initial hello's octets its next records carry */
    int first = 1;
    int changed = 0;                            /* a change_cipher_spec of ours went (TLS 1.2's keys on after it) */
    while (at < n) {
        FUZZ_CHECK(n - at >= 5, "a record header cut at %zu", at);
        unsigned type = o[at], length = (unsigned)o[at + 3] << 8 | o[at + 4];
        unsigned version = (unsigned)o[at + 1] << 8 | o[at + 2];
        FUZZ_CHECK(type >= 20 && type <= 23, "a record of type %u", type);
        if (first) {
            /* the message's header, in the first record, says how long the hello is */
            FUZZ_CHECK(type == 22 && length >= 4 && n - at >= 9 && o[at + 5] == 1, "the first record is no ClientHello's");
            hello_left = 4 + ((size_t)o[at + 6] << 16 | (size_t)o[at + 7] << 8 | o[at + 8]);
            first = 0;
        }
        if (hello_left > 0) {
            FUZZ_CHECK(type == 22 && version == 0x0301, "an initial ClientHello record of type %u, version %04x", type, version);
            hello_left -= length < hello_left ? length : hello_left;
        } else {
            FUZZ_CHECK(version == 0x0303, "legacy_record_version %04x", version);
        }
        FUZZ_CHECK(length <= (type == 23 ? 16384u + 256 : 16384u) && length > 0, "a record of %u octets", length);
        FUZZ_CHECK(n - at - 5 >= length, "a record cut");
        if (type == 21)
            FUZZ_CHECK((length == 2 && o[at + 5] == 2) || (changed && (length == 18 || length == 26)),
                       "an alert of %u octets, level %u", length, o[at + 5]);
        if (type == 20) {
            FUZZ_CHECK(length == 1 && o[at + 5] == 1, "a change_cipher_spec");
            changed = 1;
        }
        at += 5 + length;
    }
}

/* LLVMFuzzerTestOneInput: the server's octets, at every tier (the file's header).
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
    const httpasm_tls13_client_config *config = &configs[hash & 1];
    uint8_t *memory = memories[hash & 1];
    unsigned mode = (unsigned)(hash >> 1) & 3;              /* 1: a session; 2: with 0-RTT; else none */
    int named = (int)(hash >> 63);                          /* 4f: a server_name offered (the top bit: the cuts use the low ones) */
    unsigned ech = (hash & 1) == 0 && mode == 0 ? (unsigned)(hash >> 61) & 3 : 0;   /* (4f5) 1: ECH; 2: GREASE */
    size_t cuts[16];
    size_t k = fuzz_cuts(hash >> 3, n, cuts, 16);
    for (size_t t = 0; t < FUZZ_TIERS; t++) {
        httpasm_cpu_limit(fuzz_caps[t]);
        counter = 0;
        calls[t] = 0;
        output_n[t] = 0;
        httpasm_tls13_client_options options = {
            .session = mode == 1 || mode == 2 ? session : NULL,
            .session_length = mode == 1 || mode == 2 ? sizeof session : 0,
            .flags = mode == 2 ? HTTPASM_TLS_RESUME_EARLY_DATA : 0,
        };
        if (named && mode == 0) {                       /* (4f: a session is bound to no name) */
            options.server_name = "fuzz.example";
            options.server_name_length = 12;
        }
        if (ech == 1) {
            options.ech_configs = ech_list;
            options.ech_configs_length = 2 + ech_config_n;
        } else if (ech == 2) {
            options.flags |= HTTPASM_TLS_GREASE_ECH;
        }
        FUZZ_CHECK(httpasm_tls13_client_init(&connection, config, memory, config->memory, &options) == 0, "init");
        if (mode == 2)
            FUZZ_CHECK(httpasm_tls13_send(&connection, (const uint8_t *)"early", 5) == 5, "the early data");
        take(t);                                            /* the ClientHello (and its 0-RTT) */
        uint8_t *in = fuzz_place(data, n);
        size_t at = 0;
        int failed = 0;
        uint32_t alert = 0;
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
