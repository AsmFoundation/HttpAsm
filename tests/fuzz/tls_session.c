/*
 * tls_session.c - fuzzes what a TLS 1.3 client and server take from their callers' storage and
 * from DNS (M2 step 6f): a client's saved session (httpasm_tls13_client_init's options.session -
 * what httpasm_tls13_session_save wrote, kept wherever the caller keeps sessions: a file, a
 * cache, another process), an ECHConfigList (options.ech_configs: from DNS, RFC 9848, which
 * anyone on an unauthenticated path may write), and on the server the state a ticket stands for
 * (what the engine's own sealed ticket opens to, or what the caller's ticket store hands back:
 * every field the engine judges a PSK by). None of these crosses the network as tls_server.c's
 * and tls_client.c's inputs do, and none of them was fuzzed before.
 *
 * Setup (once): the Ed25519 fuzz key and certificate of tls_server.c; two servers that issue one
 * ticket each - one sealing its tickets under a fixed ticket key, one with a ticket store of the
 * harness's (each state it is given kept, an 8-octet identity handed out) - and a client with a
 * fixed clock, x25519, the library's three suites; a full handshake against each server gives a
 * valid session (and, for the sealed one, the state its ticket opens to: the harness opens it as
 * tls/ticket.asm does, HMAC-SHA256 of "httpasm ticket" and the salt keying ChaCha20-Poly1305, and
 * checks that sealing it again gives the ticket back). Two ECHConfigs made by the library
 * (X25519, then P-256) form the valid ECHConfigList.
 *
 * (M3 step 9) A third server, the sealed one held to TLS 1.2 (HTTPASM_TLS_TLS12_ONLY, the same
 * ticket keys), gives a valid TLS 1.2 session too: mode 0's second set of valid octets.
 *
 * The input: the fuzz hash's low two bits pick the mode, its next bit whether the input stands
 * whole or is written over the valid octets from an offset the hash picks (cut to their length;
 * mode 0's octets the TLS 1.3 session, or the TLS 1.2 one when the hash's bit 5 is set):
 *   0, a session: client_init with the input as options.session (the hash's next bits: a
 *     server_name, "fuzz.example", or none; HTTPASM_TLS_RESUME_EARLY_DATA or not). A model
 *     written apart from the assembly (tls/client.asm's .session_check and the name match, from
 *     its header's rules: the layout session_save writes, a ticket of 1 to 4,096 octets filling
 *     the rest, version 3 (6f's), a suite of 9.1 with its hash's PSK length and a configured suite of
 *     that hash, its age within its lifetime and seven days by the clock, the full handshake
 *     behind it within seven days, got under the very server_name) says whether it is taken:
 *     init must answer 0 exactly then and -2 otherwise, writing nothing at all when it refuses
 *     (the connection and its memory keep the pattern they held). A taken session's hello is
 *     read back: one pre_shared_key, last, its one identity the session's ticket exactly, its
 *     obfuscated_ticket_age the session's age by the clock less 1 ms (0 at least: the client
 *     never offers more than the true age) plus its ticket_age_add (mod 2^32),
 *     its binder the one RFC 9846 4.3.11.2 makes from the session's PSK under its suite's hash
 *     over the hello cut after the identities (httpasm_tls13_binder, computed here); early_data
 *     offered, and change_cipher_spec after the hello, exactly when the flag was given and the
 *     session allows 0-RTT (its flag, an allowance, no protocol: this client offers none); its
 *     session_ticket empty. (M3 step 9) A TLS 1.2 session - HTTPASM_TLS_TICKET_TLS12 in its flags -
 *     is held to TLS 1.2's rules instead (a 48-octet master secret, one of the six TLS 1.2 suites
 *     whose twin the client offers, TLS 1.2 still offered; the same clock and name), and a taken
 *     one's hello carries its ticket in session_ticket exactly (RFC 5077 3.4), no pre_shared_key
 *     (RFC 9846 E.1), no early_data and no change_cipher_spec (TLS 1.2 has no 0-RTT);
 *   1, an ECHConfigList: client_init on an ECH configuration with the input as
 *     options.ech_configs (the next bit: HTTPASM_TLS_GREASE_ECH or not). A model of RFC 9849 4's
 *     syntax and tls/ech.asm's reading rules says whether the list reads: -3 exactly when it does
 *     not, writing nothing; one that reads gives 0, or -1 when its first config the client may use
 *     has a key HPKE refuses (nothing queued then). The model finds that first config (version
 *     0xfe0d, a KEM of HPKE's with a key of its Npk, a suite whose KDF and AEAD HPKE has, a
 *     public_name of 6.1.7's syntax, no mandatory extension, within the client's room); the outer
 *     hello must then carry encrypted_client_hello of type outer with that config's id, its first
 *     usable suite and an enc of the KEM's Npk, and a server_name of the config's public_name;
 *     with no usable config, a GREASE one (6.1: HKDF-SHA256, an X25519-sized enc);
 *   2, a sealed ticket: the server's state (192 octets) as the input makes it, sealed into a
 *     ticket under the server's own ticket key (the valid ticket's name and salt), offered by the
 *     client in the valid session's place; 3, a store's state: the store's take hands the input's
 *     state back for the valid session's identity. A model of tls/server.asm's .psk rules says
 *     whether the state is one to resume (version 2, no TLS 1.2 session's - its flag, M3 step 9:
 *     passed over as a PSK, RFC 9846 E.1 -, of the chosen suite's hash - SHA-256: the
 *     client's and server's first suite -, issued under the hello's server_name - none: zeros -,
 *     no older than its lifetime by the server's clock, its full handshake within seven days),
 *     and the binder settles the rest: resumed exactly when the model takes it and its PSK is the
 *     session's (httpasm_tls13_resumed then 2 for a state that carried a client certificate, 1
 *     otherwise), decrypt_error when the model takes it but its PSK is another, a full handshake
 *     when the model passes it over.
 * For every input, at every CPU tier: the same answers, hellos and verdicts; no read past the
 * input or the octets built from it (each ends against an inaccessible page) and no write past a
 * connection's memory (between inaccessible pages).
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

/* The server's ticket key (a fuzz key: nothing else seals under it). */
static const uint8_t ticket_name[16] = { 'h', 't', 't', 'p', 'a', 's', 'm', ' ', 's', 'e', 's', 's', 'i', 'o', 'n', 1 };
static const uint8_t ticket_secret[32] = {
    0x3c, 0x91, 0x0e, 0x55, 0x7a, 0x28, 0xd4, 0x6b, 0x19, 0xe2, 0x83, 0x4f, 0xa0, 0x37, 0xc6, 0x5d,
    0x02, 0x9b, 0x68, 0xf1, 0x4e, 0xb3, 0x27, 0x8a, 0xd5, 0x60, 0x1c, 0xef, 0x93, 0x46, 0xba, 0x0d,
};

/* The layout of a session (tls/client.asm's CS_*: httpasm_tls13_session_save's octets, native
 * order) and of a ticket (tls/ticket.asm's: the key's name, a salt, the sealed state, its tag). */
enum {
    CS_VERSION = 0, CS_FLAGS = 1, CS_SUITE = 2, CS_LIFETIME = 4, CS_AGE_ADD = 8, CS_EARLY = 12, CS_RECEIVED = 16,
    CS_PSK_LENGTH = 24, CS_PSK = 32, CS_AUTHENTICATED = 112, CS_SERVER_NAME = 120, CS_ALPN = 152,
    CS_IDENTITY = 184,                  /* (6f) the reference identity's hash: a validating client's
                                           binding; this harness's client validates nothing, so its
                                           model never reads it (TlsValidationTests prove the rule) */
    CS_TICKET_LENGTH = 216, CS_TICKET = HTTPASM_TLS_SESSION_HEADER,
    SESSION_VERSION = 3,                /* HTTPASM_TLS_SESSION_VERSION (httpasm_abi.inc; 3: 6f's) */
    SESSION_TICKET_MAX = 4096,          /* TE_SESSION_TICKET_MAX (tls/engine.inc): the client's bound */
    LIFETIME_MAX = 604800,              /* HTTPASM_TLS_TICKET_LIFETIME_MAX: seven days, seconds */
    TICKET_STATE = sizeof(httpasm_tls13_ticket_state),
    TICKET_SALT = 16,
    SESSION_MAX = HTTPASM_TLS_SESSION_HEADER + 1024,        /* a valid session's room */
    STORE_IDENTITY = 8,
    HELLO_MAX = 1 << 17,
    DECRYPT_ERROR = 51,
};
/* the header's last field ends where the ticket starts: a layout the library changed without this
   copy fails to build here, not to fuzz the wrong octets */
_Static_assert(CS_TICKET_LENGTH + 2 == HTTPASM_TLS_SESSION_HEADER, "tls/client.asm's CS_* moved");

static httpasm_private_key key;
static httpasm_tls13_server_config sealed_server, store_server;
/* (M3 step 9) the sealed server's twin held to TLS 1.2 (HTTPASM_TLS_TLS12_ONLY, the same ticket
   keys): its handshake gives mode 0 a valid TLS 1.2 session to write inputs over */
static httpasm_tls13_server_config tls12_server;
static httpasm_tls13_client_config plain_client, ech_client;
static uint8_t sealed_message[1024], store_message[1024], tls12_message[1024];   /* the servers' Certificate messages */
static httpasm_tls13_ticket_keys ticket_keys;
static uint8_t *sealed_memory, *store_memory, *tls12_memory, *plain_memory, *ech_memory;
static httpasm_tls13_connection client, server;
static uint64_t counter;

/* The valid octets the inputs are written over: the sealed server's session and the state its
 * ticket opens to, the store server's session and state, the ECHConfigList; and SHA-256 of
 * "fuzz.example", a named session's server_name hash. */
static uint8_t sealed_session[SESSION_MAX], store_session[SESSION_MAX];
static size_t sealed_session_n, store_session_n;
/* (M3 step 9) the TLS 1.2 session tls12_server's ticket made (HTTPASM_TLS_TICKET_TLS12 in its flags) */
static uint8_t tls12_session[SESSION_MAX];
static size_t tls12_session_n;
static httpasm_tls13_ticket_state sealed_state, store_state;
static uint8_t ech_list[2 + 2 * 256];
static size_t ech_list_n;
static uint8_t fuzz_name_hash[32];

/* The store's state for the next take (mode 3: the input's), and the state it was last given. */
static httpasm_tls13_ticket_state store_next;

/* draw: the random source, a counter's octets: the same at every tier for the same input.
 *   context  unused; out, length  where the octets go. Returns 0 (it never fails). */
static int draw(void *context, uint8_t *out, size_t length)
{
    (void)context;
    for (size_t i = 0; i < length; i++)
        out[i] = (uint8_t)((++counter * 0x9E3779B97F4A7C15ull) >> 56);
    return 0;
}

/* fuzz_clock: every configuration's clock, a fixed instant (the sessions' and tickets' ages are
 * judged against it).
 *   context  unused. Returns 2027-01-01T00:00:00Z in milliseconds. */
static uint64_t fuzz_clock(void *context)
{
    (void)context;
    return 1798761600000ull;
}

/* store_keep: the store server's ticket_store: keeps the state (as store_state) and hands out the
 * identity "fuzz id" with the state's age_add's low octet, 8 octets.
 *   context  unused; state  the state; identity, capacity  the identity's room. Returns 8. */
static int64_t store_keep(void *context, const httpasm_tls13_ticket_state *state, uint8_t *identity, size_t capacity)
{
    (void)context;
    if (capacity < STORE_IDENTITY)
        abort();
    store_state = *state;
    memcpy(identity, "fuzz id", 7);
    identity[7] = (uint8_t)state->age_add;
    return STORE_IDENTITY;
}

/* store_take: the store server's ticket_take: store_next for any identity (mode 3: the input's
 * state, for the valid session's identity).
 *   context  unused; identity, length  the client's identity; state  where the state goes.
 *   Returns 0. */
static int store_take(void *context, const uint8_t *identity, size_t length, httpasm_tls13_ticket_state *state)
{
    (void)context;
    (void)identity;
    (void)length;
    *state = store_next;
    return 0;
}

/* guarded: `size` octets ending exactly against an inaccessible page, with another before them
 * (tls_server.c's): a write past a connection's memory faults at once.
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

/* le16, le32, le64: native-order fields of a session. */
static uint32_t le16(const uint8_t *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8; }
static uint32_t le32(const uint8_t *p) { return le16(p) | le16(p + 2) << 16; }
static uint64_t le64(const uint8_t *p) { return le32(p) | (uint64_t)le32(p + 4) << 32; }

/* ticket_key: a ticket's own ChaCha20-Poly1305 key, HMAC-SHA256(secret, "httpasm ticket" || salt)
 * (tls/ticket.asm's header).
 *   salt  the ticket's 16 octets; out  32 octets. */
static void ticket_key(const uint8_t *salt, uint8_t out[32])
{
    uint8_t info[14 + TICKET_SALT];
    memcpy(info, "httpasm ticket", 14);
    memcpy(info + 14, salt, TICKET_SALT);
    httpasm_hmac_sha256(ticket_secret, sizeof ticket_secret, info, sizeof info, out);
}

/* ticket_seal: a state sealed into a ticket as the engine seals its own, under the fuzz key's name
 * and the given salt, a zero nonce, the name and salt as associated data.
 *   state  192 octets; salt  16; ticket  out, HTTPASM_TLS_TICKET_LENGTH octets. */
static void ticket_seal(const httpasm_tls13_ticket_state *state, const uint8_t *salt, uint8_t *ticket)
{
    uint8_t k[32], nonce[12] = { 0 };
    ticket_key(salt, k);
    memcpy(ticket, ticket_name, 16);
    memcpy(ticket + 16, salt, TICKET_SALT);
    if (httpasm_chacha20_poly1305_seal(k, nonce, ticket, 32, (const uint8_t *)state, TICKET_STATE, ticket + 32,
                                       ticket + 32 + TICKET_STATE) != 0)
        abort();
}

/* setup_pump: one side's whole output fed to the other during setup; a client's first ticket
 * saved into session - a TLS 1.3 ticket's (its TICKET event), or (M3 step 9) TLS 1.2's, whose
 * ticket came inside the handshake and whose session is CONNECTED's (HTTPASM_TLS_EVENT_SESSION:
 * index 0 until the next receive call).
 *   from, to  the connections; session, n  where a ticket's session goes (NULL: none wanted).
 *   Aborts when the receiver fails (setup's traffic is the library's own). */
static void setup_pump(httpasm_tls13_connection *from, httpasm_tls13_connection *to, uint8_t *session, size_t *n)
{
    static uint8_t wire[1 << 16];
    const uint8_t *queued;
    size_t m = httpasm_tls13_output(from, &queued);
    if (m > sizeof wire)
        abort();
    memcpy(wire, queued, m);
    httpasm_tls13_output_done(from, m);
    for (size_t at = 0; at < m;) {
        httpasm_tls13_event e;
        int64_t r = httpasm_tls13_receive(to, wire + at, m - at, &e);
        if (r <= 0)
            abort();
        if ((e.kind == HTTPASM_TLS_EVENT_TICKET
             || (e.kind == HTTPASM_TLS_EVENT_CONNECTED && (e.flags & HTTPASM_TLS_EVENT_SESSION) != 0))
            && session != NULL && *n == 0) {
            int64_t saved = httpasm_tls13_session_save(to, 0, session, SESSION_MAX);
            if (saved <= 0)
                abort();
            *n = (size_t)saved;
        }
        at += (size_t)r;
    }
}

/* session_from: a full handshake of the plain client against a server, the client's first
 * ticket's session saved.
 *   config, memory  the server's; session, n  where it goes. Aborts on any refusal. */
static void session_from(const httpasm_tls13_server_config *config, uint8_t *memory, uint8_t *session, size_t *n)
{
    *n = 0;
    if (httpasm_tls13_client_init(&client, &plain_client, plain_memory, plain_client.memory, NULL) != 0
        || httpasm_tls13_server_init(&server, config, memory, config->memory) != 0)
        abort();
    setup_pump(&client, &server, NULL, NULL);
    setup_pump(&server, &client, NULL, NULL);
    setup_pump(&client, &server, NULL, NULL);       /* the client's Finished: the ticket queued */
    setup_pump(&server, &client, session, n);
    httpasm_tls13_wipe(&client);
    httpasm_tls13_wipe(&server);
    if (*n <= HTTPASM_TLS_SESSION_HEADER)
        abort();
}

/* (the models below, which setup holds its own TLS 1.2 session to) */
static int tls12_suite(uint32_t suite);
static int model_session(const uint8_t *s, size_t n, const uint8_t name_hash[32]);

/* setup: the key, the configurations, their memories, the valid sessions and states, the ECH
 * list, once. Aborts on any refusal (the fuzzer would test nothing). */
static void setup(void)
{
    if (httpasm_private_key_load(&key, key_der, sizeof key_der) != HTTPASM_KEY_ED25519
        || httpasm_tls13_ticket_keys_add(&ticket_keys, ticket_name, ticket_secret) != 0)
        abort();
    const uint8_t *chain[1] = { cert_der };
    size_t lengths[1] = { sizeof cert_der };
    /* (tls12_server, the third: the sealed server held to TLS 1.2 - its Ed25519 key under
       ECDHE_ECDSA's suites, RFC 8422) */
    httpasm_tls13_server_config *servers[3] = { &sealed_server, &store_server, &tls12_server };
    uint8_t *messages[3] = { sealed_message, store_message, tls12_message };
    for (int i = 0; i < 3; i++) {
        servers[i]->key = &key;
        servers[i]->random = draw;
        servers[i]->time = fuzz_clock;
        servers[i]->groups[0] = HTTPASM_TLS_GROUP_X25519;
        servers[i]->group_count = 1;
        servers[i]->tickets = 1;
        if (i != 1) {
            servers[i]->ticket_keys = &ticket_keys;
        } else {
            servers[i]->ticket_store = store_keep;
            servers[i]->ticket_take = store_take;
        }
        if (i == 2)
            servers[i]->flags = HTTPASM_TLS_TLS12_ONLY;
        if (httpasm_tls13_server_config_init(servers[i], chain, lengths, 1, messages[i], 1024) != 0)
            abort();
    }
    httpasm_tls13_client_config *clients[2] = { &plain_client, &ech_client };
    for (int i = 0; i < 2; i++) {
        clients[i]->random = draw;
        clients[i]->time = fuzz_clock;
        clients[i]->groups[0] = HTTPASM_TLS_GROUP_X25519;
        clients[i]->group_count = 1;
        clients[i]->share_count = 1;
        clients[i]->flags = i ? HTTPASM_TLS_CLIENT_ECH : 0;
        if (httpasm_tls13_client_config_init(clients[i], NULL, NULL, 0, NULL, 0) != 0)
            abort();
    }
    sealed_memory = guarded(sealed_server.memory);
    store_memory = guarded(store_server.memory);
    tls12_memory = guarded(tls12_server.memory);
    plain_memory = guarded(plain_client.memory);
    ech_memory = guarded(ech_client.memory);
    counter = 0;
    /* the sealed server's session, and its ticket opened to the state it stands for (sealing that
       state again under the ticket's salt must give the very ticket) */
    session_from(&sealed_server, sealed_memory, sealed_session, &sealed_session_n);
    if (sealed_session_n != HTTPASM_TLS_SESSION_HEADER + HTTPASM_TLS_TICKET_LENGTH)
        abort();
    const uint8_t *ticket = sealed_session + CS_TICKET;
    uint8_t k[32], nonce[12] = { 0 }, again[HTTPASM_TLS_TICKET_LENGTH];
    ticket_key(ticket + 16, k);
    if (memcmp(ticket, ticket_name, 16) != 0
        || httpasm_chacha20_poly1305_open(k, nonce, ticket, 32, ticket + 32, TICKET_STATE, ticket + 32 + TICKET_STATE,
                                          (uint8_t *)&sealed_state) != 0)
        abort();
    ticket_seal(&sealed_state, ticket + 16, again);
    if (memcmp(again, ticket, sizeof again) != 0)
        abort();
    /* the store server's: the state its store kept, handed back unchanged by default */
    session_from(&store_server, store_memory, store_session, &store_session_n);
    if (store_session_n != HTTPASM_TLS_SESSION_HEADER + STORE_IDENTITY)
        abort();
    /* (M3 step 9) the TLS 1.2 server's: a TLS 1.2 session (its flag, a 48-octet master secret, a
       TLS 1.2 suite) whose ticket the same keys sealed - one the plain client must take, or mode 0's
       second base would test refusals alone */
    session_from(&tls12_server, tls12_memory, tls12_session, &tls12_session_n);
    if (tls12_session_n != HTTPASM_TLS_SESSION_HEADER + HTTPASM_TLS_TICKET_LENGTH
        || (tls12_session[CS_FLAGS] & HTTPASM_TLS_TICKET_TLS12) == 0 || tls12_session[CS_PSK_LENGTH] != 48
        || !tls12_suite(le16(tls12_session + CS_SUITE)) || !model_session(tls12_session, tls12_session_n, (const uint8_t[32]){ 0 }))
        abort();
    /* the ECH list: an X25519 config, then a P-256 one (fuzz keys) */
    static const uint8_t x25519_sk[32] = {
        0x61, 0x0e, 0xc8, 0x4f, 0x1b, 0x22, 0x9d, 0x70, 0x38, 0x55, 0xa7, 0x0c, 0x13, 0x9f, 0x44, 0xe2,
        0x5a, 0x80, 0x07, 0xbd, 0x2e, 0x63, 0x91, 0xd4, 0x7c, 0x0f, 0x36, 0xaa, 0x58, 0x1d, 0xc9, 0x40,
    };
    static const uint8_t p256_sk[32] = {
        0x1f, 0x8b, 0x29, 0xd6, 0x44, 0x07, 0x6e, 0xc3, 0x95, 0x2a, 0xb1, 0x58, 0x0d, 0xe7, 0x73, 0x34,
        0xa9, 0x16, 0xcb, 0x62, 0x8f, 0x3d, 0x50, 0x0b, 0xe4, 0x79, 0x26, 0x9a, 0x41, 0xd8, 0x05, 0xbe,
    };
    static const uint16_t suites[4] = { HTTPASM_HPKE_KDF_SHA256, HTTPASM_HPKE_AEAD_AES128_GCM, HTTPASM_HPKE_KDF_SHA384,
                                        HTTPASM_HPKE_AEAD_CHACHA20_POLY1305 };
    httpasm_tls_ech_config_params params[2] = {
        { .config_id = 7, .maximum_name_length = 32, .kem = HTTPASM_HPKE_KEM_X25519_SHA256, .suite_count = 2, .suites = suites,
          .key = x25519_sk, .key_length = sizeof x25519_sk, .public_name = (const uint8_t *)"public.example",
          .public_name_length = 14 },
        { .config_id = 9, .maximum_name_length = 0, .kem = HTTPASM_HPKE_KEM_P256_SHA256, .suite_count = 1, .suites = suites + 2,
          .key = p256_sk, .key_length = sizeof p256_sk, .public_name = (const uint8_t *)"cover.example",
          .public_name_length = 13 },
    };
    ech_list_n = 2;
    for (int i = 0; i < 2; i++) {
        int64_t made = httpasm_tls_ech_config_make(ech_list + ech_list_n, sizeof ech_list - ech_list_n, &params[i]);
        if (made <= 0)
            abort();
        ech_list_n += (size_t)made;
    }
    ech_list[0] = (uint8_t)((ech_list_n - 2) >> 8), ech_list[1] = (uint8_t)(ech_list_n - 2);
    httpasm_sha256((const uint8_t *)"fuzz.example", 12, fuzz_name_hash);
}

/* ---- The models (written from the rules the assembly's headers state, apart from it). */

/* tls12_suite: (M3 step 9) whether a suite is one of TLS 1.2's six this library speaks (ECDHE_ECDSA's
 * and ECDHE_RSA's with AES-128-GCM-SHA256, AES-256-GCM-SHA384 and ChaCha20-Poly1305) - each the twin
 * of a TLS 1.3 suite of the same AEAD, which the client offers it beside.
 *   suite  the code. Returns 1 or 0. */
static int tls12_suite(uint32_t suite)
{
    return suite == HTTPASM_TLS_ECDHE_ECDSA_AES_128_GCM_SHA256 || suite == HTTPASM_TLS_ECDHE_RSA_AES_128_GCM_SHA256
           || suite == HTTPASM_TLS_ECDHE_ECDSA_AES_256_GCM_SHA384 || suite == HTTPASM_TLS_ECDHE_RSA_AES_256_GCM_SHA384
           || suite == HTTPASM_TLS_ECDHE_ECDSA_CHACHA20_POLY1305_SHA256 || suite == HTTPASM_TLS_ECDHE_RSA_CHACHA20_POLY1305_SHA256;
}

/* model_session: whether client_init takes a session (tls/client.asm's .session_check, then the
 * server_name match). (M3 step 9) A TLS 1.2 session (HTTPASM_TLS_TICKET_TLS12 in its flags) is held
 * to TLS 1.2's rules instead of a TLS 1.3 PSK's: its master secret's 48 octets and one of the six
 * suites whose TLS 1.3 twin the client offers - the plain client offers all three TLS 1.3 suites, so
 * any of the six - and TLS 1.2 still the client's to offer (the plain client has no
 * HTTPASM_TLS_TLS13_ONLY; nor ECH, which would refuse every TLS 1.2 session); the clock's and the
 * name's rules are the same for both.
 *   s, n  the session; name_hash  the options' server_name's hash (zeros: none). Returns 1 or 0. */
static int model_session(const uint8_t *s, size_t n, const uint8_t name_hash[32])
{
    if (n < HTTPASM_TLS_SESSION_HEADER + 1 || n > HTTPASM_TLS_SESSION_HEADER + SESSION_TICKET_MAX)
        return 0;
    if (s[CS_VERSION] != SESSION_VERSION)
        return 0;
    uint32_t ticket = le16(s + CS_TICKET_LENGTH);
    if (ticket == 0 || HTTPASM_TLS_SESSION_HEADER + ticket != n)
        return 0;
    uint32_t suite = le16(s + CS_SUITE);
    if (s[CS_FLAGS] & HTTPASM_TLS_TICKET_TLS12) {
        if (!tls12_suite(suite) || s[CS_PSK_LENGTH] != 48)
            return 0;
    } else {
        unsigned hash_length = suite == HTTPASM_TLS_AES_128_GCM_SHA256 || suite == HTTPASM_TLS_CHACHA20_POLY1305_SHA256 ? 32
                             : suite == HTTPASM_TLS_AES_256_GCM_SHA384                                          ? 48
                                                                                                                 : 0;
        if (hash_length == 0 || s[CS_PSK_LENGTH] != hash_length)
            return 0;
    }
    /* (a configured suite of its hash: the plain client offers all three, so both hashes) */
    uint64_t now = fuzz_clock(NULL), authenticated = le64(s + CS_AUTHENTICATED), received = le64(s + CS_RECEIVED);
    if (now >= authenticated && now - authenticated > (uint64_t)LIFETIME_MAX * 1000)
        return 0;
    uint64_t age = now >= received ? now - received : 0;
    uint64_t lifetime = le32(s + CS_LIFETIME);
    if (lifetime > LIFETIME_MAX)
        lifetime = LIFETIME_MAX;
    if (age > lifetime * 1000)
        return 0;
    return memcmp(s + CS_SERVER_NAME, name_hash, 32) == 0;
}

/* model_early: whether a taken session's hello offers 0-RTT (client_init: the flag, the session's
 * own flag and allowance, no protocol - the plain client offers none - and its suite among ours:
 * all three are).
 *   s  the session (taken); flag  1 when HTTPASM_TLS_RESUME_EARLY_DATA was given. Returns 1 or 0. */
static int model_early(const uint8_t *s, int flag)
{
    static const uint8_t zeros[32];
    return flag && (s[CS_FLAGS] & HTTPASM_TLS_TICKET_EARLY_DATA) && le32(s + CS_EARLY) != 0
           && memcmp(s + CS_ALPN, zeros, 32) == 0;
}

/* npk: an HPKE KEM's public key octets (RFC 9180 7.1), 0 for one HPKE here lacks.
 *   kem  the kem_id. */
static size_t npk(unsigned kem)
{
    switch (kem) {
    case HTTPASM_HPKE_KEM_P256_SHA256: return 65;
    case HTTPASM_HPKE_KEM_P384_SHA384: return 97;
    case HTTPASM_HPKE_KEM_P521_SHA512: return 133;
    case HTTPASM_HPKE_KEM_X25519_SHA256: return 32;
    case HTTPASM_HPKE_KEM_X448_SHA512: return 56;
    default: return 0;
    }
}

/* model_name: whether a public_name is one a client may take (RFC 9849 6.1.7: 1 to 253 octets of
 * dot-separated LDH labels of 1 to 63 octets, each starting and ending with a letter or digit,
 * the last neither all digits nor "0x"/"0X" and hex digits: an IPv4 literal either way).
 *   p, n  the name. Returns 1 or 0. */
static int model_name(const uint8_t *p, size_t n)
{
    if (n == 0 || n > HTTPASM_TLS_SERVER_NAME_MAX)
        return 0;
    size_t start = 0;
    for (size_t i = 0; i <= n; i++) {
        if (i < n && p[i] != '.') {
            uint8_t c = p[i];
            int letter = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'), digit = c >= '0' && c <= '9';
            if (!letter && !digit && c != '-')
                return 0;
            continue;
        }
        size_t length = i - start;                  /* a label ends: at a dot or the name's end */
        if (length == 0 || length > 63 || p[start] == '-' || p[i - 1] == '-')
            return 0;
        if (i == n) {
            /* the last label: all digits, or 0x and hex digits (none too), is an address */
            const uint8_t *l = p + start;
            int all = 1;
            size_t from = 0;
            if (length >= 2 && l[0] == '0' && (l[1] | 0x20) == 'x') {
                from = 2;
                for (size_t j = from; j < length; j++)
                    if (!((l[j] >= '0' && l[j] <= '9') || ((l[j] | 0x20) >= 'a' && (l[j] | 0x20) <= 'f')))
                        all = 0;
            } else {
                for (size_t j = 0; j < length; j++)
                    if (!(l[j] >= '0' && l[j] <= '9'))
                        all = 0;
            }
            if (all)
                return 0;
        }
        start = i + 1;
    }
    return 1;
}

/* An ECHConfig as the model read it. */
typedef struct ech_model {
    size_t length;                      /* the config's octets (version and length included) */
    int usable;                         /* 1: a client may take it */
    unsigned config_id, kem, kdf, aead; /* (usable) its id, KEM, first suite HPKE has */
    const uint8_t *name;                /* its public_name */
    size_t name_length;
} ech_model;

/* model_config: one ECHConfig of a list (tls/ech.asm's ha_tls_ech_config_read rules).
 *   p, n  the octets from the config to the list's end; m  what was read. Returns 0, or -1 when it
 *   does not read (its length past the octets; a 0xfe0d config whose contents are not
 *   ECHConfigContents exactly). */
static int model_config(const uint8_t *p, size_t n, ech_model *m)
{
    memset(m, 0, sizeof *m);
    if (n < 4)
        return -1;
    unsigned version = (unsigned)p[0] << 8 | p[1];
    size_t length = (size_t)p[2] << 8 | p[3];
    if (length + 4 > n)
        return -1;
    m->length = length + 4;
    if (version != HTTPASM_TLS_ECH_VERSION)
        return 0;                                   /* framed, not looked into: not usable */
    const uint8_t *c = p + 4;
    size_t left = length;
    if (left < 5)
        return -1;
    m->config_id = c[0];
    m->kem = (unsigned)c[1] << 8 | c[2];
    size_t key = (size_t)c[3] << 8 | c[4];
    if (key == 0 || key > left - 5)
        return -1;
    c += 5 + key, left -= 5 + key;
    if (left < 2)
        return -1;
    size_t suites = (size_t)c[0] << 8 | c[1];
    if (suites == 0 || suites % 4 != 0 || suites > left - 2)
        return -1;
    const uint8_t *suite = c + 2;
    c += 2 + suites, left -= 2 + suites;
    if (left < 2)
        return -1;
    size_t name = c[1];
    if (name == 0 || name > left - 2)
        return -1;
    m->name = c + 2;
    m->name_length = name;
    c += 2 + name, left -= 2 + name;
    if (left < 2)
        return -1;
    size_t extensions = (size_t)c[0] << 8 | c[1];
    if (extensions != left - 2)
        return -1;
    const uint8_t *e = c + 2, *end = c + 2 + extensions;
    int mandatory = 0;
    while (e != end) {
        if (end - e < 4)
            return -1;
        size_t data = (size_t)e[2] << 8 | e[3];
        if (data > (size_t)(end - e - 4))
            return -1;
        if (e[0] & 0x80)
            mandatory = 1;
        e += 4 + data;
    }
    if (mandatory || npk(m->kem) != key)
        return 0;
    for (size_t i = 0; i < suites; i += 4) {
        unsigned kdf = (unsigned)suite[i] << 8 | suite[i + 1], aead = (unsigned)suite[i + 2] << 8 | suite[i + 3];
        if (kdf >= 1 && kdf <= 3 && aead >= 1 && aead <= 3) {
            m->kdf = kdf;
            m->aead = aead;
            m->usable = model_name(m->name, m->name_length);
            return 0;
        }
    }
    return 0;
}

/* model_list: an ECHConfigList (tls/ech.asm's ha_tls_ech_choose rules): whether it reads, and its
 * first config a client may take within the room.
 *   p, n  the list; room  the most octets a config may have; first  the config taken (usable 0:
 *   none). Returns 0, or -1 when the list does not read. */
static int model_list(const uint8_t *p, size_t n, size_t room, ech_model *first)
{
    memset(first, 0, sizeof *first);
    if (n < 6 || ((size_t)p[0] << 8 | p[1]) + 2 != n)
        return -1;
    int found = 0;
    for (size_t at = 2; at < n;) {
        ech_model m;
        if (model_config(p + at, n - at, &m) != 0)
            return -1;
        if (!found && m.usable && m.length <= room) {
            *first = m;
            found = 1;
        }
        at += m.length;
    }
    return 0;
}

/* model_ticket: whether the server takes a ticket's state (tls/server.asm's .psk: version 2, no
 * TLS 1.2 session's - M3 step 9: a state with HTTPASM_TLS_TICKET_TLS12, RFC 5077's ticket under the
 * same keys or store, is no TLS 1.3 PSK, RFC 9846 E.1 - of the connection's hash - SHA-384 for
 * AES-256-GCM-SHA384's suite, SHA-256 for any other value -, issued under the hello's server_name,
 * no older than its lifetime, its chain within seven days; a client certificate not required here,
 * and neither server has a trust store or CT logs, whose VERIFIED and CT rules come next in .psk).
 * The binder is the PSK's to settle.
 *   s  the state; hash  the connection's (HTTPASM_HASH_*). Returns 1 or 0. */
static int model_ticket(const httpasm_tls13_ticket_state *s, int hash)
{
    static const uint8_t zeros[32];
    uint64_t now = fuzz_clock(NULL);
    if (s->version != HTTPASM_TLS_TICKET_VERSION)
        return 0;
    if (s->flags & HTTPASM_TLS_TICKET_TLS12)
        return 0;
    if ((s->suite == HTTPASM_TLS_AES_256_GCM_SHA384 ? HTTPASM_HASH_SHA384 : HTTPASM_HASH_SHA256) != hash)
        return 0;
    if (memcmp(s->server_name, zeros, 32) != 0)
        return 0;                                   /* (the client names no server) */
    if (now >= s->created && now - s->created > (uint64_t)s->lifetime * 1000)
        return 0;
    if (now >= s->authenticated && now - s->authenticated > (uint64_t)LIFETIME_MAX * 1000)
        return 0;
    return 1;
}

/* ---- The hellos: read back. */

/* hello_of: a client's queued records, their handshake octets gathered (the ClientHello whole,
 * its header first), and whether a change_cipher_spec record followed it.
 *   out, n  the records; hello  where the octets go (HELLO_MAX); ccs  set to 1 for a
 *   change_cipher_spec. Returns the hello's octets. */
static size_t hello_of(const uint8_t *out, size_t n, uint8_t *hello, int *ccs)
{
    size_t h = 0;
    *ccs = 0;
    for (size_t at = 0; at < n;) {
        FUZZ_CHECK(n - at >= 5, "a record header cut at %zu", at);
        size_t length = (size_t)out[at + 3] << 8 | out[at + 4];
        FUZZ_CHECK(n - at - 5 >= length && length > 0 && length <= 16384, "a record of %zu octets", length);
        if (out[at] == HTTPASM_TLS_CONTENT_HANDSHAKE) {
            FUZZ_CHECK(!*ccs && h + length <= HELLO_MAX, "a hello record after change_cipher_spec, or past %d", HELLO_MAX);
            memcpy(hello + h, out + at + 5, length);
            h += length;
        } else {
            FUZZ_CHECK(out[at] == HTTPASM_TLS_CONTENT_CHANGE_CIPHER_SPEC && length == 1 && out[at + 5] == 1, "a record of type %u", out[at]);
            *ccs = 1;
        }
        at += 5 + length;
    }
    FUZZ_CHECK(h >= 4 && hello[0] == HTTPASM_TLS_CLIENT_HELLO && ((size_t)hello[1] << 16 | (size_t)hello[2] << 8 | hello[3]) == h - 4,
               "the hello's header (%zu octets)", h);
    return h;
}

/* extension_of: a ClientHello's extension (the first of its type), or NULL.
 *   hello, h  the hello (its header first); type  the extension's type; length  its data's
 *   octets; last  set to 1 when it is the hello's last extension. */
static const uint8_t *extension_of(const uint8_t *hello, size_t h, unsigned type, size_t *length, int *last)
{
    size_t at = 4 + 2 + 32;
    FUZZ_CHECK(h > at, "a hello of %zu octets", h);
    at += 1 + hello[at];                            /* legacy_session_id */
    FUZZ_CHECK(h >= at + 2, "the hello's suites");
    at += 2 + ((size_t)hello[at] << 8 | hello[at + 1]);
    FUZZ_CHECK(h >= at + 1, "the hello's compression methods");
    at += 1 + hello[at];
    FUZZ_CHECK(h >= at + 2, "the hello's extensions");
    size_t end = at + 2 + ((size_t)hello[at] << 8 | hello[at + 1]);
    FUZZ_CHECK(end == h, "the extensions end at %zu of %zu", end, h);
    for (at += 2; at < end;) {
        FUZZ_CHECK(end - at >= 4, "an extension header");
        unsigned t = (unsigned)hello[at] << 8 | hello[at + 1];
        size_t data = (size_t)hello[at + 2] << 8 | hello[at + 3];
        FUZZ_CHECK(end - at - 4 >= data, "an extension past the hello");
        if (t == type) {
            *length = data;
            *last = at + 4 + data == end;
            return hello + at + 4;
        }
        at += 4 + data;
    }
    return NULL;
}

/* ---- What one tier saw. */

static int answers[FUZZ_TIERS][4];
static uint8_t seen[FUZZ_TIERS][HELLO_MAX];
static size_t seen_n[FUZZ_TIERS];

/* pattern_check: a connection and its memory still all `value` (init wrote nothing).
 *   c  the connection; memory, size  its memory; value  the pattern. Returns 1 or 0. */
static int pattern_check(const httpasm_tls13_connection *c, const uint8_t *memory, size_t size, uint8_t value)
{
    const uint8_t *p = (const uint8_t *)c;
    for (size_t i = 0; i < sizeof *c; i++)
        if (p[i] != value)
            return 0;
    for (size_t i = 0; i < size; i++)
        if (memory[i] != value)
            return 0;
    return 1;
}

/* run_session: mode 0 at one tier (the file's header).
 *   t  the tier; blob, n  the session (placed against an inaccessible page); named, early  the
 *   options' choices. */
static void run_session(size_t t, const uint8_t *blob, size_t n, int named, int early)
{
    static const uint8_t zeros[32];
    static uint8_t hello[HELLO_MAX];
    memset(&client, 0xA5, sizeof client);
    memset(plain_memory, 0xA5, plain_client.memory);
    httpasm_tls13_client_options options = { .session = blob, .session_length = n,
                                             .server_name = named ? "fuzz.example" : NULL, .server_name_length = named ? 12 : 0,
                                             .flags = early ? HTTPASM_TLS_RESUME_EARLY_DATA : 0 };
    int r = httpasm_tls13_client_init(&client, &plain_client, plain_memory, plain_client.memory, &options);
    int taken = model_session(blob, n, named ? fuzz_name_hash : zeros);
    answers[t][0] = r;
    FUZZ_CHECK(r == (taken ? 0 : -2), "client_init answered %d; the model %s the session", r, taken ? "takes" : "refuses");
    if (r != 0) {
        FUZZ_CHECK(pattern_check(&client, plain_memory, plain_client.memory, 0xA5), "a refused session, something written");
        return;
    }
    const uint8_t *out;
    size_t q = httpasm_tls13_output(&client, &out);
    FUZZ_CHECK(q > 0 && q <= HELLO_MAX, "the hello's %zu octets", q);
    memcpy(seen[t], out, q);
    seen_n[t] = q;
    int ccs;
    size_t h = hello_of(out, q, hello, &ccs);
    size_t length;
    int last;
    size_t ticket = n - HTTPASM_TLS_SESSION_HEADER;
    /* (M3 step 9) session_ticket (35), in every hello that offers TLS 1.2 (the plain client's do):
     * a TLS 1.2 session's ticket exactly (RFC 5077 3.4), else empty - a TLS 1.3 session's ticket
     * never goes there */
    const uint8_t *st = extension_of(hello, h, 35, &length, &last);
    if (blob[CS_FLAGS] & HTTPASM_TLS_TICKET_TLS12) {
        FUZZ_CHECK(st != NULL && length == ticket && memcmp(st, blob + CS_TICKET, ticket) == 0,
                   "a TLS 1.2 session's %zu-octet ticket is not session_ticket's", ticket);
        /* no pre_shared_key (no TLS 1.3 server takes a TLS 1.2 session: RFC 9846 E.1), and no
         * early_data or change_cipher_spec whatever the flag asked (TLS 1.2 has no 0-RTT) */
        FUZZ_CHECK(extension_of(hello, h, 41, &length, &last) == NULL, "a TLS 1.2 session offered as a PSK");
        FUZZ_CHECK(extension_of(hello, h, 42, &length, &last) == NULL && !ccs, "0-RTT offered with a TLS 1.2 session");
        httpasm_tls13_wipe(&client);
        return;
    }
    FUZZ_CHECK(st != NULL && length == 0, "a TLS 1.3 session's hello with session_ticket of %zu octets", st != NULL ? length : 0);
    /* pre_shared_key: last, one identity (the session's ticket), its age, its binder */
    const uint8_t *psk = extension_of(hello, h, 41, &length, &last);
    FUZZ_CHECK(psk != NULL && last, "a taken session, no pre_shared_key last");
    FUZZ_CHECK(length >= 2 && ((size_t)psk[0] << 8 | psk[1]) == 2 + ticket + 4 && length >= 2 + 2 + ticket + 4 + 2 + 1,
               "the identities of a %zu-octet ticket", ticket);
    FUZZ_CHECK(((size_t)psk[2] << 8 | psk[3]) == ticket && memcmp(psk + 4, blob + CS_TICKET, ticket) == 0,
               "the identity is not the session's ticket");
    /* the client offers D - 1, never D: its two clock readings are floored milliseconds, so D
     * may run up to 1 ms over the true age, and a server whose view is the smaller (GnuTLS)
     * refuses the early data; 0 when D is 0 or the clock went back */
    uint64_t now = fuzz_clock(NULL), received = le64(blob + CS_RECEIVED);
    uint64_t d = now > received ? now - received : 0;
    uint32_t age = (uint32_t)((d > 0 ? d - 1 : 0) + le32(blob + CS_AGE_ADD));
    const uint8_t *a = psk + 4 + ticket;
    FUZZ_CHECK(((uint32_t)a[0] << 24 | (uint32_t)a[1] << 16 | (uint32_t)a[2] << 8 | a[3]) == age, "obfuscated_ticket_age");
    const uint8_t *binders = a + 4;
    size_t hash_length = blob[CS_PSK_LENGTH];
    int hash = hash_length == 48 ? HTTPASM_HASH_SHA384 : HTTPASM_HASH_SHA256;
    FUZZ_CHECK(((size_t)binders[0] << 8 | binders[1]) == 1 + hash_length && binders[2] == hash_length
                   && binders + 3 + hash_length == psk + length,
               "the binders of a %zu-octet hash", hash_length);
    uint8_t digest[48], binder[48];
    size_t cut = (size_t)(binders - hello);
    if (hash == HTTPASM_HASH_SHA384)
        httpasm_sha384(hello, cut, digest);
    else
        httpasm_sha256(hello, cut, digest);
    FUZZ_CHECK(httpasm_tls13_binder(hash, blob + CS_PSK, hash_length, 0, digest, binder) == 0
                   && memcmp(binder, binders + 3, hash_length) == 0,
               "the binder is not the session PSK's");
    /* 0-RTT offered (early_data, and change_cipher_spec after the hello) exactly when allowed */
    int offered = extension_of(hello, h, 42, &length, &last) != NULL;
    int allowed = model_early(blob, early);
    FUZZ_CHECK(offered == allowed && ccs == allowed, "early_data %d, change_cipher_spec %d, the model %d", offered, ccs, allowed);
    httpasm_tls13_wipe(&client);
}

/* run_ech: mode 1 at one tier (the file's header).
 *   t  the tier; list, n  the ECHConfigList (placed against an inaccessible page); grease  the
 *   flag's choice. */
static void run_ech(size_t t, const uint8_t *list, size_t n, int grease)
{
    static uint8_t hello[HELLO_MAX];
    memset(&client, 0x5A, sizeof client);
    memset(ech_memory, 0x5A, ech_client.memory);
    httpasm_tls13_client_options options = { .ech_configs = list, .ech_configs_length = n, .flags = grease ? HTTPASM_TLS_GREASE_ECH : 0 };
    int r = httpasm_tls13_client_init(&client, &ech_client, ech_memory, ech_client.memory, &options);
    ech_model first;
    int reads = model_list(list, n, ech_client.max_message - 8, &first) == 0;
    answers[t][0] = r;
    if (!reads) {
        FUZZ_CHECK(r == -3, "a list that does not read: client_init answered %d", r);
        FUZZ_CHECK(pattern_check(&client, ech_memory, ech_client.memory, 0x5A), "a refused list, something written");
        return;
    }
    FUZZ_CHECK(r == 0 || (r == -1 && first.usable), "a list that reads: %d (a usable config: %d)", r, first.usable);
    const uint8_t *out;
    size_t q = httpasm_tls13_output(&client, &out);
    if (r == -1) {
        FUZZ_CHECK(q == 0, "a key HPKE refused, %zu octets queued", q);
        httpasm_tls13_wipe(&client);
        return;
    }
    FUZZ_CHECK(q > 0 && q <= HELLO_MAX, "the hello's %zu octets", q);
    memcpy(seen[t], out, q);
    seen_n[t] = q;
    int ccs;
    size_t h = hello_of(out, q, hello, &ccs);
    size_t length;
    int last;
    const uint8_t *ech = extension_of(hello, h, HTTPASM_TLS_ECH_VERSION, &length, &last);
    FUZZ_CHECK(ech != NULL && length >= 1 + 4 + 1 + 2 && ech[0] == 0, "no outer encrypted_client_hello");
    unsigned kdf = (unsigned)ech[1] << 8 | ech[2], aead = (unsigned)ech[3] << 8 | ech[4], id = ech[5];
    size_t enc = (size_t)ech[6] << 8 | ech[7];
    if (first.usable) {
        FUZZ_CHECK(kdf == first.kdf && aead == first.aead && id == first.config_id && enc == npk(first.kem),
                   "offered %u/%u id %u enc %zu; the model's config %u/%u id %u kem %u", kdf, aead, id, enc, first.kdf, first.aead,
                   first.config_id, first.kem);
        /* the outer hello's server_name: the config's public_name */
        const uint8_t *sni = extension_of(hello, h, 0, &length, &last);
        FUZZ_CHECK(sni != NULL && length == 5 + first.name_length && memcmp(sni + 5, first.name, first.name_length) == 0,
                   "the outer server_name is not the public_name");
    } else {
        FUZZ_CHECK(kdf == HTTPASM_HPKE_KDF_SHA256 && aead >= 1 && aead <= 3 && enc == 32, "GREASE: %u/%u enc %zu", kdf, aead, enc);
    }
    httpasm_tls13_wipe(&client);
}

/* run_ticket: modes 2 and 3 at one tier (the file's header).
 *   t  the tier; state  the state to offer; store  1 for the store server (mode 3), 0 for the
 *   sealed one. */
static void run_ticket(size_t t, const httpasm_tls13_ticket_state *state, int store)
{
    static uint8_t session[SESSION_MAX], wire[1 << 16];
    const httpasm_tls13_server_config *config = store ? &store_server : &sealed_server;
    uint8_t *memory = store ? store_memory : sealed_memory;
    size_t n = store ? store_session_n : sealed_session_n;
    memcpy(session, store ? store_session : sealed_session, n);
    if (store)
        store_next = *state;
    else
        ticket_seal(state, sealed_session + CS_TICKET + 16, session + CS_TICKET);
    httpasm_tls13_client_options options = { .session = session, .session_length = n };
    FUZZ_CHECK(httpasm_tls13_client_init(&client, &plain_client, plain_memory, plain_client.memory, &options) == 0, "the client's init");
    FUZZ_CHECK(httpasm_tls13_server_init(&server, config, memory, config->memory) == 0, "the server's init");
    const uint8_t *out;
    size_t q = httpasm_tls13_output(&client, &out);
    FUZZ_CHECK(q > 0 && q <= sizeof wire, "the hello's %zu octets", q);
    memcpy(wire, out, q);
    httpasm_tls13_event e;
    int64_t r = httpasm_tls13_receive(&server, wire, q, &e);
    int resumed = httpasm_tls13_resumed(&server, NULL);
    int takes = model_ticket(state, HTTPASM_HASH_SHA256);
    int same = memcmp(state->psk, (store ? &store_state : &sealed_state)->psk, 32) == 0;
    answers[t][0] = (int)r;
    answers[t][1] = resumed;
    answers[t][2] = (int)e.alert;
    if (!takes)
        FUZZ_CHECK(r > 0 && resumed == 0, "a state the model passes over: answer %lld, resumed %d, alert %u", (long long)r, resumed, e.alert);
    else if (same)
        FUZZ_CHECK(r > 0 && resumed == ((state->flags & HTTPASM_TLS_TICKET_CLIENT_AUTH) ? 2 : 1),
                   "a state the model takes: answer %lld, resumed %d, alert %u", (long long)r, resumed, e.alert);
    else
        FUZZ_CHECK(r == -1 && e.alert == DECRYPT_ERROR, "another PSK: answer %lld, alert %u", (long long)r, e.alert);
    q = httpasm_tls13_output(&server, &out);
    FUZZ_CHECK(q <= HELLO_MAX, "the server's %zu octets", q);
    memcpy(seen[t], out, q);
    seen_n[t] = q;
    httpasm_tls13_wipe(&client);
    httpasm_tls13_wipe(&server);
}

/* LLVMFuzzerTestOneInput: one mode's input (the file's header), at every tier.
 *   data, n  the input. Returns 0. */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t n)
{
    static int ready;
    static uint8_t built[FUZZ_MAX];
    if (n > FUZZ_MAX)
        return 0;
    if (!ready) {
        setup();
        ready = 1;
    }
    uint64_t hash = fuzz_hash(data, n);
    unsigned mode = (unsigned)hash & 3;
    int whole = (int)(hash >> 2) & 1;
    /* the octets the input makes: itself, or the mode's valid octets with it written over them -
       (M3 step 9) mode 0's the TLS 1.3 session, or the TLS 1.2 one when the hash's bit 5 is set */
    int tls12 = mode == 0 && ((hash >> 5) & 1) != 0;
    const uint8_t *base = mode == 0 ? (tls12 ? tls12_session : sealed_session)
                          : mode == 1 ? ech_list
                          : mode == 2 ? (const uint8_t *)&sealed_state
                                      : (const uint8_t *)&store_state;
    size_t base_n = mode == 0 ? (tls12 ? tls12_session_n : sealed_session_n) : mode == 1 ? ech_list_n : TICKET_STATE;
    size_t length;
    if (whole && mode < 2) {
        memcpy(built, data, n);
        length = n;
    } else {
        memcpy(built, base, base_n);
        size_t at = (size_t)((hash >> 8) % base_n);
        size_t k = n < base_n - at ? n : base_n - at;
        if (whole)
            at = 0, k = n < base_n ? n : base_n;    /* (a state: the input from its first octet) */
        memcpy(built + at, data, k);
        length = base_n;
    }
    httpasm_tls13_ticket_state state;
    if (mode >= 2)
        memcpy(&state, built, TICKET_STATE);
    for (size_t t = 0; t < FUZZ_TIERS; t++) {
        httpasm_cpu_limit(fuzz_caps[t]);
        counter = 0;
        seen_n[t] = 0;
        memset(answers[t], 0, sizeof answers[t]);
        if (mode == 0)
            run_session(t, fuzz_place(built, length), length, (int)(hash >> 3) & 1, (int)(hash >> 4) & 1);
        else if (mode == 1)
            run_ech(t, fuzz_place(built, length), length, (int)(hash >> 3) & 1);
        else
            run_ticket(t, &state, mode == 3);
        if (t > 0) {
            FUZZ_CHECK(memcmp(answers[t], answers[0], sizeof answers[0]) == 0, "tier %zu answered otherwise", t);
            FUZZ_CHECK(seen_n[t] == seen_n[0] && memcmp(seen[t], seen[0], seen_n[0]) == 0, "tier %zu sent other octets", t);
        }
    }
    httpasm_cpu_limit(HTTPASM_CPU_ALL);
    return 0;
}
