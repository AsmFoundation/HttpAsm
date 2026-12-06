/*
 * suite_tls.c - the tls suite (docs/DESIGN.md M2 step 6g): whole TLS 1.3 handshakes and record
 * throughput, HttpAsm's engine against OpenSSL's libssl on the same machine, one thread, in one
 * process - each side's client and server talking through memory, so the times are the
 * protocol's work alone (no socket, no scheduler).
 *
 * The cases:
 *   tls/handshake/<config>  one full handshake, client and server, then the client taking the
 *                           server's NewSessionTickets (both libraries send two by default):
 *                           X25519 with an ECDSA P-256 key, X25519MLKEM768 with the same key,
 *                           X25519 with an RSA-2048 key (rsa_pss_rsae_sha256), a resumption (a
 *                           ticket's PSK with X25519, psk_dhe_ke), and (M3 step 6f) X25519 with
 *                           a P-256 leaf sent with its CA (a P-384 root above them) - the chain
 *                           as received, then the same handshake with both clients validating
 *                           it for "localhost": what validation adds to a handshake - and (M3 step
 *                           7c) validated with the leaf's OCSP response stapled: both servers
 *                           staple the CA's good answer about the leaf, both clients ask for it
 *                           and judge it (what stapling adds to a validated handshake);
 *   tls/records/<suite>     64 KiB of application data sealed by the server in records of 16
 *                           KiB and opened by the client, on a connection made once:
 *                           TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384,
 *                           TLS_CHACHA20_POLY1305_SHA256 (octets per ns: the throughput);
 *   (M3 step 9d) TLS 1.2's: tls/handshake/TLS 1.2, ... - a full handshake with an ECDSA P-256 key
 *                           and with an RSA-2048 key (ECDHE over X25519, AES-128-GCM, the
 *                           extended master secret; the ticket inside the handshake), and a
 *                           resumption by that ticket (the abbreviated handshake) - and
 *                           tls/records/TLS_ECDHE_ECDSA_WITH_<AEAD>: the three AEADs' records.
 *                           Both clients offer TLS 1.3 and 1.2 (a client meeting a TLS 1.2
 *                           server: its TLS 1.3 share made, unused); both servers speak TLS 1.2
 *                           alone; each side's version checked once before its row is timed.
 *   (M4 step 3) tls/quic_handshake/<config>  TLS 1.3's QUIC mode: our QUIC client and server
 *                           (httpasm_tls13_quic_*) against OpenSSL 3.5's interface for QUIC
 *                           stacks (SSL_set_quic_tls_cbs), CRYPTO data handed over by level,
 *                           every secret taken out as it comes, both sides' transport parameters
 *                           carried, ALPN h3, the tickets taken: X25519 and X25519MLKEM768 with the
 *                           P-256 key, and a resumption (the section's header, below).
 * Outside the validated case neither client judges the server's certificate (OpenSSL's runs
 * with SSL_VERIFY_NONE; our engine without a trust store), so both do the same work. In the
 * validated case both do all of it: our client with a trust store holding the root and the
 * hello's server_name as the reference identity (path building, RFC 5280 validation with
 * serverAuth, RFC 9525's name check), OpenSSL's with SSL_VERIFY_PEER, the root as its CA file
 * and SSL_set1_host("localhost") - each side's verdict checked once before its row is timed (a
 * validation silently skipped would pass for a fast one). In the stapled case (7c) the servers
 * staple BENCH_TLS_DIR's staple.der to the leaf's entry - ours from its configuration's ocsp,
 * OpenSSL's from a status callback (SSL_set_tlsext_status_ocsp_resp, a copy a handshake, as
 * nginx's and s_server's do) - and the clients ask for it and judge it, the end entity alone and
 * hard: ours with HTTPASM_TLS_STATUS_REQUEST and HTTPASM_REVOCATION_END_ENTITY (the response
 * judged inside the path validation, by 7b's rules), OpenSSL's with status_type ocsp and a status
 * callback in the stapling client's flow (s_client's, nginx's ssl_stapling_verify, 7b's
 * path_validate rival): d2i_OCSP_RESPONSE, OCSP_response_get1_basic, OCSP_basic_verify against
 * the peer's chain and the client's store, OCSP_cert_to_id under SHA-256, OCSP_resp_find_status
 * good and OCSP_check_validity - each verdict checked once as above (ours: the path result names
 * the staple, path.ocsp 0; OpenSSL's: its callback judged the response good).
 *
 * The rival: OpenSSL's libssl.so.3, loaded at run time with the libcrypto.so.3 it needs (the
 * machine's own, as the other suites' rivals: no headers, no build), each function found by
 * name; its macros (the protocol versions, the groups) through SSL_CTX_ctrl with their constants
 * from OpenSSL's headers. Point LD_LIBRARY_PATH at another OpenSSL 3 (the pinned 3.5.9:
 * ~/.cache/httpasm/openssl-3.5.9/prefix/lib64) to race that one: the hash rivals then use its
 * libcrypto too. A libssl without X25519MLKEM768 (3.0) leaves that case without its row.
 *
 * The keys and certificates: BENCH_TLS_DIR holds p256.key, p256.crt, rsa2048.key and
 * rsa2048.crt (self-signed), and (6f) chain.key, chain.crt (the leaf then its CA) and root.crt
 * (PEM; benchmarks/bench.sh makes them with openssl once), and (7c) staple.der (DER: the CA's
 * OCSP response about the leaf, which bench.sh makes afresh every run, current for a day: both
 * clients judge it by the real clock); without it the suite registers nothing and says why.
 *
 * Builds: the validated case calls httpasm_trust_store_load and httpasm_tls13_peer_verified,
 * found in each build by name here rather than in bench.h's table - a build that predates them
 * (an A/B's baseline before 6f) still loads and runs every other case; the validated case has
 * no row for it. Nor have the validated cases for a build before 7c: its configurations end 40
 * octets sooner (7c grew compressed_lengths in place and added ocsp and ocsp_lengths), so it reads
 * the trust store's field where this file's layout keeps zeros, and its client validates nothing -
 * the once-checked verdict leaves that row out - and its init refuses the stapled case's flag. So
 * for a build before M3 step 8b, whose compressed_lengths are twelve, not twenty-four: the fields
 * after them sit 48 octets sooner there (the trust store's among them), and a validated case is the
 * current tree's alone; the cases that set none of those fields compare across the change.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "bench.h"

/* ---- The inputs: the configurations and the record sizes. */

/* The octets one records case moves a call: four records of 16 KiB. */
#define TLS_RECORD_OCTETS (64 * 1024)

/* What the engines get beyond their configuration's memory: two whole records of output room.
 * The output span is the memory's rest, and send seals no more than fits it - with the
 * configuration's minimum alone (sized for the handshake's flight, a few KiB) a 16 KiB write
 * goes out in records of that size, each its own AEAD pass and header; OpenSSL's records are
 * 16 KiB. httpasm-serve's echo mode gives the same room. */
#define TLS_OUTPUT_ROOM (2 * (5 + 16384 + 256))

/* tls_config: one handshake case's choices, for both libraries.
 *   label    the case's input label;
 *   group    the NamedGroup our client offers (and the server takes);
 *   ossl_group  OpenSSL's name for it (SSL_CTX_set1_groups_list);
 *   key      the server key's file stem in BENCH_TLS_DIR ("p256" or "rsa2048");
 *   resume   1: a resumption with a session the state holds;
 *   suite    the cipher suite (ours: its code; OpenSSL: ossl_suite);
 *   minimum  1: our engines get their configuration's memory alone (records no larger than the
 *            flight's output span), 0: TLS_OUTPUT_ROOM more (whole 16 KiB records);
 *   validate 1 (6f): both clients validate the server's chain against BENCH_TLS_DIR's root.crt for
 *            "localhost" (the key must be "chain": the only one a root vouches for);
 *   staple   1 (7c): both servers staple staple.der to the leaf's entry, and both validating
 *            clients ask for it and judge it, the end entity alone, hard (validate must be 1);
 *   tls12    1 (M3 step 9d): TLS 1.2 - both clients offer TLS 1.3 and 1.2 (as a client meeting a
 *            TLS 1.2 server does: its TLS 1.3 share made and unused), both servers speak TLS 1.2
 *            alone (ours HTTPASM_TLS_TLS12_ONLY; OpenSSL's maximum version TLS 1.2, ossl_suite12 its
 *            one suite); ours negotiates suite's TLS 1.2 twin for the key's kind, so ossl_suite12
 *            names that twin; and both clients list group2 too (P-256: RFC 8422 2.1 - an ECDSA
 *            certificate's curve must be one the client lists, which both servers check), its share
 *            not made (share_count 1);
 *   group2   tls12's second listed group (0: none), ossl_group then naming both. */
typedef struct tls_config {
    const char *label;
    uint16_t group;
    const char *ossl_group;
    const char *key;
    int resume;
    uint16_t suite;
    const char *ossl_suite;
    int minimum;
    int validate;
    int staple;
    int tls12;
    const char *ossl_suite12;
    uint16_t group2;
} tls_config;

static const tls_config handshake_configs[] = {
    { "X25519, ECDSA P-256", HTTPASM_TLS_GROUP_X25519, "X25519", "p256", 0, 0x1301, "TLS_AES_128_GCM_SHA256", 0, 0, 0, 0, NULL, 0 },
    { "X25519MLKEM768, ECDSA P-256", HTTPASM_TLS_GROUP_X25519MLKEM768, "X25519MLKEM768", "p256", 0, 0x1301,
      "TLS_AES_128_GCM_SHA256", 0, 0, 0, 0, NULL, 0 },
    { "X25519, RSA-2048", HTTPASM_TLS_GROUP_X25519, "X25519", "rsa2048", 0, 0x1301, "TLS_AES_128_GCM_SHA256", 0, 0, 0, 0, NULL, 0 },
    { "resumption, X25519", HTTPASM_TLS_GROUP_X25519, "X25519", "p256", 1, 0x1301, "TLS_AES_128_GCM_SHA256", 0, 0, 0, 0, NULL, 0 },
    /* (6f) the same chain twice: as received, then validated - the rows' difference is the
     * validation (the CA's certificate on the wire is in both) */
    { "X25519, ECDSA P-256 chain", HTTPASM_TLS_GROUP_X25519, "X25519", "chain", 0, 0x1301, "TLS_AES_128_GCM_SHA256", 0, 0, 0, 0, NULL, 0 },
    { "X25519, ECDSA P-256 chain, validated", HTTPASM_TLS_GROUP_X25519, "X25519", "chain", 0, 0x1301,
      "TLS_AES_128_GCM_SHA256", 0, 1, 0, 0, NULL, 0 },
    /* (7c) and validated with the leaf's response stapled and judged: the rows' difference from the
     * one above is the staple - its octets on the wire, and the response's judgment */
    { "X25519, ECDSA P-256 chain, validated, stapled", HTTPASM_TLS_GROUP_X25519, "X25519", "chain", 0, 0x1301,
      "TLS_AES_128_GCM_SHA256", 0, 1, 1, 0, NULL, 0 },
    /* (M3 step 9d) TLS 1.2: a full handshake with each kind of key (its ticket inside it), and a
     * resumption by that ticket - the abbreviated handshake (ours renews the ticket in it, as
     * 9b decided; OpenSSL's sends none while the ticket's key is current: ours does that work more) */
    { "TLS 1.2, X25519, ECDSA P-256", HTTPASM_TLS_GROUP_X25519, "X25519:P-256", "p256", 0, 0x1301, "TLS_AES_128_GCM_SHA256", 0,
      0, 0, 1, "ECDHE-ECDSA-AES128-GCM-SHA256", HTTPASM_TLS_GROUP_SECP256R1 },
    { "TLS 1.2, X25519, RSA-2048", HTTPASM_TLS_GROUP_X25519, "X25519:P-256", "rsa2048", 0, 0x1301, "TLS_AES_128_GCM_SHA256", 0,
      0, 0, 1, "ECDHE-RSA-AES128-GCM-SHA256", HTTPASM_TLS_GROUP_SECP256R1 },
    { "TLS 1.2 resumption, X25519", HTTPASM_TLS_GROUP_X25519, "X25519:P-256", "p256", 1, 0x1301, "TLS_AES_128_GCM_SHA256", 0, 0,
      0, 1, "ECDHE-ECDSA-AES128-GCM-SHA256", HTTPASM_TLS_GROUP_SECP256R1 },
};

static const tls_config record_configs[] = {
    { "TLS_AES_128_GCM_SHA256", HTTPASM_TLS_GROUP_X25519, "X25519", "p256", 0, 0x1301, "TLS_AES_128_GCM_SHA256", 0, 0, 0, 0, NULL, 0 },
    { "TLS_AES_256_GCM_SHA384", HTTPASM_TLS_GROUP_X25519, "X25519", "p256", 0, 0x1302, "TLS_AES_256_GCM_SHA384", 0, 0, 0, 0, NULL, 0 },
    { "TLS_CHACHA20_POLY1305_SHA256", HTTPASM_TLS_GROUP_X25519, "X25519", "p256", 0, 0x1303,
      "TLS_CHACHA20_POLY1305_SHA256", 0, 0, 0, 0, NULL, 0 },
    /* the configuration's memory alone, as src/HttpAsm/tls.asm gives a connection's engine: the
     * record size the HTTPS driver sends with (the cost of records cut to the flight's span) */
    { "TLS_AES_128_GCM_SHA256, minimum memory", HTTPASM_TLS_GROUP_X25519, "X25519", "p256", 0, 0x1301,
      "TLS_AES_128_GCM_SHA256", 1, 0, 0, 0, NULL, 0 },
    /* (M3 step 9d) TLS 1.2's records under each AEAD (an ECDSA key: the ECDHE_ECDSA twins) - RFC
     * 5288's explicit nonce and RFC 7905's IV, 5246 6.2.3.3's additional data */
    { "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", HTTPASM_TLS_GROUP_X25519, "X25519:P-256", "p256", 0, 0x1301,
      "TLS_AES_128_GCM_SHA256", 0, 0, 0, 1, "ECDHE-ECDSA-AES128-GCM-SHA256", HTTPASM_TLS_GROUP_SECP256R1 },
    { "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", HTTPASM_TLS_GROUP_X25519, "X25519:P-256", "p256", 0, 0x1302,
      "TLS_AES_256_GCM_SHA384", 0, 0, 0, 1, "ECDHE-ECDSA-AES256-GCM-SHA384", HTTPASM_TLS_GROUP_SECP256R1 },
    { "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", HTTPASM_TLS_GROUP_X25519, "X25519:P-256", "p256", 0, 0x1303,
      "TLS_CHACHA20_POLY1305_SHA256", 0, 0, 0, 1, "ECDHE-ECDSA-CHACHA20-POLY1305", HTTPASM_TLS_GROUP_SECP256R1 },
};

/* The handshake and record configurations together: the rival's states, one per config. */
#define TLS_CONFIGS (sizeof handshake_configs / sizeof handshake_configs[0] + sizeof record_configs / sizeof record_configs[0])

/* tls_dir: BENCH_TLS_DIR, or NULL. */
static const char *tls_dir;

/* read_file: a whole file into a malloc'd buffer (NUL-terminated past its length). Returns it and
 * its length in *length; NULL when it does not read. */
static uint8_t *read_file(const char *path, size_t *length)
{
    FILE *f = fopen(path, "rb");
    if (f == NULL)
        return NULL;
    uint8_t *data = NULL;
    size_t n = 0, capacity = 0;
    for (;;) {
        if (n + 1 >= capacity) {
            capacity = capacity == 0 ? 8192 : capacity * 2;
            uint8_t *grown = realloc(data, capacity);
            if (grown == NULL) {
                free(data);
                fclose(f);
                return NULL;
            }
            data = grown;
        }
        size_t got = fread(data + n, 1, capacity - n - 1, f);
        if (got == 0)
            break;
        n += got;
    }
    fclose(f);
    data[n] = 0;
    *length = n;
    return data;
}

/* ---- HttpAsm: a client and a server of one build, through memory. */

/* ours_state: one build's two engines for one case, made by its own functions (bench_state:
 * the layouts are that build's), kept across batches. The connections and the key want 64-octet
 * alignment (their record keys): they are allocated apart. */
typedef struct ours_state {
    const tls_config *config;
    httpasm_private_key *key;
    httpasm_tls13_server_config server;
    httpasm_tls13_client_config client;
    httpasm_tls13_ticket_keys tickets;
    uint8_t *certificate_buffer;
    httpasm_tls13_connection *s, *c;
    uint8_t *s_memory, *c_memory;
    uint8_t session[4096];
    size_t session_length;
    uint8_t *wire;                          /* a flight's records, opened in place */
    size_t wire_capacity;
    int connected;                          /* records cases: the connection made */
    httpasm_trust_store *trust;             /* (6f) validated cases: the root, by the build's own
                                               loader (kept for the process: every handshake's
                                               client reads it) */
    uint8_t *staple;                        /* (7c) the stapled case: staple.der, which init copies
                                               into the stapled twin (kept: read once) */
    const uint8_t *staples[2];              /* the configuration's ocsp: the leaf's, none for the CA */
    size_t staple_lengths[2];               /* its ocsp_lengths */
} ours_state;

/* The 6f functions a validated case calls, found in a build by name (the file's header: an older
 * build lacks them and still runs every other case). */
typedef httpasm_trust_store *(*trust_store_load_fn)(const char *const *paths, size_t count, int *error);
typedef int (*peer_verified_fn)(const httpasm_tls13_connection *connection, httpasm_chain_result *result);

/* The case being prepared (ours_init's input: bench_state's init takes no case). */
static const tls_config *ours_pending;

/* pump: everything `from` queued, received by `to` record by record. Returns 0, or -1 when a
 * record failed or did not come whole.
 *   b  the build; s  the state (its wire buffer); from, to  the two connections;
 *   connected  set to 1 when `to` reports CONNECTED; tickets  += the TICKET events' tickets
 *   (a client's), may be NULL - and (M3 step 9d) a TLS 1.2 client's one ticket, which comes inside
 *   the handshake: CONNECTED's HTTPASM_TLS_EVENT_SESSION, its session at index 0 until the next
 *   receive (saved for a resumption case as a TICKET's is). */
static int pump(const bench_build *b, ours_state *s, httpasm_tls13_connection *from, httpasm_tls13_connection *to,
                int *connected, int *tickets)
{
    const uint8_t *out;
    size_t n, have = 0;
    while ((n = b->api.httpasm_tls13_output(from, &out)) > 0) {
        if (have + n > s->wire_capacity)
            return -1;
        memcpy(s->wire + have, out, n);
        have += n;
        b->api.httpasm_tls13_output_done(from, n);
    }
    size_t at = 0;
    while (at < have) {
        httpasm_tls13_event e;
        int64_t k = b->api.httpasm_tls13_receive(to, s->wire + at, have - at, &e);
        if (k <= 0)
            return -1;                      /* (0: a record cut short - never, the flight is whole) */
        at += (size_t)k;
        if (e.kind == HTTPASM_TLS_EVENT_CONNECTED && connected != NULL)
            *connected = 1;
        if (e.kind == HTTPASM_TLS_EVENT_TICKET && tickets != NULL)
            *tickets += (int)e.length;
        /* (9d) a TLS 1.2 session: the ticket the handshake carried, saved before the next receive
         * moves index 0 on (a build before 9b sets no such flag: its TLS 1.2 cases have no row) */
        int session = e.kind == HTTPASM_TLS_EVENT_CONNECTED && (e.flags & HTTPASM_TLS_EVENT_SESSION) != 0;
        if (session && tickets != NULL)
            *tickets += 1;
        if ((e.kind == HTTPASM_TLS_EVENT_TICKET || session) && s->config->resume && s->session_length == 0) {
            int64_t m = b->api.httpasm_tls13_session_save(to, 0, s->session, sizeof s->session);
            if (m > 0)
                s->session_length = (size_t)m;
        }
    }
    return 0;
}

/* ours_handshake: one whole handshake of the state's two engines (both started, the flights
 * pumped until both report CONNECTED, the tickets taken by the client); the connections kept
 * when `keep` (a records case's), else wiped. Returns 0, or -1 when it failed.
 *   resume  offer the state's session (it must hold one). */
static int ours_handshake(const bench_build *b, ours_state *s, int resume, int keep)
{
    if (b->api.httpasm_tls13_server_init(s->s, &s->server, s->s_memory, s->server.memory + (s->config->minimum ? 0 : TLS_OUTPUT_ROOM)) != 0)
        return -1;
    httpasm_tls13_client_options options;
    memset(&options, 0, sizeof options);
    options.server_name = "localhost";
    options.server_name_length = 9;
    if (resume) {
        options.session = s->session;
        options.session_length = s->session_length;
    }
    if (b->api.httpasm_tls13_client_init(s->c, &s->client, s->c_memory, s->client.memory + (s->config->minimum ? 0 : TLS_OUTPUT_ROOM), &options) != 0) {
        b->api.httpasm_tls13_wipe(s->s);
        return -1;
    }
    int s_done = 0, c_done = 0, tickets = 0, failed = 0;
    for (int round = 0; round < 6 && !(s_done && c_done && tickets > 0) && !failed; round++) {
        failed = pump(b, s, s->c, s->s, &s_done, NULL) != 0 || pump(b, s, s->s, s->c, &c_done, &tickets) != 0;
    }
    if (!keep || failed) {
        b->api.httpasm_tls13_wipe(s->s);
        b->api.httpasm_tls13_wipe(s->c);
    }
    return failed || !s_done || !c_done ? -1 : 0;
}

/* ours_init: a bench_state_init - the build's key, chain, configurations and ticket key for
 * ours_pending's case, the connections' memory, and for a resumption the session one full
 * handshake leaves. Returns 0, or -1 when the build refuses any of it (the case then has no
 * row for this build). */
static int ours_init(const bench_build *b, void *memory, size_t size)
{
    (void)size;
    ours_state *s = memory;
    s->config = ours_pending;
    char path[512];
    size_t key_length, chain_length;
    snprintf(path, sizeof path, "%s/%s.key", tls_dir, s->config->key);
    uint8_t *key_text = read_file(path, &key_length);
    snprintf(path, sizeof path, "%s/%s.crt", tls_dir, s->config->key);
    uint8_t *chain_text = read_file(path, &chain_length);
    s->key = aligned_alloc(64, (sizeof *s->key + 63) / 64 * 64);
    if (key_text == NULL || chain_text == NULL || s->key == NULL || b->api.httpasm_private_key_load(s->key, key_text, key_length) <= 0)
        return -1;
    const uint8_t *certificates[4];
    size_t lengths[4], count = 0, capacity = 0;
    b->api.httpasm_pem_certificates(chain_text, chain_length, NULL, &capacity, NULL, NULL, &count);
    uint8_t *der = malloc(capacity == 0 ? 1 : capacity);
    count = 4;
    if (der == NULL || b->api.httpasm_pem_certificates(chain_text, chain_length, der, &capacity, certificates, lengths, &count) != 0)
        return -1;
    /* the server: the case's group and suite alone (so both libraries negotiate the same),
     * two tickets after a full handshake as OpenSSL sends */
    uint8_t name[16], secret[32];
    if (b->api.httpasm_tls_random(NULL, name, sizeof name) != 0 || b->api.httpasm_tls_random(NULL, secret, sizeof secret) != 0
        || b->api.httpasm_tls13_ticket_keys_add(&s->tickets, name, secret) != 0)
        return -1;
    s->server.key = s->key;
    s->server.random = b->api.httpasm_tls_random;
    s->server.time = b->api.httpasm_tls_time;
    s->server.groups[0] = s->config->group;
    s->server.group_count = 1;
    s->server.suites[0] = s->config->suite;
    s->server.suite_count = 1;
    s->server.tickets = 2;
    s->server.ticket_keys = &s->tickets;
    /* (9d) a TLS 1.2 case: the server speaks TLS 1.2 alone (its one ticket goes inside the
     * handshake: tickets' count is TLS 1.3's); a build without the flag refuses it in config_init,
     * and the case has no row for it */
    if (s->config->tls12)
        s->server.flags |= HTTPASM_TLS_TLS12_ONLY;
    if (s->config->staple) {
        /* (7c) the leaf's response, stapled to a client that asks (init reads it, checks it is a
         * successful OCSPResponse and builds the stapled twin: the -3 below sizes the buffer for
         * both messages) */
        snprintf(path, sizeof path, "%s/staple.der", tls_dir);
        size_t staple_length;
        s->staple = read_file(path, &staple_length);
        if (s->staple == NULL || count != 2) {
            fprintf(stderr, "bench: tls: %s does not read: the stapled case has no row\n", path);
            return -1;
        }
        s->staples[0] = s->staple;
        s->staple_lengths[0] = staple_length;
        s->staples[1] = NULL;                   /* the CA: no response of its own */
        s->staple_lengths[1] = 0;
        s->server.ocsp = s->staples;
        s->server.ocsp_lengths = s->staple_lengths;
    }
    int r = b->api.httpasm_tls13_server_config_init(&s->server, certificates, lengths, count, NULL, 0);
    if (r == -3) {
        s->certificate_buffer = malloc(s->server.certificate_length);
        r = s->certificate_buffer == NULL ? -1
                                          : b->api.httpasm_tls13_server_config_init(&s->server, certificates, lengths, count,
                                                                                     s->certificate_buffer,
                                                                                     s->server.certificate_length);
    }
    if (r != 0)
        return -1;
    /* the client: the same group (its one share) and suite, a clock for its sessions (and, when
     * it validates, the time it validates at) */
    s->client.random = b->api.httpasm_tls_random;
    s->client.time = b->api.httpasm_tls_time;
    s->client.groups[0] = s->config->group;
    s->client.group_count = 1;
    if (s->config->group2 != 0) {
        /* (9d) listed, not shared: the server's ECDSA key's curve among the client's groups (RFC
         * 8422 2.1), its ECDHE still the first group's */
        s->client.groups[1] = s->config->group2;
        s->client.group_count = 2;
    }
    s->client.share_count = 1;
    s->client.suites[0] = s->config->suite;
    s->client.suite_count = 1;
    peer_verified_fn verified = NULL;
    if (s->config->validate) {
        /* (6f) the root as the client's one anchor, read by the build's own loader; a build
         * without the validation has no row (its client could only skip the work) */
        trust_store_load_fn load;
        *(void **)&load = dlsym(b->handle, "httpasm_trust_store_load");
        *(void **)&verified = dlsym(b->handle, "httpasm_tls13_peer_verified");
        if (load == NULL || verified == NULL) {
            fprintf(stderr, "bench: tls: build %s validates no chain in its engine: the validated case has no row for it\n", b->name);
            return -1;
        }
        snprintf(path, sizeof path, "%s/root.crt", tls_dir);
        const char *paths[1] = { path };
        int error = 0;
        s->trust = load(paths, 1, &error);
        if (s->trust == NULL || s->trust->count != 1) {
            fprintf(stderr, "bench: tls: %s does not load as one anchor (%d): the validated case has no row\n", path, error);
            return -1;
        }
        s->client.trust = s->trust;
        if (s->config->staple) {
            /* (7c) ask for the server's staple and judge it: the end entity alone, hard (a missing
             * or unsatisfactory staple ends the handshake) */
            s->client.flags |= HTTPASM_TLS_STATUS_REQUEST;
            s->client.revocation = HTTPASM_REVOCATION_END_ENTITY;
        }
    }
    if (b->api.httpasm_tls13_client_config_init(&s->client, NULL, NULL, 0, NULL, 0) != 0) {
        if (s->config->staple)
            fprintf(stderr, "bench: tls: build %s does not staple: the stapled case has no row for it\n", b->name);
        return -1;
    }
    s->s = aligned_alloc(64, (sizeof *s->s + 63) / 64 * 64);
    s->c = aligned_alloc(64, (sizeof *s->c + 63) / 64 * 64);
    s->s_memory = malloc(s->server.memory + TLS_OUTPUT_ROOM);
    s->c_memory = malloc(s->client.memory + TLS_OUTPUT_ROOM);
    s->wire_capacity = 256 * 1024;
    s->wire = malloc(s->wire_capacity);
    if (s->s == NULL || s->c == NULL || s->s_memory == NULL || s->c_memory == NULL || s->wire == NULL)
        return -1;
    memset(s->s, 0, sizeof *s->s);
    memset(s->c, 0, sizeof *s->c);
    /* (9d) a TLS 1.2 case's version, once: both engines report 0x0303 after a handshake (a server
     * that negotiated TLS 1.3 after all would time the wrong protocol); a build without
     * httpasm_tls13_version (before 9b) has no row - found by name, as the validated case's calls */
    if (s->config->tls12) {
        int (*version)(const httpasm_tls13_connection *);
        *(void **)&version = dlsym(b->handle, "httpasm_tls13_version");
        if (version == NULL || ours_handshake(b, s, 0, 1) != 0)
            return -1;
        int server_version = version(s->s), client_version = version(s->c);
        b->api.httpasm_tls13_wipe(s->s);
        b->api.httpasm_tls13_wipe(s->c);
        s->session_length = 0;                  /* (a resumption's session is the block below's) */
        if (server_version != 0x0303 || client_version != 0x0303) {
            fprintf(stderr, "bench: tls: the build negotiated %04x/%04x, not TLS 1.2: the case has no row for it\n", server_version,
                    client_version);
            return -1;
        }
    }
    /* a resumption's session: one full handshake's first ticket (pump saves it); then one
     * resumption, kept to see that the session was taken (a full handshake would cost more and
     * pass for one) */
    if (s->config->resume) {
        if (ours_handshake(b, s, 0, 0) != 0 || s->session_length == 0 || ours_handshake(b, s, 1, 1) != 0)
            return -1;
        int resumed = b->api.httpasm_tls13_resumed(s->c, NULL);
        b->api.httpasm_tls13_wipe(s->s);
        b->api.httpasm_tls13_wipe(s->c);
        if (resumed <= 0) {
            fprintf(stderr, "bench: tls: the build's client did not resume: the resumption case has no row for it\n");
            return -1;
        }
    }
    /* (6f) a validated case's verdict, once: the engine reports the path it built (1), not a
     * handshake that went through without judging the chain */
    if (s->config->validate) {
        if (ours_handshake(b, s, 0, 1) != 0)
            return -1;
        httpasm_chain_result result;
        int answer = verified(s->c, &result);
        b->api.httpasm_tls13_wipe(s->s);
        b->api.httpasm_tls13_wipe(s->c);
        if (answer != 1 || result.length != 2) {
            fprintf(stderr, "bench: tls: the build's client did not validate the chain (%d, a path of %u): no row for it\n", answer,
                    result.length);
            return -1;
        }
        /* (7c) and the stapled case's end entity took its status from the staple (path.ocsp 0: the
         * leaf's response, the first and only staple) - a handshake that never judged it would
         * pass for a fast one */
        if (s->config->staple && result.path.ocsp != 0) {
            fprintf(stderr, "bench: tls: the build's client did not judge the staple (path.ocsp %d): no row for it\n",
                    result.path.ocsp);
            return -1;
        }
    }
    free(key_text);
    free(chain_text);
    return 0;
}

/* ours_state_of: the build's state for a case (made on the first call). Returns it, or NULL. */
static ours_state *ours_state_of(const bench_build *b, const bench_case *c)
{
    ours_pending = c->state;
    return bench_state(b, c, sizeof(ours_state), ours_init);
}

/* bench_tls_handshake: `calls` whole handshakes (bench_batch). */
static void bench_tls_handshake(const bench_build *b, const bench_case *c, long calls)
{
    ours_state *s = ours_state_of(b, c);
    if (s == NULL)
        return;
    size_t total = 0;
    for (long i = 0; i < calls; i++)
        total += (size_t)(ours_handshake(b, s, s->config->resume, 0) == 0);
    bench_sink = total;
}

/* bench_tls_records: `calls` times, 64 KiB sealed by the server into 16 KiB records and opened by
 * the client, on the state's connection (made by the first batch) (bench_batch). */
static void bench_tls_records(const bench_build *b, const bench_case *c, long calls)
{
    ours_state *s = ours_state_of(b, c);
    if (s == NULL)
        return;
    if (!s->connected) {
        if (ours_handshake(b, s, 0, 1) != 0)
            return;
        s->connected = 1;
    }
    static uint8_t data[TLS_RECORD_OCTETS];
    size_t total = 0;
    for (long i = 0; i < calls; i++) {
        size_t sent = 0;
        while (sent < sizeof data) {
            int64_t k = b->api.httpasm_tls13_send(s->s, data + sent, sizeof data - sent);
            if (k < 0)
                return;
            sent += (size_t)k;
            /* the output drained into the wire as it fills, then every record opened */
            if (pump(b, s, s->s, s->c, NULL, NULL) != 0)
                return;
        }
        total += sent;
    }
    bench_sink = total;
}

/* ---- OpenSSL's libssl, through dlopen. */

/* The opaque types, as pointers; the functions this suite calls, found by name. */
typedef struct ossl_ssl_ctx SSL_CTX;
typedef struct ossl_ssl SSL;
typedef struct ossl_bio BIO;
typedef struct ossl_bio_method BIO_METHOD;
typedef struct ossl_ssl_method SSL_METHOD;
typedef struct ossl_ssl_session SSL_SESSION;

static struct {
    const SSL_METHOD *(*TLS_method)(void);
    SSL_CTX *(*SSL_CTX_new)(const SSL_METHOD *);
    long (*SSL_CTX_ctrl)(SSL_CTX *, int, long, void *);
    int (*SSL_CTX_set_ciphersuites)(SSL_CTX *, const char *);
    int (*SSL_CTX_set_cipher_list)(SSL_CTX *, const char *);  /* (9d) TLS 1.2's suites */
    int (*SSL_CTX_use_certificate_chain_file)(SSL_CTX *, const char *);
    int (*SSL_CTX_use_PrivateKey_file)(SSL_CTX *, const char *, int);
    void (*SSL_CTX_set_verify)(SSL_CTX *, int, void *);
    SSL *(*SSL_new)(SSL_CTX *);
    void (*SSL_free)(SSL *);
    void (*SSL_set_shutdown)(SSL *, int);               /* (9d) ossl_free_pair: the session kept */
    void (*SSL_set_connect_state)(SSL *);
    void (*SSL_set_accept_state)(SSL *);
    void (*SSL_set_bio)(SSL *, BIO *, BIO *);
    int (*SSL_do_handshake)(SSL *);
    int (*SSL_read)(SSL *, void *, int);
    int (*SSL_write)(SSL *, const void *, int);
    int (*SSL_set_session)(SSL *, SSL_SESSION *);
    SSL_SESSION *(*SSL_get1_session)(SSL *);
    int (*SSL_session_reused)(const SSL *);
    int (*SSL_version)(const SSL *);                    /* (9d) a TLS 1.2 case's version, checked once */
    int (*SSL_CTX_load_verify_locations)(SSL_CTX *, const char *, const char *);  /* (6f) the root */
    int (*SSL_set1_host)(SSL *, const char *);          /* (6f) the name the leaf must hold */
    long (*SSL_get_verify_result)(const SSL *);         /* (6f) X509_V_OK: the chain validated */
    /* (7c) stapling: the status callbacks' registration, the staple in and out (SSL_ctrl), and
     * the client's judgment - 7b's path_validate rival's OCSP calls */
    long (*SSL_ctrl)(SSL *, int, long, void *);
    long (*SSL_CTX_callback_ctrl)(SSL_CTX *, int, void (*)(void));
    void *(*SSL_get_peer_cert_chain)(const SSL *);      /* STACK_OF(X509): a client's has the leaf first */
    void *(*SSL_get0_peer_certificate)(const SSL *);    /* X509 */
    SSL_CTX *(*SSL_get_SSL_CTX)(const SSL *);
    void *(*SSL_CTX_get_cert_store)(const SSL_CTX *);   /* X509_STORE: the root the client trusts */
    void *(*OPENSSL_sk_value)(const void *, int);
    void *(*CRYPTO_malloc)(size_t, const char *, int);  /* OPENSSL_malloc: OpenSSL frees the staple it is given */
    void *(*d2i_OCSP_RESPONSE)(void **, const unsigned char **, long);
    int (*OCSP_response_status)(void *);
    void *(*OCSP_response_get1_basic)(void *);
    int (*OCSP_basic_verify)(void *, void *, void *, unsigned long);
    void *(*OCSP_cert_to_id)(const void *, const void *, const void *);
    const void *(*EVP_sha256)(void);
    int (*OCSP_resp_find_status)(void *, void *, int *, int *, void **, void **, void **);
    int (*OCSP_check_validity)(void *, void *, long, long);
    void (*OCSP_RESPONSE_free)(void *);
    void (*OCSP_BASICRESP_free)(void *);
    void (*OCSP_CERTID_free)(void *);
    const BIO_METHOD *(*BIO_s_mem)(void);
    BIO *(*BIO_new)(const BIO_METHOD *);
    int (*BIO_up_ref)(BIO *);
    const char *(*OpenSSL_version)(int);
} ossl;

/* OpenSSL's constants (ssl.h, tls1.h): SSL_CTX_ctrl's commands and their values. */
#define OSSL_CTRL_SET_GROUPS_LIST 92
#define OSSL_CTRL_SET_MIN_PROTO_VERSION 123
#define OSSL_CTRL_SET_MAX_PROTO_VERSION 124
#define OSSL_TLS1_2_VERSION 0x0303
#define OSSL_TLS1_3_VERSION 0x0304
#define OSSL_FILETYPE_PEM 1
#define OSSL_VERIFY_NONE 0
#define OSSL_VERIFY_PEER 1
#define OSSL_X509_V_OK 0
/* (7c) stapling's: the SSL_CTX_set_tlsext_status_cb/_arg/_type and SSL_get/set_tlsext_status_ocsp_resp
 * macros' commands (tls1.h over ssl.h's numbers), the callbacks' answers, OCSP's codes (ocsp.h) */
#define OSSL_CTRL_SET_TLSEXT_STATUS_REQ_CB 63
#define OSSL_CTRL_SET_TLSEXT_STATUS_REQ_CB_ARG 64
#define OSSL_CTRL_SET_TLSEXT_STATUS_REQ_TYPE 65
#define OSSL_CTRL_GET_TLSEXT_STATUS_REQ_OCSP_RESP 70
#define OSSL_CTRL_SET_TLSEXT_STATUS_REQ_OCSP_RESP 71
#define OSSL_TLSEXT_STATUSTYPE_ocsp 1
/* (9d) SSL_set_shutdown's flags (ssl.h): both set, a connection counts as cleanly closed */
#define OSSL_SENT_SHUTDOWN 1
#define OSSL_RECEIVED_SHUTDOWN 2
#define OSSL_TLSEXT_ERR_OK 0
#define OSSL_TLSEXT_ERR_ALERT_FATAL 2
#define OSSL_OCSP_RESPONSE_STATUS_SUCCESSFUL 0
#define OSSL_V_OCSP_CERTSTATUS_GOOD 0

/* The rival's row name ("OpenSSL 3.0.13"). */
static char ossl_name[64];

/* (M4 step 3) libssl's handle, kept for the QUIC rows' calls (3.5's, looked up apart: a libssl
 * without them still races the other rows). */
static void *ossl_ssl_handle;

/* ossl_load: libssl.so.3 and every function above, once. Returns 0, or -1 (the reason on stderr)
 * when the machine has no OpenSSL 3: the cases then run without this rival. */
static int ossl_load(void)
{
    static int state;                       /* 0 not tried, 1 loaded, -1 absent */
    if (state != 0)
        return state > 0 ? 0 : -1;
    state = -1;
    void *ssl = dlopen("libssl.so.3", RTLD_NOW | RTLD_LOCAL);
    void *crypto = dlopen("libcrypto.so.3", RTLD_NOW | RTLD_LOCAL);
    if (ssl == NULL || crypto == NULL) {
        fprintf(stderr, "bench: tls: no libssl.so.3 (%s): the cases run without OpenSSL\n", dlerror());
        return -1;
    }
    ossl_ssl_handle = ssl;
#define OSSL_FIND(lib, name)                                                                 \
    if ((*(void **)&ossl.name = dlsym(lib, #name)) == NULL) {                                \
        fprintf(stderr, "bench: tls: libssl.so.3 lacks %s: the cases run without OpenSSL\n", #name); \
        return -1;                                                                           \
    }
    OSSL_FIND(ssl, TLS_method)
    OSSL_FIND(ssl, SSL_CTX_new)
    OSSL_FIND(ssl, SSL_CTX_ctrl)
    OSSL_FIND(ssl, SSL_CTX_set_ciphersuites)
    OSSL_FIND(ssl, SSL_CTX_set_cipher_list)
    OSSL_FIND(ssl, SSL_CTX_use_certificate_chain_file)
    OSSL_FIND(ssl, SSL_CTX_use_PrivateKey_file)
    OSSL_FIND(ssl, SSL_CTX_set_verify)
    OSSL_FIND(ssl, SSL_new)
    OSSL_FIND(ssl, SSL_free)
    OSSL_FIND(ssl, SSL_set_shutdown)
    OSSL_FIND(ssl, SSL_set_connect_state)
    OSSL_FIND(ssl, SSL_set_accept_state)
    OSSL_FIND(ssl, SSL_set_bio)
    OSSL_FIND(ssl, SSL_do_handshake)
    OSSL_FIND(ssl, SSL_read)
    OSSL_FIND(ssl, SSL_write)
    OSSL_FIND(ssl, SSL_set_session)
    OSSL_FIND(ssl, SSL_get1_session)
    OSSL_FIND(ssl, SSL_session_reused)
    OSSL_FIND(ssl, SSL_version)
    OSSL_FIND(ssl, SSL_CTX_load_verify_locations)
    OSSL_FIND(ssl, SSL_set1_host)
    OSSL_FIND(ssl, SSL_get_verify_result)
    OSSL_FIND(ssl, SSL_ctrl)
    OSSL_FIND(ssl, SSL_CTX_callback_ctrl)
    OSSL_FIND(ssl, SSL_get_peer_cert_chain)
    OSSL_FIND(ssl, SSL_get0_peer_certificate)
    OSSL_FIND(ssl, SSL_get_SSL_CTX)
    OSSL_FIND(ssl, SSL_CTX_get_cert_store)
    OSSL_FIND(crypto, OPENSSL_sk_value)
    OSSL_FIND(crypto, CRYPTO_malloc)
    OSSL_FIND(crypto, d2i_OCSP_RESPONSE)
    OSSL_FIND(crypto, OCSP_response_status)
    OSSL_FIND(crypto, OCSP_response_get1_basic)
    OSSL_FIND(crypto, OCSP_basic_verify)
    OSSL_FIND(crypto, OCSP_cert_to_id)
    OSSL_FIND(crypto, EVP_sha256)
    OSSL_FIND(crypto, OCSP_resp_find_status)
    OSSL_FIND(crypto, OCSP_check_validity)
    OSSL_FIND(crypto, OCSP_RESPONSE_free)
    OSSL_FIND(crypto, OCSP_BASICRESP_free)
    OSSL_FIND(crypto, OCSP_CERTID_free)
    OSSL_FIND(crypto, BIO_s_mem)
    OSSL_FIND(crypto, BIO_new)
    OSSL_FIND(crypto, BIO_up_ref)
    OSSL_FIND(crypto, OpenSSL_version)
#undef OSSL_FIND
    /* "OpenSSL 3.0.13 30 Jan 2024": the name and version, the date left out */
    snprintf(ossl_name, sizeof ossl_name, "%s", ossl.OpenSSL_version(0));
    char *space = strchr(ossl_name, ' ');
    if (space != NULL && (space = strchr(space + 1, ' ')) != NULL)
        *space = '\0';
    state = 1;
    return 0;
}

/* ossl_state: one case's two contexts (made once, its session for a resumption), and for a
 * records case the connected pair and the BIOs between them. */
typedef struct ossl_state {
    SSL_CTX *server, *client;
    SSL_SESSION *session;
    SSL *s, *c;
    int connected;
    int refused;                        /* 1: OpenSSL could not run the case (said once) */
    int validate;                       /* (6f) 1: each client SSL is given the host to check */
} ossl_state;

/* ossl_states: the rival's state per case (indexed by the case's config), made on first use. */
static ossl_state ossl_states[TLS_CONFIGS];

/* (7c) The stapled case's response, for OpenSSL's server, and the client's count of staples it
 * judged good (the verdict checked once before the row is timed): both status callbacks' argument. */
typedef struct ossl_staple {
    uint8_t *der;                       /* staple.der (read once) */
    size_t length;
    long judged;                        /* the client callback's good verdicts */
} ossl_staple;
static ossl_staple ossl_stapled;

/* ossl_staple_server: OpenSSL's server status callback (SSL_CTX_set_tlsext_status_cb: called for a
 * client that asked) - a copy of the response handed to the connection, which frees what it is
 * given, so each handshake staples its own copy, as nginx's and s_server's callbacks do. Returns
 * SSL_TLSEXT_ERR_OK, or _ALERT_FATAL when the copy cannot be made or taken (never here: the
 * verdict check would leave the row out).
 *   s  the server's connection; arg  the ossl_staple. */
static int ossl_staple_server(SSL *s, void *arg)
{
    ossl_staple *st = arg;
    uint8_t *copy = ossl.CRYPTO_malloc(st->length, __FILE__, __LINE__);
    if (copy == NULL)
        return OSSL_TLSEXT_ERR_ALERT_FATAL;
    memcpy(copy, st->der, st->length);
    if (ossl.SSL_ctrl(s, OSSL_CTRL_SET_TLSEXT_STATUS_REQ_OCSP_RESP, (long)st->length, copy) != 1)
        return OSSL_TLSEXT_ERR_ALERT_FATAL;   /* (the copy then OpenSSL's to leak, once) */
    return OSSL_TLSEXT_ERR_OK;
}

/* ossl_staple_client: OpenSSL's client status callback - the stapling client's flow (the file's
 * header): the stapled response decoded, its basic response's signature verified against the
 * peer's chain and the client's store (the signer, the CA, found in the chain and its own chain
 * verified to the root), the leaf's single response found under a SHA-256 CertID, good and
 * current (five minutes of leeway, no maximum age). Returns 1 (the handshake goes on) or 0 (OpenSSL
 * ends it with bad_certificate_status_response) - a missing staple 0 too, as our hard client
 * refuses one; a good verdict counted in the argument.
 *   s  the client's connection; arg  the ossl_staple. */
static int ossl_staple_client(SSL *s, void *arg)
{
    ossl_staple *st = arg;
    const unsigned char *p = NULL;
    long n = ossl.SSL_ctrl(s, OSSL_CTRL_GET_TLSEXT_STATUS_REQ_OCSP_RESP, 0, (void *)&p);
    if (p == NULL || n <= 0)
        return 0;
    void *response = ossl.d2i_OCSP_RESPONSE(NULL, &p, n), *basic = NULL, *id = NULL;
    int good = 0;
    if (response != NULL && ossl.OCSP_response_status(response) == OSSL_OCSP_RESPONSE_STATUS_SUCCESSFUL
        && (basic = ossl.OCSP_response_get1_basic(response)) != NULL) {
        void *chain = ossl.SSL_get_peer_cert_chain(s);                  /* (not counted up: borrowed) */
        void *store = ossl.SSL_CTX_get_cert_store(ossl.SSL_get_SSL_CTX(s));
        void *leaf = ossl.SSL_get0_peer_certificate(s);
        void *issuer = chain != NULL ? ossl.OPENSSL_sk_value(chain, 1) : NULL;
        int status = -1, reason = -1;
        void *revoked = NULL, *this_update = NULL, *next_update = NULL;
        good = ossl.OCSP_basic_verify(basic, chain, store, 0) == 1 && leaf != NULL && issuer != NULL
               && (id = ossl.OCSP_cert_to_id(ossl.EVP_sha256(), leaf, issuer)) != NULL
               && ossl.OCSP_resp_find_status(basic, id, &status, &reason, &revoked, &this_update, &next_update) == 1
               && status == OSSL_V_OCSP_CERTSTATUS_GOOD && ossl.OCSP_check_validity(this_update, next_update, 300, -1) == 1;
    }
    if (id != NULL)
        ossl.OCSP_CERTID_free(id);
    if (basic != NULL)
        ossl.OCSP_BASICRESP_free(basic);
    if (response != NULL)
        ossl.OCSP_RESPONSE_free(response);
    st->judged += good;
    return good;
}

/* ossl_free_pair: both SSLs freed as after a clean close - their shutdown flags set first, no
 * close_notify written (SSL_set_shutdown only sets the flags: no work a row would time). Without
 * them SSL_free takes the connection for a broken one and marks its session not resumable
 * (ssl_clear_bad_session -> SSL_CTX_remove_session): the client's session was never offered
 * again, and before M3 step 9d the resumption row timed OpenSSL's full handshakes (found then: the
 * second hello carried no pre_shared_key, in 3.0.13 and 3.5.9 alike; with the flags both resume).
 * Either may be NULL (SSL_free takes NULL).
 *   s, c  the server's and the client's SSL. */
static void ossl_free_pair(SSL *s, SSL *c)
{
    if (s != NULL)
        ossl.SSL_set_shutdown(s, OSSL_SENT_SHUTDOWN | OSSL_RECEIVED_SHUTDOWN);
    if (c != NULL)
        ossl.SSL_set_shutdown(c, OSSL_SENT_SHUTDOWN | OSSL_RECEIVED_SHUTDOWN);
    ossl.SSL_free(s);
    ossl.SSL_free(c);
}

/* ossl_pair: a server and a client SSL joined by two memory BIOs (each SSL owns a reference to
 * both: SSL_free frees them), the client given `session` when not NULL, and in a validated case
 * the host its chain must name (SSL_set1_host: OpenSSL checks it during the handshake, as our
 * client checks its server_name). Returns 0, or -1. */
static int ossl_pair(ossl_state *o, SSL **s, SSL **c, SSL_SESSION *session)
{
    *s = ossl.SSL_new(o->server);
    *c = ossl.SSL_new(o->client);
    BIO *to_server = ossl.BIO_new(ossl.BIO_s_mem());
    BIO *to_client = ossl.BIO_new(ossl.BIO_s_mem());
    if (*s == NULL || *c == NULL || to_server == NULL || to_client == NULL)
        return -1;
    if (o->validate && ossl.SSL_set1_host(*c, "localhost") != 1)
        return -1;
    ossl.BIO_up_ref(to_server);
    ossl.BIO_up_ref(to_client);
    ossl.SSL_set_bio(*s, to_server, to_client);    /* the server reads what the client wrote */
    ossl.SSL_set_bio(*c, to_client, to_server);
    ossl.SSL_set_accept_state(*s);
    ossl.SSL_set_connect_state(*c);
    if (session != NULL)
        ossl.SSL_set_session(*c, session);
    return 0;
}

/* ossl_handshake: a whole handshake of a joined pair, then the client's read that takes the
 * server's tickets. Returns 0, or -1 when it did not complete. */
static int ossl_handshake(SSL *s, SSL *c)
{
    int s_done = 0, c_done = 0;
    for (int round = 0; round < 8 && !(s_done && c_done); round++) {
        if (!c_done)
            c_done = ossl.SSL_do_handshake(c) == 1;
        if (!s_done)
            s_done = ossl.SSL_do_handshake(s) == 1;
    }
    if (!(s_done && c_done))
        return -1;
    /* the tickets the server queued: a read takes them (and wants more: -1, nothing read) */
    char byte;
    (void)ossl.SSL_read(c, &byte, 1);
    return 0;
}

/* ossl_state_of: the rival's state for a case (both contexts under its config; a resumption's
 * session from one full handshake). Returns it, or NULL when OpenSSL cannot run the config (a
 * group it lacks: the row is left out with a note). */
static ossl_state *ossl_state_of(const bench_case *c)
{
    const tls_config *config = c->state;
    /* the state's slot: the handshake configs first, then the records' */
    size_t handshakes = sizeof handshake_configs / sizeof handshake_configs[0];
    size_t index = config >= handshake_configs && config < handshake_configs + handshakes
                       ? (size_t)(config - handshake_configs)
                       : handshakes + (size_t)(config - record_configs);
    ossl_state *o = &ossl_states[index];
    if (o->server != NULL)
        return o;
    if (o->refused)
        return NULL;                        /* (said once, at the first batch) */
    o->refused = 1;                         /* until the state is whole below */
    char cert[512], key[512];
    snprintf(cert, sizeof cert, "%s/%s.crt", tls_dir, config->key);
    snprintf(key, sizeof key, "%s/%s.key", tls_dir, config->key);
    SSL_CTX *server = ossl.SSL_CTX_new(ossl.TLS_method());
    SSL_CTX *client = ossl.SSL_CTX_new(ossl.TLS_method());
    if (server == NULL || client == NULL)
        return NULL;
    SSL_CTX *both[2] = { server, client };
    for (int i = 0; i < 2; i++) {
        /* (9d) a TLS 1.2 case: the client offers TLS 1.3 and 1.2 (as ours does), the server
         * speaks TLS 1.2 alone, ossl_suite12 the one TLS 1.2 suite on both sides (OpenSSL's
         * extended master secret and renegotiation_info are on by default, as ours require) */
        long min = config->tls12 ? OSSL_TLS1_2_VERSION : OSSL_TLS1_3_VERSION;
        long max = config->tls12 && both[i] == server ? OSSL_TLS1_2_VERSION : OSSL_TLS1_3_VERSION;
        if (ossl.SSL_CTX_ctrl(both[i], OSSL_CTRL_SET_MIN_PROTO_VERSION, min, NULL) != 1
            || ossl.SSL_CTX_ctrl(both[i], OSSL_CTRL_SET_MAX_PROTO_VERSION, max, NULL) != 1
            || ossl.SSL_CTX_ctrl(both[i], OSSL_CTRL_SET_GROUPS_LIST, 0, (void *)config->ossl_group) != 1
            || ossl.SSL_CTX_set_ciphersuites(both[i], config->ossl_suite) != 1
            || (config->tls12 && ossl.SSL_CTX_set_cipher_list(both[i], config->ossl_suite12) != 1)) {
            fprintf(stderr, "bench: tls: %s refuses %s or %s: its row is left out\n", ossl_name, config->ossl_group,
                    config->tls12 ? config->ossl_suite12 : config->ossl_suite);
            return NULL;
        }
    }
    if (ossl.SSL_CTX_use_certificate_chain_file(server, cert) != 1 || ossl.SSL_CTX_use_PrivateKey_file(server, key, OSSL_FILETYPE_PEM) != 1)
        return NULL;
    if (config->validate) {
        /* (6f) the client validates: the root as its one CA (a context's store, read once, as our
         * client's trust store), every handshake failing on a chain that does not verify */
        char root[512];
        snprintf(root, sizeof root, "%s/root.crt", tls_dir);
        if (ossl.SSL_CTX_load_verify_locations(client, root, NULL) != 1)
            return NULL;
        ossl.SSL_CTX_set_verify(client, OSSL_VERIFY_PEER, NULL);
        o->validate = 1;
    } else {
        ossl.SSL_CTX_set_verify(client, OSSL_VERIFY_NONE, NULL);
    }
    if (config->staple) {
        /* (7c) the server staples (its status callback, for a client that asks), the client asks
         * (status_type ocsp) and judges (its own callback); the response read once for every case
         * (the ctrl answers are not checked: these commands only store their argument - the
         * verdict below proves the flow ran) */
        if (ossl_stapled.der == NULL) {
            char staple[512];
            snprintf(staple, sizeof staple, "%s/staple.der", tls_dir);
            ossl_stapled.der = read_file(staple, &ossl_stapled.length);
            if (ossl_stapled.der == NULL) {
                fprintf(stderr, "bench: tls: %s does not read: the stapled case has no %s row\n", staple, ossl_name);
                return NULL;
            }
        }
        (void)ossl.SSL_CTX_callback_ctrl(server, OSSL_CTRL_SET_TLSEXT_STATUS_REQ_CB, (void (*)(void))ossl_staple_server);
        (void)ossl.SSL_CTX_ctrl(server, OSSL_CTRL_SET_TLSEXT_STATUS_REQ_CB_ARG, 0, &ossl_stapled);
        (void)ossl.SSL_CTX_ctrl(client, OSSL_CTRL_SET_TLSEXT_STATUS_REQ_TYPE, OSSL_TLSEXT_STATUSTYPE_ocsp, NULL);
        (void)ossl.SSL_CTX_callback_ctrl(client, OSSL_CTRL_SET_TLSEXT_STATUS_REQ_CB, (void (*)(void))ossl_staple_client);
        (void)ossl.SSL_CTX_ctrl(client, OSSL_CTRL_SET_TLSEXT_STATUS_REQ_CB_ARG, 0, &ossl_stapled);
    }
    o->server = server;
    o->client = client;
    if (config->validate) {
        /* the verdict once, before any batch: a handshake that completed with X509_V_OK under
         * SSL_VERIFY_PEER is one whose chain and host OpenSSL validated - and (7c) in the stapled
         * case one whose client callback judged the staple good (a flow that never ran would pass
         * for a fast one) */
        SSL *s, *c;
        long judged = ossl_stapled.judged;
        if (ossl_pair(o, &s, &c, NULL) != 0 || ossl_handshake(s, c) != 0 || ossl.SSL_get_verify_result(c) != OSSL_X509_V_OK
            || (config->staple && ossl_stapled.judged != judged + 1)) {
            fprintf(stderr, "bench: tls: %s did not validate the chain%s: its row is left out\n", ossl_name,
                    config->staple ? " or judge its staple" : "");
            o->server = o->client = NULL;
            return NULL;
        }
        ossl_free_pair(s, c);
    }
    if (config->tls12) {
        /* (9d) the version once, before any batch: both sides on TLS 1.2 (a pair that met on TLS
         * 1.3 after all would time the wrong protocol) */
        SSL *s, *c;
        int fine = ossl_pair(o, &s, &c, NULL) == 0 && ossl_handshake(s, c) == 0 && ossl.SSL_version(c) == OSSL_TLS1_2_VERSION
                   && ossl.SSL_version(s) == OSSL_TLS1_2_VERSION;
        ossl_free_pair(s, c);
        if (!fine) {
            fprintf(stderr, "bench: tls: %s did not negotiate TLS 1.2 for %s: its row is left out\n", ossl_name, config->label);
            o->server = o->client = NULL;
            return NULL;
        }
    }
    if (config->resume) {
        SSL *s, *c;
        if (ossl_pair(o, &s, &c, NULL) != 0 || ossl_handshake(s, c) != 0)
            return NULL;
        o->session = ossl.SSL_get1_session(c);
        ossl_free_pair(s, c);
        if (o->session == NULL)
            return NULL;
        /* (9d) the session taken once, before any batch, as ours is checked: a client that falls
         * back to a full handshake each time would pass for a slow resumption (the batch counts only
         * resumed handshakes, but times them all) */
        int reused = ossl_pair(o, &s, &c, o->session) == 0 && ossl_handshake(s, c) == 0 && ossl.SSL_session_reused(c) == 1;
        ossl_free_pair(s, c);
        if (!reused) {
            fprintf(stderr, "bench: tls: %s did not resume its session for %s: its row is left out\n", ossl_name, config->label);
            o->server = o->client = NULL;
            return NULL;
        }
    }
    o->refused = 0;
    return o;
}

/* ossl_handshakes: `calls` whole handshakes by OpenSSL (a bench_rival's batch). */
static void ossl_handshakes(const bench_build *b, const bench_case *c, long calls)
{
    (void)b;
    ossl_state *o = ossl_state_of(c);
    if (o == NULL)
        return;
    size_t total = 0;
    const tls_config *config = c->state;
    for (long i = 0; i < calls; i++) {
        SSL *s, *cl;
        if (ossl_pair(o, &s, &cl, o->session) != 0)
            return;
        /* a resumption counts only when the session was taken (a full handshake would cost more
         * and pass for one) */
        total += (size_t)(ossl_handshake(s, cl) == 0 && (!config->resume || ossl.SSL_session_reused(cl) == 1));
        ossl_free_pair(s, cl);
    }
    bench_sink = total;
}

/* ossl_records: `calls` times, 64 KiB written by OpenSSL's server (records of 16 KiB) and read by
 * its client, on a pair joined once (a bench_rival's batch). */
static void ossl_records(const bench_build *b, const bench_case *c, long calls)
{
    (void)b;
    ossl_state *o = ossl_state_of(c);
    if (o == NULL)
        return;
    if (!o->connected) {
        if (ossl_pair(o, &o->s, &o->c, NULL) != 0 || ossl_handshake(o->s, o->c) != 0)
            return;
        o->connected = 1;
    }
    static uint8_t data[TLS_RECORD_OCTETS], back[TLS_RECORD_OCTETS];
    size_t total = 0;
    for (long i = 0; i < calls; i++) {
        if (ossl.SSL_write(o->s, data, (int)sizeof data) != (int)sizeof data)
            return;
        size_t got = 0;
        while (got < sizeof back) {
            int k = ossl.SSL_read(o->c, back + got, (int)(sizeof back - got));
            if (k <= 0)
                return;
            got += (size_t)k;
        }
        total += got;
    }
    bench_sink = total;
}

/* ---- (M4 step 3) TLS 1.3's QUIC mode: whole handshakes as QUIC stacks drive them.
 * tls/quic_handshake/<config>: our QUIC client and server (httpasm_tls13_quic_*) against OpenSSL 3.5's interface for
 * third-party QUIC stacks (SSL_set_quic_tls_cbs), each pair talking through memory: each side's CRYPTO data handed to
 * the other at its level, every secret taken out as it comes (ours by httpasm_tls13_quic_secret after each call, as a
 * transport installs keys; OpenSSL's yield_secret callback copies each), both sides' transport parameters (the same
 * 26 octets each way) carried and copied, ALPN h3 negotiated, then the client taking the server's two tickets - the
 * TLS work a QUIC handshake costs, without QUIC's packets. The configurations: X25519 and X25519MLKEM768 with the
 * ECDSA P-256 key, and a resumption (a ticket's PSK with X25519). A build without the QUIC calls (before M4 step 3)
 * has no row; a libssl without SSL_set_quic_tls_cbs (before 3.5) leaves the rival out. */
typedef struct quic_tls_config {
    const char *label;
    uint16_t group;
    const char *ossl_group;
    int resume;
} quic_tls_config;

static const quic_tls_config quic_configs[] = {
    { "X25519, ECDSA P-256", HTTPASM_TLS_GROUP_X25519, "X25519", 0 },
    { "X25519MLKEM768, ECDSA P-256", HTTPASM_TLS_GROUP_X25519MLKEM768, "X25519MLKEM768", 0 },
    { "resumption, X25519", HTTPASM_TLS_GROUP_X25519, "X25519", 1 },
};
#define QUIC_CONFIGS (sizeof quic_configs / sizeof quic_configs[0])

/* The transport parameters both sides send (opaque to TLS; a client's and a server's of RFC 9000 18's usual size),
 * and the protocol (QUIC requires one: RFC 9001 8.1). */
static const uint8_t quic_params[26] = { 0x04, 0x04, 0x80, 0x10, 0x00, 0x00, 0x05, 0x04, 0x80, 0x04, 0x00, 0x00,
                                         0x08, 0x02, 0x40, 0x64, 0x0f, 0x08, 1, 2, 3, 4, 5, 6, 7, 8 };
static const uint8_t quic_h3[] = { 2, 'h', '3' };

/* The QUIC calls of a build, found by name (a build before M4 step 3 has none). */
typedef int (*quic_server_init_fn)(httpasm_tls13_connection *, const httpasm_tls13_server_config *, uint8_t *, size_t,
                                   const uint8_t *, size_t, const uint8_t *, size_t);
typedef int (*quic_client_init_fn)(httpasm_tls13_connection *, const httpasm_tls13_client_config *, uint8_t *, size_t,
                                   const httpasm_tls13_client_options *, const uint8_t *, size_t);
typedef int64_t (*quic_receive_fn)(httpasm_tls13_connection *, int, uint8_t *, size_t, httpasm_tls13_event *);
typedef size_t (*quic_output_fn)(const httpasm_tls13_connection *, int *, const uint8_t **);
typedef void (*quic_output_done_fn)(httpasm_tls13_connection *, size_t);
typedef int (*quic_secret_fn)(const httpasm_tls13_connection *, int, int, uint8_t *, uint32_t *);

/* quic_state: one build's QUIC client and server for one case (made by that build's functions), kept across batches. */
typedef struct quic_state {
    const quic_tls_config *config;
    httpasm_private_key *key;
    httpasm_tls13_server_config server;
    httpasm_tls13_client_config client;
    httpasm_tls13_ticket_keys tickets;
    uint8_t *certificate_buffer;
    httpasm_tls13_connection *s, *c;
    uint8_t *s_memory, *c_memory;
    uint8_t session[4096];
    size_t session_length;
    uint8_t chunk[65536];                   /* a chunk in flight, copied (the receiver reads it in place) */
    uint8_t secrets[2][48];                 /* where each side's secrets are taken to (a transport's keys' input) */
    quic_server_init_fn server_init;
    quic_client_init_fn client_init;
    quic_receive_fn receive;
    quic_output_fn output;
    quic_output_done_fn output_done;
    quic_secret_fn secret;
} quic_state;

/* The case being prepared (quic_init's input). */
static const quic_tls_config *quic_pending;

/* quic_take_secrets: the secrets a side's connection made since the last look, taken out as a transport takes them
 * (the slots in *taken: bit (level - 1) * 2 + write). */
static void quic_take_secrets(quic_state *s, httpasm_tls13_connection *c, int side, unsigned *taken)
{
    for (int level = HTTPASM_QUIC_EARLY; level <= HTTPASM_QUIC_APPLICATION; level++) {
        for (int write = 0; write <= 1; write++) {
            unsigned bit = 1u << ((level - 1) * 2 + write);
            if ((*taken & bit) == 0 && s->secret(c, level, write, s->secrets[side], NULL) > 0)
                *taken |= bit;
        }
    }
}

/* quic_move: every chunk `from` queued, given to `to` at its level, one call a chunk, its secrets taken after each; a
 * resumption case's session saved from the first TICKET event (the build's own session_save). Returns 0, or -1 when a
 * call failed. */
static int quic_move(const bench_build *b, quic_state *s, httpasm_tls13_connection *from, httpasm_tls13_connection *to, int to_side,
                     unsigned *taken, int *connected, int *tickets)
{
    int level;
    const uint8_t *out;
    size_t n;
    while ((n = s->output(from, &level, &out)) > 0) {
        if (n > sizeof s->chunk)
            return -1;
        memcpy(s->chunk, out, n);
        s->output_done(from, n);
        httpasm_tls13_event e;
        if (s->receive(to, level, s->chunk, n, &e) != (int64_t)n)
            return -1;
        quic_take_secrets(s, to, to_side, taken);
        if (e.kind == HTTPASM_TLS_EVENT_CONNECTED)
            *connected = 1;
        if (e.kind == HTTPASM_TLS_EVENT_TICKET && tickets != NULL) {
            *tickets += (int)e.length;
            if (s->config->resume && s->session_length == 0) {
                int64_t m = b->api.httpasm_tls13_session_save(to, 0, s->session, sizeof s->session);
                if (m > 0)
                    s->session_length = (size_t)m;
            }
        }
    }
    return 0;
}

/* quic_handshake: one whole QUIC handshake of the state's two engines, the client taking the server's tickets, both
 * wiped after. Returns 0, or -1. When `resumed_out` is not NULL it gets httpasm_tls13_resumed's answer first. */
static int quic_handshake(const bench_build *b, quic_state *s, int resume, int *resumed_out)
{
    if (s->server_init(s->s, &s->server, s->s_memory, s->server.memory, quic_params, sizeof quic_params, quic_h3, sizeof quic_h3) != 0)
        return -1;
    httpasm_tls13_client_options options;
    memset(&options, 0, sizeof options);
    options.server_name = "localhost";
    options.server_name_length = 9;
    if (resume) {
        options.session = s->session;
        options.session_length = s->session_length;
    }
    if (s->client_init(s->c, &s->client, s->c_memory, s->client.memory, &options, quic_params, sizeof quic_params) != 0) {
        b->api.httpasm_tls13_wipe(s->s);
        return -1;
    }
    unsigned s_taken = 0, c_taken = 0;
    quic_take_secrets(s, s->c, 1, &c_taken);    /* (a 0-RTT secret at init: none in these cases) */
    int s_done = 0, c_done = 0, tickets = 0, failed = 0;
    for (int round = 0; round < 6 && !(s_done && c_done && tickets > 0) && !failed; round++)
        failed = quic_move(b, s, s->c, s->s, 0, &s_taken, &s_done, NULL) != 0 || quic_move(b, s, s->s, s->c, 1, &c_taken, &c_done, &tickets) != 0;
    if (resumed_out != NULL)
        *resumed_out = b->api.httpasm_tls13_resumed(s->c, NULL);
    b->api.httpasm_tls13_wipe(s->s);
    b->api.httpasm_tls13_wipe(s->c);
    return failed || !s_done || !c_done || tickets == 0 ? -1 : 0;
}

/* quic_init: a bench_state_init - the build's QUIC calls, the key and certificate, the QUIC configurations (the
 * case's one group, AES-128-GCM, ALPN h3, two tickets, the ticket key), the memory, and for a resumption the session a
 * full handshake leaves, checked resumed once. Returns 0, or -1 (no row for this build). */
static int quic_init(const bench_build *b, void *memory, size_t size)
{
    (void)size;
    quic_state *s = memory;
    s->config = quic_pending;
    *(void **)&s->server_init = dlsym(b->handle, "httpasm_tls13_quic_server_init");
    *(void **)&s->client_init = dlsym(b->handle, "httpasm_tls13_quic_client_init");
    *(void **)&s->receive = dlsym(b->handle, "httpasm_tls13_quic_receive");
    *(void **)&s->output = dlsym(b->handle, "httpasm_tls13_quic_output");
    *(void **)&s->output_done = dlsym(b->handle, "httpasm_tls13_quic_output_done");
    *(void **)&s->secret = dlsym(b->handle, "httpasm_tls13_quic_secret");
    if (s->server_init == NULL || s->client_init == NULL || s->receive == NULL || s->output == NULL || s->output_done == NULL
        || s->secret == NULL) {
        fprintf(stderr, "bench: tls: build %s has no QUIC mode: the quic_handshake cases have no row for it\n", b->name);
        return -1;
    }
    char path[512];
    size_t key_length, chain_length;
    snprintf(path, sizeof path, "%s/p256.key", tls_dir);
    uint8_t *key_text = read_file(path, &key_length);
    snprintf(path, sizeof path, "%s/p256.crt", tls_dir);
    uint8_t *chain_text = read_file(path, &chain_length);
    s->key = aligned_alloc(64, (sizeof *s->key + 63) / 64 * 64);
    if (key_text == NULL || chain_text == NULL || s->key == NULL || b->api.httpasm_private_key_load(s->key, key_text, key_length) <= 0)
        return -1;
    const uint8_t *certificates[4];
    size_t lengths[4], count = 0, capacity = 0;
    b->api.httpasm_pem_certificates(chain_text, chain_length, NULL, &capacity, NULL, NULL, &count);
    uint8_t *der = malloc(capacity == 0 ? 1 : capacity);
    count = 4;
    if (der == NULL || b->api.httpasm_pem_certificates(chain_text, chain_length, der, &capacity, certificates, lengths, &count) != 0)
        return -1;
    uint8_t name[16], secret[32];
    if (b->api.httpasm_tls_random(NULL, name, sizeof name) != 0 || b->api.httpasm_tls_random(NULL, secret, sizeof secret) != 0
        || b->api.httpasm_tls13_ticket_keys_add(&s->tickets, name, secret) != 0)
        return -1;
    s->server.key = s->key;
    s->server.random = b->api.httpasm_tls_random;
    s->server.time = b->api.httpasm_tls_time;
    s->server.groups[0] = s->config->group;
    s->server.group_count = 1;
    s->server.suites[0] = 0x1301;
    s->server.suite_count = 1;
    s->server.tickets = 2;
    s->server.ticket_keys = &s->tickets;
    s->server.flags = HTTPASM_TLS_QUIC;
    s->server.alpn = quic_h3;
    s->server.alpn_length = sizeof quic_h3;
    int r = b->api.httpasm_tls13_server_config_init(&s->server, certificates, lengths, count, NULL, 0);
    if (r == -3) {
        s->certificate_buffer = malloc(s->server.certificate_length);
        r = s->certificate_buffer == NULL ? -1
                                          : b->api.httpasm_tls13_server_config_init(&s->server, certificates, lengths, count,
                                                                                     s->certificate_buffer, s->server.certificate_length);
    }
    s->client.random = b->api.httpasm_tls_random;
    s->client.time = b->api.httpasm_tls_time;
    s->client.groups[0] = s->config->group;
    s->client.group_count = 1;
    s->client.share_count = 1;
    s->client.suites[0] = 0x1301;
    s->client.suite_count = 1;
    s->client.flags = HTTPASM_TLS_QUIC;
    s->client.alpn = quic_h3;
    s->client.alpn_length = sizeof quic_h3;
    if (r != 0 || b->api.httpasm_tls13_client_config_init(&s->client, NULL, NULL, 0, NULL, 0) != 0)
        return -1;
    s->s = aligned_alloc(64, (sizeof *s->s + 63) / 64 * 64);
    s->c = aligned_alloc(64, (sizeof *s->c + 63) / 64 * 64);
    s->s_memory = malloc(s->server.memory);
    s->c_memory = malloc(s->client.memory);
    if (s->s == NULL || s->c == NULL || s->s_memory == NULL || s->c_memory == NULL)
        return -1;
    memset(s->s, 0, sizeof *s->s);
    memset(s->c, 0, sizeof *s->c);
    if (s->config->resume) {
        /* the session a full handshake leaves, then one resumption checked: a full handshake would pass for a slow
         * resumption */
        int resumed = 0;
        if (quic_handshake(b, s, 0, NULL) != 0 || s->session_length == 0 || quic_handshake(b, s, 1, &resumed) != 0 || resumed <= 0) {
            fprintf(stderr, "bench: tls: the build's QUIC client did not resume: the case has no row for it\n");
            return -1;
        }
    }
    free(key_text);
    free(chain_text);
    return 0;
}

/* bench_tls_quic_handshake: `calls` whole QUIC handshakes (bench_batch). */
static void bench_tls_quic_handshake(const bench_build *b, const bench_case *c, long calls)
{
    quic_pending = c->state;
    quic_state *s = bench_state(b, c, sizeof(quic_state), quic_init);
    if (s == NULL)
        return;
    size_t total = 0;
    for (long i = 0; i < calls; i++)
        total += (size_t)(quic_handshake(b, s, s->config->resume, NULL) == 0);
    bench_sink = total;
}

/* OpenSSL 3.5's QUIC TLS calls (no headers: the dispatch table's layout is core.h's struct ossl_dispatch_st, its ids
 * core_dispatch.h's). */
typedef struct ossl_dispatch {
    int function_id;
    void (*function)(void);
} ossl_dispatch;
#define OSSL_QUIC_CRYPTO_SEND 2001
#define OSSL_QUIC_CRYPTO_RECV_RCD 2002
#define OSSL_QUIC_CRYPTO_RELEASE_RCD 2003
#define OSSL_QUIC_YIELD_SECRET 2004
#define OSSL_QUIC_GOT_TRANSPORT_PARAMS 2005
#define OSSL_QUIC_ALERT 2006
#define OSSL_CTRL_SET_TLSEXT_HOSTNAME 55
#define OSSL_TLSEXT_NAMETYPE_host_name 0

static struct {
    int (*SSL_set_quic_tls_cbs)(SSL *, const ossl_dispatch *, void *);
    int (*SSL_set_quic_tls_transport_params)(SSL *, const unsigned char *, size_t);
    int (*SSL_set_alpn_protos)(SSL *, const unsigned char *, unsigned int);
    void (*SSL_CTX_set_alpn_select_cb)(SSL_CTX *, int (*)(SSL *, const unsigned char **, unsigned char *, const unsigned char *,
                                                            unsigned int, void *), void *);
    int (*SSL_is_init_finished)(const SSL *);
    int (*SSL_read_ex)(SSL *, void *, size_t, size_t *);
} ossl_quic;

/* One OpenSSL side of a QUIC handshake: its SSL, the streams it has received by level, the levels its last secrets
 * name, and where its yielded secrets and the peer's parameters are copied (what a stack takes). */
typedef struct ossl_quic_side {
    SSL *ssl;
    struct ossl_quic_side *peer;
    uint8_t in[4][16384];
    size_t in_length[4];
    int read_level, write_level, given_level;
    uint8_t secrets[48];
    uint8_t params[64];
    int alert;
} ossl_quic_side;

/* ossl_quic_send: crypto_send - its data at its write level, appended to the peer's stream of that level. */
static int ossl_quic_send(SSL *s, const unsigned char *buf, size_t length, size_t *consumed, void *arg)
{
    (void)s;
    ossl_quic_side *me = arg, *to = me->peer;
    if (to->in_length[me->write_level] + length > sizeof to->in[0])
        return 0;
    memcpy(to->in[me->write_level] + to->in_length[me->write_level], buf, length);
    to->in_length[me->write_level] += length;
    *consumed = length;
    return 1;
}

/* ossl_quic_receive: crypto_recv_rcd - what it has at the level it reads (0 octets: it waits). */
static int ossl_quic_receive(SSL *s, const unsigned char **buf, size_t *bytes, void *arg)
{
    (void)s;
    ossl_quic_side *me = arg;
    me->given_level = me->read_level;
    *buf = me->in[me->read_level];
    *bytes = me->in_length[me->read_level];
    return 1;
}

/* ossl_quic_release: crypto_release_rcd - the octets given taken off the level they were given at. */
static int ossl_quic_release(SSL *s, size_t bytes, void *arg)
{
    (void)s;
    ossl_quic_side *me = arg;
    size_t *length = &me->in_length[me->given_level];
    memmove(me->in[me->given_level], me->in[me->given_level] + bytes, *length - bytes);
    *length -= bytes;
    return 1;
}

/* ossl_quic_secret: yield_secret - copied out, its level the direction's current one. */
static int ossl_quic_secret(SSL *s, uint32_t level, int direction, const unsigned char *secret, size_t length, void *arg)
{
    (void)s;
    ossl_quic_side *me = arg;
    memcpy(me->secrets, secret, length < 48 ? length : 48);
    if (direction == 1)
        me->write_level = (int)level;
    else
        me->read_level = (int)level;
    return 1;
}

/* ossl_quic_params: got_transport_params - copied out. */
static int ossl_quic_params(SSL *s, const unsigned char *params, size_t length, void *arg)
{
    (void)s;
    ossl_quic_side *me = arg;
    memcpy(me->params, params, length < sizeof me->params ? length : sizeof me->params);
    return 1;
}

/* ossl_quic_alert: an alert it would send (the handshake then fails the case's check). */
static int ossl_quic_alert(SSL *s, unsigned char code, void *arg)
{
    (void)s;
    ((ossl_quic_side *)arg)->alert = code == 0 ? 256 : code;
    return 1;
}

static const ossl_dispatch ossl_quic_dispatch[] = {
    { OSSL_QUIC_CRYPTO_SEND, (void (*)(void))ossl_quic_send },
    { OSSL_QUIC_CRYPTO_RECV_RCD, (void (*)(void))ossl_quic_receive },
    { OSSL_QUIC_CRYPTO_RELEASE_RCD, (void (*)(void))ossl_quic_release },
    { OSSL_QUIC_YIELD_SECRET, (void (*)(void))ossl_quic_secret },
    { OSSL_QUIC_GOT_TRANSPORT_PARAMS, (void (*)(void))ossl_quic_params },
    { OSSL_QUIC_ALERT, (void (*)(void))ossl_quic_alert },
    { 0, NULL },
};

/* ossl_quic_select: the server's ALPN choice, h3 (offered: the client lists it alone). */
static int ossl_quic_select(SSL *s, const unsigned char **out, unsigned char *out_length, const unsigned char *in, unsigned int in_length,
                            void *arg)
{
    (void)s;
    (void)arg;
    if (in_length < 3 || in[0] != 2)
        return OSSL_TLSEXT_ERR_ALERT_FATAL;
    *out = in + 1;
    *out_length = 2;
    return OSSL_TLSEXT_ERR_OK;
}

/* The rival's QUIC states: its two contexts per case (TLS 1.3, the case's group, AES-128-GCM, the P-256 key, h3 chosen)
 * and a resumption's session; the two sides' buffers. */
typedef struct ossl_quic_state {
    SSL_CTX *server, *client;
    SSL_SESSION *session;
    int refused;
} ossl_quic_state;
static ossl_quic_state ossl_quic_states[QUIC_CONFIGS];
static ossl_quic_side ossl_quic_sides[2];

/* ossl_quic_handshake: one whole QUIC handshake of OpenSSL's two sides (the client offering `session` when not NULL),
 * the client then taking the server's tickets (SSL_read_ex of no octets, as the interface asks after the handshake),
 * both freed as cleanly closed. Returns 1 when both completed with no alert (and, resuming, the session taken), else
 * 0; `session_out` gets the client's session when not NULL. */
static int ossl_quic_handshake(ossl_quic_state *o, SSL_SESSION *session, SSL_SESSION **session_out)
{
    ossl_quic_side *s = &ossl_quic_sides[0], *c = &ossl_quic_sides[1];
    memset(s, 0, sizeof *s);
    memset(c, 0, sizeof *c);
    s->peer = c;
    c->peer = s;
    s->ssl = ossl.SSL_new(o->server);
    c->ssl = ossl.SSL_new(o->client);
    int fine = s->ssl != NULL && c->ssl != NULL;
    if (fine) {
        ossl.SSL_set_accept_state(s->ssl);
        ossl.SSL_set_connect_state(c->ssl);
        (void)ossl.SSL_ctrl(c->ssl, OSSL_CTRL_SET_TLSEXT_HOSTNAME, OSSL_TLSEXT_NAMETYPE_host_name, (void *)"localhost");
        fine = ossl_quic.SSL_set_alpn_protos(c->ssl, quic_h3, sizeof quic_h3) == 0
               && (session == NULL || ossl.SSL_set_session(c->ssl, session) == 1)
               && ossl_quic.SSL_set_quic_tls_cbs(s->ssl, ossl_quic_dispatch, s) == 1
               && ossl_quic.SSL_set_quic_tls_cbs(c->ssl, ossl_quic_dispatch, c) == 1
               && ossl_quic.SSL_set_quic_tls_transport_params(s->ssl, quic_params, sizeof quic_params) == 1
               && ossl_quic.SSL_set_quic_tls_transport_params(c->ssl, quic_params, sizeof quic_params) == 1;
    }
    for (int round = 0; fine && round < 8 && !(ossl_quic.SSL_is_init_finished(s->ssl) && ossl_quic.SSL_is_init_finished(c->ssl)); round++) {
        if (!ossl_quic.SSL_is_init_finished(c->ssl))
            (void)ossl.SSL_do_handshake(c->ssl);
        if (!ossl_quic.SSL_is_init_finished(s->ssl))
            (void)ossl.SSL_do_handshake(s->ssl);
    }
    fine = fine && ossl_quic.SSL_is_init_finished(s->ssl) && ossl_quic.SSL_is_init_finished(c->ssl) && s->alert == 0 && c->alert == 0;
    if (fine) {
        uint8_t none[1];
        size_t n;
        (void)ossl_quic.SSL_read_ex(c->ssl, none, 0, &n);  /* the tickets */
        fine = session == NULL || ossl.SSL_session_reused(c->ssl) == 1;
        if (session_out != NULL)
            *session_out = ossl.SSL_get1_session(c->ssl);
    }
    ossl_free_pair(s->ssl, c->ssl);
    return fine;
}

/* ossl_quic_state_of: the rival's state for a QUIC case (its contexts, a resumption's session from one handshake, the
 * session checked taken once). Returns it, or NULL (the row left out, said once). */
static ossl_quic_state *ossl_quic_state_of(const bench_case *c)
{
    const quic_tls_config *config = c->state;
    ossl_quic_state *o = &ossl_quic_states[config - quic_configs];
    if (o->server != NULL)
        return o;
    if (o->refused)
        return NULL;
    o->refused = 1;
    if (ossl_ssl_handle == NULL)
        return NULL;
    *(void **)&ossl_quic.SSL_set_quic_tls_cbs = dlsym(ossl_ssl_handle, "SSL_set_quic_tls_cbs");
    *(void **)&ossl_quic.SSL_set_quic_tls_transport_params = dlsym(ossl_ssl_handle, "SSL_set_quic_tls_transport_params");
    *(void **)&ossl_quic.SSL_set_alpn_protos = dlsym(ossl_ssl_handle, "SSL_set_alpn_protos");
    *(void **)&ossl_quic.SSL_CTX_set_alpn_select_cb = dlsym(ossl_ssl_handle, "SSL_CTX_set_alpn_select_cb");
    *(void **)&ossl_quic.SSL_is_init_finished = dlsym(ossl_ssl_handle, "SSL_is_init_finished");
    *(void **)&ossl_quic.SSL_read_ex = dlsym(ossl_ssl_handle, "SSL_read_ex");
    if (ossl_quic.SSL_set_quic_tls_cbs == NULL || ossl_quic.SSL_set_quic_tls_transport_params == NULL || ossl_quic.SSL_set_alpn_protos == NULL
        || ossl_quic.SSL_CTX_set_alpn_select_cb == NULL || ossl_quic.SSL_is_init_finished == NULL || ossl_quic.SSL_read_ex == NULL) {
        fprintf(stderr, "bench: tls: %s has no interface for QUIC stacks (SSL_set_quic_tls_cbs: 3.5's): the quic_handshake rows race nothing\n",
                ossl_name);
        return NULL;
    }
    char cert[512], key[512];
    snprintf(cert, sizeof cert, "%s/p256.crt", tls_dir);
    snprintf(key, sizeof key, "%s/p256.key", tls_dir);
    SSL_CTX *server = ossl.SSL_CTX_new(ossl.TLS_method()), *client = ossl.SSL_CTX_new(ossl.TLS_method());
    if (server == NULL || client == NULL)
        return NULL;
    SSL_CTX *both[2] = { server, client };
    for (int i = 0; i < 2; i++) {
        if (ossl.SSL_CTX_ctrl(both[i], OSSL_CTRL_SET_MIN_PROTO_VERSION, OSSL_TLS1_3_VERSION, NULL) != 1
            || ossl.SSL_CTX_ctrl(both[i], OSSL_CTRL_SET_GROUPS_LIST, 0, (void *)config->ossl_group) != 1
            || ossl.SSL_CTX_set_ciphersuites(both[i], "TLS_AES_128_GCM_SHA256") != 1) {
            fprintf(stderr, "bench: tls: %s refuses %s: its QUIC row is left out\n", ossl_name, config->ossl_group);
            return NULL;
        }
    }
    if (ossl.SSL_CTX_use_certificate_chain_file(server, cert) != 1 || ossl.SSL_CTX_use_PrivateKey_file(server, key, OSSL_FILETYPE_PEM) != 1)
        return NULL;
    ossl.SSL_CTX_set_verify(client, OSSL_VERIFY_NONE, NULL);
    ossl_quic.SSL_CTX_set_alpn_select_cb(server, ossl_quic_select, NULL);
    o->server = server;
    o->client = client;
    if (!ossl_quic_handshake(o, NULL, config->resume ? &o->session : NULL)
        || (config->resume && (o->session == NULL || !ossl_quic_handshake(o, o->session, NULL)))) {
        fprintf(stderr, "bench: tls: %s did not complete the QUIC handshake%s: its row is left out\n", ossl_name,
                config->resume ? " or resume" : "");
        o->server = o->client = NULL;
        return NULL;
    }
    o->refused = 0;
    return o;
}

/* ossl_quic_handshakes: `calls` whole QUIC handshakes by OpenSSL (a bench_rival's batch). */
static void ossl_quic_handshakes(const bench_build *b, const bench_case *c, long calls)
{
    (void)b;
    ossl_quic_state *o = ossl_quic_state_of(c);
    if (o == NULL)
        return;
    size_t total = 0;
    for (long i = 0; i < calls; i++)
        total += (size_t)ossl_quic_handshake(o, o->session, NULL);
    bench_sink = total;
}

static bench_rival quic_handshake_rivals[] = {
    { ossl_name, ossl_quic_handshakes },
};

static bench_rival handshake_rivals[] = {
    { ossl_name, ossl_handshakes },
};

static bench_rival record_rivals[] = {
    { ossl_name, ossl_records },
};

/* bench_suite_tls: registers the suite's cases (bench.h): nothing, with the reason on stderr,
 * without BENCH_TLS_DIR's keys; without OpenSSL, HttpAsm's rows alone. */
void bench_suite_tls(void)
{
    tls_dir = getenv("BENCH_TLS_DIR");
    if (tls_dir == NULL || tls_dir[0] == '\0') {
        fprintf(stderr, "bench: tls: no BENCH_TLS_DIR (its p256 and rsa2048 keys and certificates): the suite is skipped\n");
        return;
    }
    int rival = ossl_load() == 0;
    /* each case's rival probed now (its contexts made: ossl_state_of): an OpenSSL that cannot run
       the case - 3.0 has no X25519MLKEM768 - leaves the row out, instead of timing a batch that
       returns at once (which read as a rival millions of times faster) */
    for (size_t i = 0; i < sizeof handshake_configs / sizeof handshake_configs[0]; i++) {
        bench_case c = { "tls", "handshake", handshake_configs[i].label, NULL, 0, 0, (void *)&handshake_configs[i],
                         bench_tls_handshake, BENCH_TIERS_BEST_V1, NULL, 0, 0 };     /* (calls 0: the runner chooses) */
        if (rival && ossl_state_of(&c) != NULL) {
            c.rivals = handshake_rivals;
            c.rival_count = 1;
        }
        bench_add(&c);
    }
    for (size_t i = 0; i < sizeof record_configs / sizeof record_configs[0]; i++) {
        bench_case c = { "tls", "records", record_configs[i].label, NULL, 0, TLS_RECORD_OCTETS, (void *)&record_configs[i],
                         bench_tls_records, BENCH_TIERS_BEST_V1, NULL, 0, 0 };      /* (calls 0: the runner chooses) */
        if (rival && ossl_state_of(&c) != NULL) {
            c.rivals = record_rivals;
            c.rival_count = 1;
        }
        bench_add(&c);
    }
    /* (M4 step 3) QUIC mode's handshakes, the rival probed as above (3.5's interface, or no rival) */
    for (size_t i = 0; i < QUIC_CONFIGS; i++) {
        bench_case c = { "tls", "quic_handshake", quic_configs[i].label, NULL, 0, 0, (void *)&quic_configs[i],
                         bench_tls_quic_handshake, BENCH_TIERS_BEST_V1, NULL, 0, 0 };
        if (rival && ossl_quic_state_of(&c) != NULL) {
            c.rivals = quic_handshake_rivals;
            c.rival_count = 1;
        }
        bench_add(&c);
    }
}
