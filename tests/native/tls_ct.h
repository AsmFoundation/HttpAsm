/*
 * tls_ct.h - M3 step 8b's native handshake with Certificate Transparency (stack.c, registers.c): a client of the library
 * judging a server's SCTs - transparency_tls.h's root its trust store, its RSA-2048 and P-256 logs its ct_logs (two
 * operators), its clock at TT_TIME, x25519 alone - and a server of the library sending the fixtures' end entity and CA
 * with their SCT list (the SCT twin, 8c) in the leaf's entry. tc_prepare makes both configurations and the server's
 * flight once, a counter the random source: every client init draws the same hello and private parts, so the flight
 * recorded opens again. tc_client runs the client's side anew - init, then the flight fed record by record through the
 * caller's receive (stack.c's measured call, registers.c's kept_call) - and requires the handshake complete, the chain
 * validated and both SCTs judged compliant (an RSA log's verification and a P-256 log's under the engine's validation:
 * the deepest frames CT stacks in a handshake).
 * (M3 step 9c) With tls12 set before tc_prepare the same world speaks TLS 1.2: the server HTTPASM_TLS_TLS12_ONLY asking
 * for the client's certificate (its SCT list then in the ServerHello), the client authenticating with the end entity's
 * own key and chain (its CertificateVerify under P-256), each side drawing from its own counter (the client's draws
 * apart from the server's, so a replay of the client alone draws as the recording did); the client lists P-256 after
 * x25519 (9d: the server's ECDSA key's curve, which a TLS 1.2 hello must name - RFC 8422 2.1). The recording is the whole
 * exchange: the server's flight and, after the client's answer, its ChangeCipherSpec and Finished (flight holds both);
 * the client's hello and answer are kept too (hello, answer), for tc_server's replay of the server's side.
 */
#ifndef HTTPASM_TESTS_TLS_CT_H
#define HTTPASM_TESTS_TLS_CT_H

#include <stdint.h>
#include <string.h>

#include "httpasm.h"
#include "transparency_tls.h"

/* The world one program keeps (static: the memories are large). */
typedef struct tc_world {
    httpasm_private_key key;                    /* the end entity's P-256 key */
    httpasm_trust_store store;                  /* tt_root */
    uint8_t store_room[4096];
    httpasm_ct_log logs[2];                     /* tt_log_rsa (operator 1), tt_log_p256 (operator 2) */
    httpasm_tls13_client_config client_config;
    httpasm_tls13_server_config server_config;
    uint8_t server_certificate[4096];           /* the plain message and its SCT twin */
    uint8_t client_memory[256 * 1024] __attribute__((aligned(64)));
    uint8_t server_memory[128 * 1024] __attribute__((aligned(64)));
    uint8_t flight[8192];                       /* the server's flight for the client's hello, as it came */
    uint8_t copy[8192];                         /* a fresh copy each run: records are opened in place */
    size_t flight_n;
    httpasm_tls13_connection client, server;
    int tls12;                                  /* (M3 step 9c) the TLS 1.2 world: set before tc_prepare */
    uint64_t client_draws, server_draws;        /* (TLS 1.2) each side's own counter (the configurations' contexts) */
    uint8_t client_certificate[4096];           /* (TLS 1.2) the client's Certificate message (the end entity's chain) */
    uint8_t hello[4096], answer[4096];          /* (TLS 1.2) the client's hello and its answer to the flight, recorded */
    size_t hello_n, answer_n;
} tc_world;

/* The receive a run goes through: httpasm_tls13_receive's shape. */
typedef int64_t (*tc_receive_fn)(httpasm_tls13_connection *c, uint8_t *in, size_t length, httpasm_tls13_event *event);

/* What a run does with the connection before it is wiped (registers.c: peer_ct under kept_call), or NULL. */
typedef void (*tc_after_fn)(httpasm_tls13_connection *c);

static uint64_t tc_counter;

/* tc_draw: the engines' random source, a counter's octets (reset to 0 before each client init: the same draws).
 *   context  the counter (M3 step 9c: a side's own, the TLS 1.2 world's), or NULL for the shared tc_counter;
 *   out, n  where the octets go. Returns 0. */
static int tc_draw(void *context, uint8_t *out, size_t n)
{
    uint64_t *counter = context != NULL ? (uint64_t *)context : &tc_counter;
    for (size_t i = 0; i < n; i++)
        out[i] = (uint8_t)((++*counter * 0x9E3779B97F4A7C15ull) >> 56);
    return 0;
}

/* tc_clock: both configurations' clock, at the fixtures' time (inside every validity, after both SCTs' stamps).
 *   context  unused. Returns TT_TIME in milliseconds. */
static uint64_t tc_clock(void *context)
{
    (void)context;
    return (uint64_t)TT_TIME * 1000;
}

/* tc_options: the client's options - www.example.com, the end entity's name. */
static httpasm_tls13_client_options tc_options(void)
{
    httpasm_tls13_client_options options;
    memset(&options, 0, sizeof options);
    options.server_name = "www.example.com";
    options.server_name_length = 15;
    return options;
}

/* tc_client: the client's side of the handshake - init (the counter at 0), its hello taken off, the recorded flight fed
 * record by record through receive - and, completed, the chain validated and the SCTs judged: compliant, two delivered.
 * after (when not NULL) sees the connection before it is wiped.
 * Returns the flight's octets taken when the handshake completed; -2 when init was refused, -3 when the flight ran out
 * before it completed, -4 when it ended in a cut record, -(1000 + alert) when the client failed, -9 when it completed
 * without the verdicts. */
static long tc_client(tc_world *w, tc_receive_fn receive, tc_after_fn after)
{
    httpasm_tls13_client_options options = tc_options();
    const uint8_t *queued;
    tc_counter = 0;
    w->client_draws = 0;                        /* (the TLS 1.2 world's own counter) */
    if (httpasm_tls13_client_init(&w->client, &w->client_config, w->client_memory, w->client_config.memory, &options) != 0)
        return -2;
    httpasm_tls13_output_done(&w->client, httpasm_tls13_output(&w->client, &queued));
    memcpy(w->copy, w->flight, w->flight_n);
    size_t at = 0;
    long result = -3;
    while (at < w->flight_n) {
        httpasm_tls13_event e;
        int64_t r = receive(&w->client, w->copy + at, w->flight_n - at, &e);
        if (r <= 0) {
            result = r < 0 ? -1000 - (long)e.alert : -4;
            break;
        }
        at += (size_t)r;
        if (e.kind == HTTPASM_TLS_EVENT_CONNECTED)
            result = (long)at;
    }
    if (result > 0) {
        httpasm_ct_result ct;
        if (httpasm_tls13_peer_verified(&w->client, NULL) != 1 || httpasm_tls13_peer_ct(&w->client, &ct) != 1
            || ct.verdict != HTTPASM_CT_COMPLIANT || ct.delivered != 2 || ct.why[0] != HTTPASM_SCT_VALID || ct.why[1] != HTTPASM_SCT_VALID)
            result = -9;
    }
    if (after != NULL)
        after(&w->client);
    httpasm_tls13_wipe(&w->client);
    return result;
}

/* tc_exchange12: (M3 step 9c) the TLS 1.2 world's exchange after the server's flight, both connections still live - the
 * client (its hello sent) takes the flight and answers (Certificate, ClientKeyExchange, CertificateVerify,
 * ChangeCipherSpec, Finished: recorded in answer), the server takes the answer and ends (ChangeCipherSpec, Finished:
 * appended to flight). The client draws from its own counter, so the recording is what a replay of the client draws.
 * Returns 0, or 1 when anything failed or did not fit. */
static int tc_exchange12(tc_world *w)
{
    const uint8_t *queued;
    memcpy(w->copy, w->flight, w->flight_n);     /* (records are opened in place: the flight kept as recorded) */
    for (size_t at = 0; at < w->flight_n;) {
        httpasm_tls13_event e;
        int64_t r = httpasm_tls13_receive(&w->client, w->copy + at, w->flight_n - at, &e);
        if (r <= 0)
            return 1;
        at += (size_t)r;
    }
    w->answer_n = httpasm_tls13_output(&w->client, &queued);
    if (w->answer_n == 0 || w->answer_n > sizeof w->answer || w->answer_n > sizeof w->copy)
        return 1;
    memcpy(w->answer, queued, w->answer_n);
    httpasm_tls13_output_done(&w->client, w->answer_n);
    memcpy(w->copy, w->answer, w->answer_n);
    int connected = 0;
    for (size_t at = 0; at < w->answer_n;) {
        httpasm_tls13_event e;
        int64_t r = httpasm_tls13_receive(&w->server, w->copy + at, w->answer_n - at, &e);
        if (r <= 0)
            return 1;
        at += (size_t)r;
        connected |= e.kind == HTTPASM_TLS_EVENT_CONNECTED;
    }
    size_t end_n = httpasm_tls13_output(&w->server, &queued);
    if (!connected || end_n == 0 || w->flight_n + end_n > sizeof w->flight)
        return 1;
    memcpy(w->flight + w->flight_n, queued, end_n);
    w->flight_n += end_n;
    httpasm_tls13_output_done(&w->server, end_n);
    return 0;
}

/* tc_prepare: the key, the store, the logs, both configurations; then the handshake once - the client's hello, the
 * server's flight for it (recorded) - and the client's side through httpasm_tls13_receive, which must complete with the
 * verdicts. Callable again (each tier): everything is made anew. Returns 0, or 1 when anything was refused. */
static int tc_prepare(tc_world *w)
{
    memset(&w->client_config, 0, sizeof w->client_config);
    memset(&w->server_config, 0, sizeof w->server_config);
    memset(w->logs, 0, sizeof w->logs);
    if (httpasm_private_key_load(&w->key, tt_key, sizeof tt_key) != HTTPASM_KEY_P256
        || httpasm_trust_store_init(&w->store, w->store_room, sizeof w->store_room) != 0
        || httpasm_trust_store_add(&w->store, tt_root, sizeof tt_root) != 1)
        return 1;
    const uint8_t *keys[2] = { tt_log_rsa, tt_log_p256 };
    size_t key_lengths[2] = { sizeof tt_log_rsa, sizeof tt_log_p256 };
    for (int i = 0; i < 2; i++) {
        w->logs[i].key = keys[i];
        w->logs[i].key_length = key_lengths[i];
        w->logs[i].operator_id = (uint32_t)i + 1;
        w->logs[i].state = HTTPASM_CT_LOG_USABLE;
        if (httpasm_ct_log_init(&w->logs[i]) != 0)
            return 1;
    }
    w->client_config.random = tc_draw;
    w->client_config.time = tc_clock;
    w->client_config.trust = &w->store;
    w->client_config.ct_logs = w->logs;
    w->client_config.ct_log_count = 2;
    w->client_config.groups[0] = HTTPASM_TLS_GROUP_X25519;
    w->client_config.group_count = 1;
    w->client_config.share_count = 1;
    const uint8_t *chain[2] = { tt_leaf, tt_ca };
    size_t lengths[2] = { sizeof tt_leaf, sizeof tt_ca };
    w->server_config.key = &w->key;
    w->server_config.random = tc_draw;
    w->server_config.time = tc_clock;
    w->server_config.groups[0] = HTTPASM_TLS_GROUP_X25519;
    w->server_config.group_count = 1;
    w->server_config.scts = tt_scts;
    w->server_config.scts_length = sizeof tt_scts;
    int client_failed;
    if (w->tls12) {
        /* (M3 step 9c) TLS 1.2: the server speaks it alone and asks for the client's certificate; the client
           authenticates with the end entity's key and chain; each side draws from its own counter */
        w->server_config.flags = HTTPASM_TLS_TLS12_ONLY | HTTPASM_TLS_CLIENT_AUTH_REQUEST;
        w->client_config.key = &w->key;
        w->client_config.random_context = &w->client_draws;
        w->server_config.random_context = &w->server_draws;
        w->server_draws = 0;
        /* (M3 step 9d) P-256 among the client's groups beside x25519: TLS 1.2 names the curves a client takes by
           supported_groups alone - its signature schemes bind none - so a server whose ECDSA key's curve the hello
           does not list refuses it with handshake_failure (RFC 8422 2.1, server12.asm's .key_curve). x25519 stays
           the key exchange's: the server's one group, the client's first (share_count 1: TLS 1.3's shares only) */
        w->client_config.groups[1] = HTTPASM_TLS_GROUP_SECP256R1;
        w->client_config.group_count = 2;
        client_failed = httpasm_tls13_client_config_init(&w->client_config, chain, lengths, 2, w->client_certificate,
                                                         sizeof w->client_certificate) != 0;
    } else {
        client_failed = httpasm_tls13_client_config_init(&w->client_config, NULL, NULL, 0, NULL, 0) != 0;
    }
    if (client_failed
        || w->client_config.memory > sizeof w->client_memory
        || httpasm_tls13_server_config_init(&w->server_config, chain, lengths, 2, w->server_certificate, sizeof w->server_certificate) != 0
        || w->server_config.memory > sizeof w->server_memory)
        return 1;

    /* the client's hello, then the server's flight for it, the server drawing on where the client stopped */
    httpasm_tls13_client_options options = tc_options();
    const uint8_t *queued;
    tc_counter = 0;
    w->client_draws = 0;
    if (httpasm_tls13_client_init(&w->client, &w->client_config, w->client_memory, w->client_config.memory, &options) != 0)
        return 1;
    size_t hello_n = httpasm_tls13_output(&w->client, &queued);
    if (hello_n == 0 || hello_n > sizeof w->copy || hello_n > sizeof w->hello) {
        httpasm_tls13_wipe(&w->client);
        return 1;
    }
    memcpy(w->copy, queued, hello_n);
    memcpy(w->hello, queued, hello_n);
    w->hello_n = hello_n;
    httpasm_tls13_output_done(&w->client, hello_n);
    if (!w->tls12)
        httpasm_tls13_wipe(&w->client);         /* (TLS 1.2's client lives on: it answers the flight below) */
    int failed = httpasm_tls13_server_init(&w->server, &w->server_config, w->server_memory, w->server_config.memory) != 0;
    size_t at = 0;
    while (!failed && at < hello_n) {
        httpasm_tls13_event e;
        int64_t r = httpasm_tls13_receive(&w->server, w->copy + at, hello_n - at, &e);
        failed = r <= 0;
        at += failed ? 0 : (size_t)r;
    }
    if (!failed) {
        w->flight_n = httpasm_tls13_output(&w->server, &queued);
        failed = w->flight_n == 0 || w->flight_n > sizeof w->flight;
        if (!failed) {
            memcpy(w->flight, queued, w->flight_n);
            httpasm_tls13_output_done(&w->server, w->flight_n);
        }
    }
    if (!failed && w->tls12)
        failed = tc_exchange12(w);
    httpasm_tls13_wipe(&w->server);
    httpasm_tls13_wipe(&w->client);             /* (wiping a wiped connection is harmless: zeros again) */
    if (failed)
        return 1;
    return tc_client(w, httpasm_tls13_receive, NULL) > 0 ? 0 : 1;
}

/* tc_server: (M3 step 9c, the TLS 1.2 world) the server's side anew - init (its counter at 0), the recorded hello, then
 * the client's recorded answer, through receive (stack.c's measured call): its frames over the client's
 * ClientKeyExchange (X25519) and CertificateVerify (P-256's verification), its own flight (P-256's signing, the SCT
 * list in the ServerHello) before them. Returns the answer's octets taken when the server connected; -2 when init was
 * refused, -3 when the octets ran out before it connected, -4 when they ended in a cut record, -(1000 + alert) when it
 * failed. */
static long tc_server(tc_world *w, tc_receive_fn receive)
{
    w->server_draws = 0;
    if (httpasm_tls13_server_init(&w->server, &w->server_config, w->server_memory, w->server_config.memory) != 0)
        return -2;
    long result = -3;
    for (int part = 0; part < 2 && result == -3; part++) {
        const uint8_t *octets = part == 0 ? w->hello : w->answer;
        size_t n = part == 0 ? w->hello_n : w->answer_n;
        memcpy(w->copy, octets, n);             /* (records are opened in place: a fresh copy) */
        size_t at = 0;
        while (at < n) {
            httpasm_tls13_event e;
            int64_t r = receive(&w->server, w->copy + at, n - at, &e);
            if (r <= 0) {
                result = r < 0 ? -1000 - (long)e.alert : -4;
                break;
            }
            at += (size_t)r;
            if (e.kind == HTTPASM_TLS_EVENT_CONNECTED)
                result = (long)at;
        }
        const uint8_t *queued;
        httpasm_tls13_output_done(&w->server, httpasm_tls13_output(&w->server, &queued));
    }
    httpasm_tls13_wipe(&w->server);
    return result;
}

#endif
