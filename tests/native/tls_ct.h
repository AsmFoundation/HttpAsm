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
} tc_world;

/* The receive a run goes through: httpasm_tls13_receive's shape. */
typedef int64_t (*tc_receive_fn)(httpasm_tls13_connection *c, uint8_t *in, size_t length, httpasm_tls13_event *event);

/* What a run does with the connection before it is wiped (registers.c: peer_ct under kept_call), or NULL. */
typedef void (*tc_after_fn)(httpasm_tls13_connection *c);

static uint64_t tc_counter;

/* tc_draw: the engines' random source, a counter's octets (reset to 0 before each client init: the same draws).
 *   context  unused; out, n  where the octets go. Returns 0. */
static int tc_draw(void *context, uint8_t *out, size_t n)
{
    (void)context;
    for (size_t i = 0; i < n; i++)
        out[i] = (uint8_t)((++tc_counter * 0x9E3779B97F4A7C15ull) >> 56);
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
    if (httpasm_tls13_client_config_init(&w->client_config, NULL, NULL, 0, NULL, 0) != 0
        || w->client_config.memory > sizeof w->client_memory
        || httpasm_tls13_server_config_init(&w->server_config, chain, lengths, 2, w->server_certificate, sizeof w->server_certificate) != 0
        || w->server_config.memory > sizeof w->server_memory)
        return 1;

    /* the client's hello, then the server's flight for it, the server drawing on where the client stopped */
    httpasm_tls13_client_options options = tc_options();
    const uint8_t *queued;
    tc_counter = 0;
    if (httpasm_tls13_client_init(&w->client, &w->client_config, w->client_memory, w->client_config.memory, &options) != 0)
        return 1;
    size_t hello_n = httpasm_tls13_output(&w->client, &queued);
    if (hello_n == 0 || hello_n > sizeof w->copy) {
        httpasm_tls13_wipe(&w->client);
        return 1;
    }
    memcpy(w->copy, queued, hello_n);
    httpasm_tls13_output_done(&w->client, hello_n);
    httpasm_tls13_wipe(&w->client);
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
        if (!failed)
            memcpy(w->flight, queued, w->flight_n);
    }
    httpasm_tls13_wipe(&w->server);
    if (failed)
        return 1;
    return tc_client(w, httpasm_tls13_receive, NULL) > 0 ? 0 : 1;
}

#endif
