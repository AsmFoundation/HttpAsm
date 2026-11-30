/*
 * keylog.c - the TLS key log's build-time switch (RFC 9850 1.1: the key log "MUST NOT be used in a
 * production system", and conditional compilation is "the best way to ensure that deployed
 * binaries cannot be configured to enable key logging"; docs/DESIGN.md M2 4f).
 *
 * Usage: keylog on    against a default build: both configuration inits take a keylog
 *                     callback, and a handshake between the library's own client and server
 *                     logs RFC 9850's five TLS 1.3 labels on each side, in the order the engines
 *                     make them, with the client's random and the same secret on both sides.
 *        keylog off   against the NoKeyLog configuration (HTTPASM_NO_KEYLOG): both inits refuse
 *                     a keylog callback (-1), take the same configuration without one (0), and
 *                     the handshake completes with nothing logged.
 * Exit status 0 when every check holds, 1 with a message otherwise.
 *
 * The key and certificate are tests/fuzz/tls_server.c's fuzz pair (Ed25519, "fuzz"); the random
 * source a counter, so a run is the same every time.
 */
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "httpasm.h"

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

/* One side's key log: the lines in order (the five labels a handshake makes, room for a few more). */
typedef struct book {
    int count;
    char labels[8][40];
    uint8_t randoms[8][32];
    uint8_t secrets[8][48];
    size_t lengths[8];
} book;

static book server_book, client_book;
static uint64_t counter;

/* draw: the configurations' random source, a counter's octets (the same run every time).
 *   context  unused; out, length  where the octets go. Returns 0. */
static int draw(void *context, uint8_t *out, size_t length)
{
    (void)context;
    for (size_t i = 0; i < length; i++)
        out[i] = (uint8_t)((++counter * 0x9E3779B97F4A7C15ull) >> 56);
    return 0;
}

/* note: a configuration's keylog callback (httpasm_tls_keylog_fn): the line kept in its book.
 *   context  the book; label  NUL-terminated; client_random  32 octets; secret, length  it. */
static void note(void *context, const char *label, const uint8_t client_random[32], const uint8_t *secret, size_t length)
{
    book *b = context;
    if (b->count >= 8 || length > 48 || strlen(label) >= sizeof b->labels[0])
        return;
    strcpy(b->labels[b->count], label);
    memcpy(b->randoms[b->count], client_random, 32);
    memcpy(b->secrets[b->count], secret, length);
    b->lengths[b->count] = length;
    b->count++;
}

/* pump: every record queued in `from` handed to `to`, one receive call each.
 *   from, to  the connections; connected  set when `to` reports CONNECTED.
 *   Returns 0, or -1 when `to` failed. */
static int pump(httpasm_tls13_connection *from, httpasm_tls13_connection *to, int *connected)
{
    static uint8_t in[32768];
    const uint8_t *queued;
    size_t n = httpasm_tls13_output(from, &queued);
    if (n > sizeof in)
        return -1;
    memcpy(in, queued, n);
    httpasm_tls13_output_done(from, n);
    size_t at = 0;
    while (at < n) {
        httpasm_tls13_event e;
        int64_t r = httpasm_tls13_receive(to, in + at, n - at, &e);
        if (r <= 0)
            return -1;
        if (e.kind == HTTPASM_TLS_EVENT_CONNECTED)
            *connected = 1;
        at += (size_t)r;
    }
    return 0;
}

/* fail: the message, and exit status 1. */
static int fail(const char *what)
{
    fprintf(stderr, "keylog: %s\n", what);
    return 1;
}

int main(int argc, char **argv)
{
    if (argc != 2 || (strcmp(argv[1], "on") != 0 && strcmp(argv[1], "off") != 0))
        return fail("usage: keylog on|off");
    int on = strcmp(argv[1], "on") == 0;

    static httpasm_private_key key;
    static httpasm_tls13_server_config server_config;
    static httpasm_tls13_client_config client_config;
    static uint8_t certificate[400], server_memory[64 * 1024], client_memory[96 * 1024];
    static httpasm_tls13_connection server, client;
    if (httpasm_private_key_load(&key, key_der, sizeof key_der) != HTTPASM_KEY_ED25519)
        return fail("the key does not load");
    const uint8_t *chain[1] = { cert_der };
    size_t lengths[1] = { sizeof cert_der };
    server_config.key = &key;
    server_config.random = draw;
    server_config.keylog = note;
    server_config.keylog_context = &server_book;
    client_config.random = draw;
    client_config.keylog = note;
    client_config.keylog_context = &client_book;

    int s = httpasm_tls13_server_config_init(&server_config, chain, lengths, 1, certificate, sizeof certificate);
    int c = httpasm_tls13_client_config_init(&client_config, NULL, NULL, 0, NULL, 0);
    if (!on) {
        /* the NoKeyLog build: refused while a key log is set, taken without one */
        if (s != -1 || c != -1)
            return fail("the NoKeyLog build took a key log");
        server_config.keylog = NULL;
        client_config.keylog = NULL;
        s = httpasm_tls13_server_config_init(&server_config, chain, lengths, 1, certificate, sizeof certificate);
        c = httpasm_tls13_client_config_init(&client_config, NULL, NULL, 0, NULL, 0);
    }
    if (s != 0 || c != 0)
        return fail("a configuration was refused");
    if (server_config.memory > sizeof server_memory || client_config.memory > sizeof client_memory)
        return fail("the memories are too small");
    if (httpasm_tls13_server_init(&server, &server_config, server_memory, server_config.memory) != 0
        || httpasm_tls13_client_init(&client, &client_config, client_memory, client_config.memory, NULL) != 0)
        return fail("a connection did not start");

    int client_connected = 0, server_connected = 0;
    for (int round = 0; round < 4 && !(client_connected && server_connected); round++) {
        if (pump(&client, &server, &server_connected) != 0 || pump(&server, &client, &client_connected) != 0)
            return fail("the handshake failed");
    }
    if (!client_connected || !server_connected)
        return fail("the handshake did not complete");

    if (!on) {
        if (server_book.count != 0 || client_book.count != 0)
            return fail("the NoKeyLog build logged a secret");
        printf("keylog off: both configuration inits refuse a key log; nothing logged\n");
    } else {
        static const char *const labels[5] = {
            "CLIENT_HANDSHAKE_TRAFFIC_SECRET", "SERVER_HANDSHAKE_TRAFFIC_SECRET", "CLIENT_TRAFFIC_SECRET_0",
            "SERVER_TRAFFIC_SECRET_0", "EXPORTER_SECRET",
        };
        if (server_book.count != 5 || client_book.count != 5)
            return fail("not five lines on each side");
        for (int i = 0; i < 5; i++) {
            if (strcmp(server_book.labels[i], labels[i]) != 0 || strcmp(client_book.labels[i], labels[i]) != 0)
                return fail("a label out of order");
            if (memcmp(server_book.randoms[i], client_book.randoms[i], 32) != 0)
                return fail("the client randoms differ");
            if (server_book.lengths[i] != 32 || client_book.lengths[i] != 32
                || memcmp(server_book.secrets[i], client_book.secrets[i], 32) != 0)
                return fail("the secrets differ");
        }
        printf("keylog on: five labels on each side, the same random and secrets\n");
    }
    httpasm_tls13_wipe(&client);
    httpasm_tls13_wipe(&server);
    return 0;
}
