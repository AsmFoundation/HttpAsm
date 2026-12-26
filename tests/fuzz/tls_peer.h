/*
 * tls_peer.h - the TLS side of the HTTPS fuzzers (M2 step 5): client_tls.c and server_tls.c
 * compile client.c and server.c again with FUZZ_TLS defined, and these helpers put the TLS 1.3
 * engine between the harness and its socket - as the server the httpasm client meets
 * (client_tls), or as the client the httpasm server meets (server_tls). The engine is the one
 * under test elsewhere (tls_server.c, tls_client.c fuzz its parsers); here it is the well-behaved
 * peer, so whatever goes wrong is the drivers' TLS layers' doing: records cut anywhere, plaintext
 * of any shape inside them, close_notify given or not.
 *
 * Deterministic: the engine's random source is a counter (tls_peer_draw), so an input replays
 * with the same records; the key and certificate are tests/fuzz/tls_server.c's Ed25519 pair.
 */
#ifndef HTTPASM_TLS_PEER_H
#define HTTPASM_TLS_PEER_H

#include <errno.h>
#include <poll.h>
#include <stdatomic.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "fuzz.h"

/* The pair: an Ed25519 key (PKCS#8) and its self-signed certificate for "fuzz". */
static const uint8_t tls_peer_key_der[48] = {
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
    0x05, 0x55, 0x06, 0x5a, 0xde, 0x7a, 0x65, 0xe3, 0x96, 0x71, 0x53, 0x36, 0x26, 0x7d, 0x7b, 0x22,
    0xc8, 0x82, 0xde, 0x0a, 0xa2, 0xd4, 0x8a, 0xc0, 0x61, 0x68, 0xee, 0x4e, 0x6e, 0x82, 0xa8, 0x41,
};
static const uint8_t tls_peer_cert_der[312] = {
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

/* tls_peer_draw: the engines' random source, a counter's octets (thread-safe: atomic), so a
 * run's records repeat. context unused; o, n where the octets go. Returns 0. */
static int tls_peer_draw(void *context, uint8_t *o, size_t n)
{
    static _Atomic uint64_t counter;
    (void)context;
    for (size_t i = 0; i < n; i++)
        o[i] = (uint8_t)((atomic_fetch_add(&counter, 1) + 1) * 0x9E3779B97F4A7C15ull >> 56);
    return 0;
}

/* tls_peer_server_config: a server configuration under the pair (the counter's draws, the
 * protocols over ALPN as given: a ProtocolNameList's contents, or NULL), initialized into static
 * memory once per call site. Aborts if the library refuses it. */
static void tls_peer_server_config(httpasm_tls13_server_config *config, httpasm_private_key *key, uint8_t *certificate,
                                   size_t room, const uint8_t *alpn, uint32_t alpn_length)
{
    const uint8_t *chain[1] = { tls_peer_cert_der };
    size_t lengths[1] = { sizeof tls_peer_cert_der };
    FUZZ_CHECK(httpasm_private_key_load(key, tls_peer_key_der, sizeof tls_peer_key_der) == HTTPASM_KEY_ED25519, "the pair's key");
    memset(config, 0, sizeof *config);
    config->key = key;
    config->random = tls_peer_draw;
    config->alpn = alpn;
    config->alpn_length = alpn_length;
    FUZZ_CHECK(httpasm_tls13_server_config_init(config, chain, lengths, 1, certificate, room) == 0, "the server configuration");
}

/* tls_peer_client_config: a client configuration (no key: no client authentication; the
 * counter's draws; the protocols as given). Aborts if the library refuses it. */
static void tls_peer_client_config(httpasm_tls13_client_config *config, uint8_t *certificate, size_t room, const uint8_t *alpn,
                                   uint32_t alpn_length)
{
    memset(config, 0, sizeof *config);
    config->random = tls_peer_draw;
    config->alpn = alpn;
    config->alpn_length = alpn_length;
    FUZZ_CHECK(httpasm_tls13_client_config_init(config, NULL, NULL, 0, certificate, room) == 0, "the client configuration");
}

/* tls_peer_now_ms: a monotonic clock in milliseconds, for the deadlines. */
static int64_t tls_peer_now_ms(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (int64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

/* A connection's TLS side: the engine's connection and memory, and the records received and
 * not yet taken (in[0..have)). */
struct tls_peer {
    httpasm_tls13_connection c;
    uint8_t *memory;
    uint8_t in[1 << 16];
    size_t have;
    int fd;
    int connected;          /* CONNECTED came */
    int closed;             /* the peer's close_notify came */
    int failed;             /* the engine failed (its alert queued) */
};

static size_t tls_peer_take(struct tls_peer *p, uint8_t *plain, size_t *got, size_t cap);

/* tls_peer_flush: sends what the engine queued, until the deadline. While the socket is full it
 * reads too (records taken, their plaintext appended to plain[*got..cap) as tls_peer_take
 * appends it; plain NULL: kept unread in p->in), so a peer whose answers fill the other
 * direction never stalls both sides. Returns 0, or -1 when the socket refused the octets or the
 * deadline passed. */
static int tls_peer_flush(struct tls_peer *p, int64_t deadline, uint8_t *plain, size_t *got, size_t cap)
{
    const uint8_t *out;
    size_t n;
    while ((n = httpasm_tls13_output(&p->c, &out)) > 0) {
        ssize_t w = send(p->fd, out, n, MSG_NOSIGNAL | MSG_DONTWAIT);
        if (w > 0) {
            httpasm_tls13_output_done(&p->c, (size_t)w);
            continue;
        }
        if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
            int64_t left = deadline - tls_peer_now_ms();
            struct pollfd pf = { .fd = p->fd, .events = POLLOUT | (plain != NULL ? POLLIN : 0) };
            if (left <= 0)
                return -1;
            int ready = poll(&pf, 1, (int)left);
            if (ready < 0 && errno == EINTR)
                continue;                   /* libFuzzer's timer signal: wait again */
            if (ready <= 0)
                return -1;
            if ((pf.revents & POLLIN) && p->have < sizeof p->in) {
                ssize_t r = recv(p->fd, p->in + p->have, sizeof p->in - p->have, MSG_DONTWAIT);
                if (r > 0) {
                    p->have += (size_t)r;
                    tls_peer_take(p, plain, got, cap);
                }
            }
            continue;
        }
        return -1;
    }
    return 0;
}

/* tls_peer_take: the records whole in p->in through the engine: CONNECTED, CLOSED and a failure
 * noted, application data appended to plain[*got..cap) (what passes cap is dropped, counted in
 * *got all the same as far as cap). Returns the records taken. */
static size_t tls_peer_take(struct tls_peer *p, uint8_t *plain, size_t *got, size_t cap)
{
    size_t at = 0, records = 0;
    while (at < p->have && !p->failed) {
        httpasm_tls13_event e;
        int64_t k = httpasm_tls13_receive(&p->c, p->in + at, p->have - at, &e);
        if (k == 0)
            break;
        if (k < 0) {
            p->failed = 1;
            break;
        }
        at += (size_t)k;
        records++;
        if (e.kind == HTTPASM_TLS_EVENT_CONNECTED)
            p->connected = 1;
        else if (e.kind == HTTPASM_TLS_EVENT_CLOSED)
            p->closed = 1;
        else if (e.kind == HTTPASM_TLS_EVENT_DATA && plain != NULL) {
            size_t room = *got < cap ? cap - *got : 0;
            size_t take = e.length < room ? e.length : room;
            memcpy(plain + *got, e.data, take);
            *got += take;
        }
    }
    memmove(p->in, p->in + at, p->have - at);
    p->have -= at;
    return records;
}

/* tls_peer_receive: one read (waiting until the deadline), its records taken as tls_peer_take
 * takes them. Returns 1 when octets came, 0 at the socket's end (FIN or reset), -1 when the
 * deadline passed. */
static int tls_peer_receive(struct tls_peer *p, uint8_t *plain, size_t *got, size_t cap, int64_t deadline)
{
    for (;;) {
        int64_t left = deadline - tls_peer_now_ms();
        struct pollfd pf = { .fd = p->fd, .events = POLLIN };
        if (left <= 0)
            return -1;
        if (poll(&pf, 1, (int)left) <= 0)
            continue;
        ssize_t r = recv(p->fd, p->in + p->have, sizeof p->in - p->have, MSG_DONTWAIT);
        if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR))
            continue;
        if (r <= 0)
            return 0;
        p->have += (size_t)r;
        tls_peer_take(p, plain, got, cap);
        return 1;
    }
}

/* tls_peer_write: plaintext sealed in records of at most `record` octets each (1 and up: the
 * input's choice, so the peer meets every record size) and sent, reading the other direction
 * while the socket is full (tls_peer_flush). Returns 0, or -1 when the engine refused it or the
 * socket did. (Unused by h1_reads.c, which cuts its records on the wire.) */
__attribute__((unused))
static int tls_peer_write(struct tls_peer *p, const uint8_t *data, size_t n, size_t record, int64_t deadline, uint8_t *plain,
                          size_t *got, size_t cap)
{
    while (n > 0) {
        size_t piece = n < record ? n : record;
        int64_t taken = httpasm_tls13_send(&p->c, data, piece);
        if (taken < 0)
            return -1;
        const uint8_t *queued;
        if (taken == 0 || httpasm_tls13_output(&p->c, &queued) > (64u << 10)) {
            /* the output is full (or large): drained before more is sealed */
            if (tls_peer_flush(p, deadline, plain, got, cap) != 0)
                return -1;
            if (taken == 0)
                continue;
        }
        data += taken;
        n -= (size_t)taken;
    }
    return tls_peer_flush(p, deadline, plain, got, cap);
}

/* tls_peer_handshake: our flights out and the peer's in until CONNECTED (application data that
 * came in the same reads appended to plain as tls_peer_take appends it). Returns 0 once
 * connected, -1 when the engine failed, the socket ended or the deadline passed. */
static int tls_peer_handshake(struct tls_peer *p, int64_t deadline, uint8_t *plain, size_t *got, size_t cap)
{
    for (;;) {
        if (tls_peer_flush(p, deadline, plain, got, cap) != 0 || p->failed)
            return -1;
        if (p->connected)
            return 0;
        if (tls_peer_receive(p, plain, got, cap, deadline) != 1)
            return -1;
    }
}

/* tls_peer_end: wipes the engine's state and frees its memory (the socket is the caller's). */
static void tls_peer_end(struct tls_peer *p)
{
    httpasm_tls13_wipe(&p->c);
    free(p->memory);
    p->memory = NULL;
}

/* The record sizes an input's control octet picks among (two bits). */
static const size_t tls_peer_records[4] = { 16384, 1, 7, 1000 };

#endif
