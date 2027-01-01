/*
 * quic_peer.h - (M4 step 6b) both ends of HTTP over QUIC for the native test programs (forks.c, fallback.c, faults.c):
 * a server QUIC configuration for httpasm_server_options.quic (hq-interop and - M4 step 7c - HTTP/3, the test
 * credential, the library's thread-safe random source and clock), and a minimal client - the library's own QUIC
 * connection (httpasm_quic_connect) on a UDP socket on loopback - that makes one request and reads its answer, its own
 * timers met by poll's timeout: hq-interop's ("GET target\r\n" on a bidirectional stream, qp_get) or HTTP/3's (qp_h3:
 * its control stream, a QPACK encoder stream whose one instruction comes cut across two datagrams, and the request -
 * HEADERS encoded against QPACK's static table by hand, optionally DATA and trailers - its answer's frames read for the
 * DATA). Deterministic enough for a test: every wait is bounded, every failure an answer (never an abort), so a program
 * sweeping failures through the server (faults.c) sees the client end.
 *
 * Use: qp_setup() once (it builds the configurations; 0 or -1), then qp_server_config() for the options and qp_get() or
 * qp_h3() for each request. (2027-01-01) Or qp_visit() for a connection that stays, several of them side by side, whose streams are the program's to write (struct qp_visitor).
 * Single-threaded on the client's side (the static buffers).
 */
#ifndef HTTPASM_QUIC_PEER_H
#define HTTPASM_QUIC_PEER_H

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "httpasm.h"

/* The credential: tests/fuzz/tls_server.c's Ed25519 key and its self-signed certificate for "fuzz" (faults.c's and
 * stack.c's too): a test pair, no secret of anyone's. */
static const uint8_t qp_key_der[48] = {
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
    0x05, 0x55, 0x06, 0x5a, 0xde, 0x7a, 0x65, 0xe3, 0x96, 0x71, 0x53, 0x36, 0x26, 0x7d, 0x7b, 0x22,
    0xc8, 0x82, 0xde, 0x0a, 0xa2, 0xd4, 0x8a, 0xc0, 0x61, 0x68, 0xee, 0x4e, 0x6e, 0x82, 0xa8, 0x41,
};
static const uint8_t qp_cert_der[312] = {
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

/* hq-interop, the protocol qp_get's client offers; (M4 step 7c) "h3", qp_h3's; the server offers both, "h3" first. */
static const uint8_t qp_alpn[] = { 10, 'h', 'q', '-', 'i', 'n', 't', 'e', 'r', 'o', 'p' };
static const uint8_t qp_alpn_h3[] = { 2, 'h', '3' };
static const uint8_t qp_alpn_server[] = { 2, 'h', '3', 10, 'h', 'q', '-', 'i', 'n', 't', 'e', 'r', 'o', 'p' };

/* The configurations (built by qp_setup, read-only after it: a forked child inherits them as they are). */
static httpasm_private_key qp_key;
static httpasm_tls13_server_config qp_tls_server;
static httpasm_tls13_client_config qp_tls_client, qp_tls_client_h3;
static uint8_t qp_certificate[400];
static httpasm_quic_config qp_server, qp_client, qp_client_h3;
static httpasm_aes_gcm_key qp_token_key __attribute__((aligned(16)));
static uint8_t qp_reset_key[32];

/* qp_params: the transport parameters both ends send - an idle timeout, room for the tests' answers, 100 streams. */
static httpasm_quic_params qp_params(void)
{
    httpasm_quic_params p;
    memset(&p, 0, sizeof p);
    p.max_idle_timeout = 30000;
    p.initial_max_data = 4u << 20;
    p.initial_max_stream_data_bidi_local = 1u << 20;
    p.initial_max_stream_data_bidi_remote = 1u << 20;
    p.initial_max_stream_data_uni = 1u << 20;
    p.initial_max_streams_bidi = 100;
    p.initial_max_streams_uni = 3;
    p.present = (1ull << 0x01) | (1ull << 0x04) | (1ull << 0x05) | (1ull << 0x06) | (1ull << 0x07) | (1ull << 0x08) | (1ull << 0x09);
    return p;
}

/* qp_setup: the key loaded and both ends' TLS and QUIC configurations initialized (once: a second call does nothing).
 * Returns 0, or -1 when the library refused one (the program cannot test QUIC then). Its allocations and system calls
 * (none but getrandom's) come before any scenario a sweep counts. */
__attribute__((unused))     /* (cuts.c takes the certificate alone) */
static int qp_setup(void)
{
    static int ready;
    if (ready)
        return 0;
    const uint8_t *chain[1] = { qp_cert_der };
    size_t lengths[1] = { sizeof qp_cert_der };
    uint8_t token_octets[16];
    if (httpasm_private_key_load(&qp_key, qp_key_der, sizeof qp_key_der) != HTTPASM_KEY_ED25519)
        return -1;
    qp_tls_server.key = &qp_key;
    qp_tls_server.random = httpasm_tls_random;
    qp_tls_server.time = httpasm_tls_time;
    qp_tls_server.flags = HTTPASM_TLS_QUIC;
    qp_tls_server.alpn = qp_alpn_server;
    qp_tls_server.alpn_length = sizeof qp_alpn_server;
    qp_tls_client.random = httpasm_tls_random;
    qp_tls_client.time = httpasm_tls_time;
    qp_tls_client.flags = HTTPASM_TLS_QUIC;
    qp_tls_client.alpn = qp_alpn;
    qp_tls_client.alpn_length = sizeof qp_alpn;
    qp_tls_client_h3 = qp_tls_client;
    qp_tls_client_h3.alpn = qp_alpn_h3;
    qp_tls_client_h3.alpn_length = sizeof qp_alpn_h3;
    if (httpasm_tls13_server_config_init(&qp_tls_server, chain, lengths, 1, qp_certificate, sizeof qp_certificate) != 0
        || httpasm_tls13_client_config_init(&qp_tls_client, NULL, NULL, 0, NULL, 0) != 0
        || httpasm_tls13_client_config_init(&qp_tls_client_h3, NULL, NULL, 0, NULL, 0) != 0
        || httpasm_tls_random(NULL, token_octets, 16) != 0 || httpasm_tls_random(NULL, qp_reset_key, 32) != 0
        || httpasm_aes_gcm_init(&qp_token_key, token_octets, 16) != 0)
        return -1;
    qp_server.flags = HTTPASM_QUIC_CF_SERVER;
    qp_server.tls_server = &qp_tls_server;
    qp_server.params = qp_params();
    qp_server.random = httpasm_tls_random;
    qp_server.reset_key = qp_reset_key;
    qp_server.token_key = &qp_token_key;
    qp_client.tls_client = &qp_tls_client;
    qp_client.params = qp_params();
    qp_client.random = httpasm_tls_random;
    qp_client_h3 = qp_client;
    qp_client_h3.tls_client = &qp_tls_client_h3;
    qp_client_h3.params.initial_max_streams_uni = 16;   /* (M4 step 8b) room for the server's push streams */
    if (httpasm_quic_config_init(&qp_server) != 0 || httpasm_quic_config_init(&qp_client) != 0
        || httpasm_quic_config_init(&qp_client_h3) != 0)
        return -1;
    ready = 1;
    return 0;
}

/* qp_server_config: the server's configuration, for httpasm_server_options.quic (after qp_setup). */
__attribute__((unused))     /* (nor does it take this) */
static const httpasm_quic_config *qp_server_config(void)
{
    return &qp_server;
}

/* qp_now: CLOCK_MONOTONIC in microseconds (the client connection's clock). */
static uint64_t qp_now(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000000u + (uint64_t)t.tv_nsec / 1000u;
}

/* qp_get's answers past the body's length. */
enum {
    QP_SETUP = -1,          /* no socket, no memory, or the connection refused to start */
    QP_HANDSHAKE = -2,      /* no handshake within the time (or the connection ended before it) */
    QP_ANSWER = -3,         /* no answer within the time (or the connection ended before it) */
    QP_RESET = -4,          /* the stream was reset instead (a status other than 2xx) */
    QP_ROOM = -5,           /* a body longer than the room given */
};

/* qp_send: every burst the connection has due now, cut into its datagrams, each sent to the server (a send the kernel
 * refuses is lost, as on a network: the connection's recovery sends it again). */
static void qp_send(int fd, httpasm_quic_connection *c, const struct sockaddr *to, socklen_t to_length)
{
    static uint8_t out[65536];
    httpasm_quic_burst burst;
    for (int calls = 0; calls < 64; calls++) {
        int64_t n = httpasm_quic_send(c, out, sizeof out, qp_now(), &burst);
        if (n <= 0)
            return;
        for (uint64_t at = 0; at < (uint64_t)n; at += burst.size) {
            size_t size = (uint64_t)n - at < burst.size ? (size_t)((uint64_t)n - at) : (size_t)burst.size;
            (void)sendto(fd, out + at, size, 0, to, to_length);
        }
    }
}

/* qp_get: one hq-interop request on a new connection of its own to 127.0.0.1 (or ::1) at port: the handshake, "GET
 * target\r\n" on a bidirectional stream with its FIN, the answer read to the stream's FIN, then the connection closed
 * (NO_ERROR, one best-effort send). Every wait bounded by timeout_ms in all. Returns the body's length (copied into body,
 * capacity octets at most), or QP_* - and, with reset not NULL, the stream's reset code there on QP_RESET. */
__attribute__((unused))     /* (leftovers.c takes the configurations alone) */
static long qp_get(int ipv6, uint16_t port, const char *target, uint8_t *body, size_t capacity, int timeout_ms,
                   uint64_t *reset)
{
    static uint8_t in[65536];
    static char line[512];
    httpasm_quic_event events[64];
    int family = ipv6 ? AF_INET6 : AF_INET;
    struct sockaddr_storage local, server;
    socklen_t local_length = sizeof local, server_length;
    memset(&server, 0, sizeof server);
    if (ipv6) {
        struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)&server;
        s6->sin6_family = AF_INET6;
        s6->sin6_port = htons(port);
        s6->sin6_addr = in6addr_loopback;
        server_length = sizeof *s6;
    } else {
        struct sockaddr_in *s4 = (struct sockaddr_in *)&server;
        s4->sin_family = AF_INET;
        s4->sin_port = htons(port);
        s4->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        server_length = sizeof *s4;
    }
    int line_length = snprintf(line, sizeof line, "GET %s\r\n", target);
    int fd = socket(family, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    httpasm_quic_connection *c = aligned_alloc(16, sizeof *c);
    uint8_t *memory = malloc(qp_client.memory);
    long result = QP_SETUP;
    if (fd < 0 || c == NULL || memory == NULL || line_length <= 0 || (size_t)line_length >= sizeof line
        || connect(fd, (struct sockaddr *)&server, server_length) != 0
        || getsockname(fd, (struct sockaddr *)&local, &local_length) != 0)
        goto out_free;
    /* The path: our socket's address and port, the server's. */
    httpasm_quic_path path;
    memset(&path, 0, sizeof path);
    path.local.family = path.remote.family = (uint16_t)family;
    path.remote.port = port;
    if (ipv6) {
        path.local.port = ntohs(((struct sockaddr_in6 *)&local)->sin6_port);
        memcpy(path.local.address, &in6addr_loopback, 16);
        memcpy(path.remote.address, &in6addr_loopback, 16);
    } else {
        uint32_t loopback = htonl(INADDR_LOOPBACK);
        path.local.port = ntohs(((struct sockaddr_in *)&local)->sin_port);
        memcpy(path.local.address, &loopback, 4);
        memcpy(path.remote.address, &loopback, 4);
    }
    memset(c, 0, sizeof *c);
    if (httpasm_quic_connect(c, &qp_client, memory, qp_client.memory, &path, NULL, qp_now()) != 0)
        goto out_free;
    uint64_t end = qp_now() + (uint64_t)timeout_ms * 1000u;
    int connected = 0, ended = 0, done = 0;
    int64_t stream = -1;
    size_t got = 0;
    result = QP_HANDSHAKE;
    while (!done && !ended) {
        qp_send(fd, c, (struct sockaddr *)&server, server_length);
        uint64_t now = qp_now();
        if (now >= end)
            break;
        uint64_t deadline = httpasm_quic_deadline(c);
        uint64_t until = deadline < end ? deadline : end;
        int wait_ms = until > now ? (int)((until - now + 999) / 1000) : 0;
        struct pollfd p = { .fd = fd, .events = POLLIN };
        int ready = poll(&p, 1, wait_ms);
        if (ready < 0 && errno != EINTR)
            break;                                  /* poll refused (a fault injected): retried at once it would spin */
        int64_t count = 0;
        for (;;) {
            if (ready <= 0) {
                if (qp_now() < httpasm_quic_deadline(c))
                    break;
                count = httpasm_quic_expire(c, qp_now(), events, sizeof events / sizeof events[0]);
            } else {
                ssize_t n = recv(fd, in, sizeof in, 0);
                if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)
                    ended = 1;                      /* a datagram that cannot be read (ENOMEM): the attempt ends - its
                                                     * socket stays readable, so polling again would spin */
                if (n <= 0)
                    break;                          /* drained (EAGAIN), or the end above */
                count = httpasm_quic_receive(c, in, (size_t)n, &path, 0, qp_now(), events, sizeof events / sizeof events[0]);
            }
            if (count < 0) {
                ended = 1;
                break;
            }
            for (int64_t i = 0; i < count; i++) {
                httpasm_quic_event *e = &events[i];
                if (e->kind == HTTPASM_QUIC_EVENT_CONNECTED && !connected) {
                    connected = 1;
                    result = QP_ANSWER;
                    stream = httpasm_quic_stream_open(c, 0);
                    if (stream < 0 || httpasm_quic_stream_write(c, (uint64_t)stream, (const uint8_t *)line, (size_t)line_length, 1) != 0)
                        ended = 1;
                } else if (e->kind == HTTPASM_QUIC_EVENT_CLOSED) {
                    ended = 1;
                } else if (e->kind == HTTPASM_QUIC_EVENT_STREAM && (int64_t)e->a == stream) {
                    if (e->length > capacity - got) {
                        result = QP_ROOM;
                        ended = 1;
                        break;
                    }
                    if (e->length > 0) {
                        memcpy(body + got, e->data, e->length);
                        got += e->length;
                        (void)httpasm_quic_stream_consumed(c, e->a, e->length);
                    }
                    if (e->flags & HTTPASM_QUIC_EF_FIN) {
                        result = (long)got;
                        done = 1;
                    }
                } else if (e->kind == HTTPASM_QUIC_EVENT_STREAM_RESET && (int64_t)e->a == stream) {
                    if (reset != NULL)
                        *reset = e->b;
                    result = QP_RESET;
                    done = 1;
                }
            }
            if (ready <= 0 || done || ended)
                break;
        }
    }
    if (httpasm_quic_close(c, 0, 0, NULL, 0) == 0)
        qp_send(fd, c, (struct sockaddr *)&server, server_length);
    httpasm_quic_wipe(c);
out_free:
    if (fd >= 0)
        close(fd);
    free(memory);
    free(c);
    return result;
}

/* (M4 step 7c) HTTP/3's client side. The control stream's octets: its type (0x00) and an empty SETTINGS frame (every
 * setting at its default: QPACK's table 0, so the server's sections are the static table's - which is all it writes). The
 * encoder stream's: its type (0x02), then Set Dynamic Table Capacity 4,096 (001 and a 5-bit prefix: 0x3F, 4,065 in two
 * continuation octets) - the stream's one instruction, cut after its first octet so the server's decoder keeps the
 * rest of it waiting (the tail h3.asm grows) until the second datagram completes it. Constants: the core reads written
 * octets until they are acknowledged. */
static const uint8_t qp_h3_control[] = { 0x00, 0x04, 0x00 };
/* (M4 step 8b) qp_h3's clients allow pushes while qp_h3_push is set: MAX_PUSH_ID 63 (this constant) after the control
 * stream's SETTINGS. The server's push streams then come too, consumed unread as its control and decoder streams are;
 * the request stream's PUSH_PROMISE frames are skipped as every frame but DATA is (qp_h3_frames). */
static const uint8_t qp_h3_max_push[] = { 0x0d, 0x01, 0x3f };
static int qp_h3_push;
/* (2026-12-31) qp_h3_as: the configuration of qp_h3's clients, or NULL: qp_client_h3, who has no certificate. qp_h3_leave: a client goes as soon as this says 1,
 * its connection closed as at its end; NULL: it stays for its answer. */
static const httpasm_quic_config *qp_h3_as;
static _Atomic int *qp_h3_leave;
static const uint8_t qp_h3_encoder_first[] = { 0x02, 0x3F };
static const uint8_t qp_h3_encoder_rest[] = { 0xE1, 0x1F };

/* qp_varint: a QUIC variable-length integer (RFC 9000 16) of value at out, shortest; returns its octets. */
static size_t qp_varint(uint8_t *out, uint64_t value)
{
    if (value < 64) {
        out[0] = (uint8_t)value;
        return 1;
    }
    if (value < 16384) {
        out[0] = (uint8_t)(0x40 | (value >> 8));
        out[1] = (uint8_t)value;
        return 2;
    }
    out[0] = (uint8_t)(0x80 | (value >> 24));
    out[1] = (uint8_t)(value >> 16);
    out[2] = (uint8_t)(value >> 8);
    out[3] = (uint8_t)value;
    return 4;                                       /* (the tests' frames are under 2^30) */
}

/* qp_prefixed: a QPACK prefixed integer (RFC 9204 4.1.1) with an N-bit prefix under the given high bits; returns its
 * octets. */
static size_t qp_prefixed(uint8_t *out, uint64_t value, int prefix, uint8_t high)
{
    uint64_t max = (1u << prefix) - 1;
    if (value < max) {
        out[0] = (uint8_t)(high | value);
        return 1;
    }
    size_t n = 0;
    out[n++] = (uint8_t)(high | max);
    value -= max;
    while (value >= 128) {
        out[n++] = (uint8_t)(0x80 | (value & 0x7F));
        value >>= 7;
    }
    out[n++] = (uint8_t)value;
    return n;
}

/* qp_h3_head: a HEADERS frame of a request against QPACK's static table alone (prefix 00 00): :method (GET 17, POST 20:
 * indexed), :scheme https (23), :authority "localhost" and :path target (literals with the static name references 0 and
 * 1), and for a body its content-length (name reference 4). Returns the frame's octets at out. */
static size_t qp_h3_head(uint8_t *out, const char *target, size_t body_length)
{
    static uint8_t section[1024];
    size_t n = 0;
    section[n++] = 0x00;                            /* Required Insert Count 0 */
    section[n++] = 0x00;                            /* Base 0 */
    section[n++] = body_length > 0 ? 0xD4 : 0xD1;   /* :method POST / GET (1, T = 1, the index) */
    section[n++] = 0xD7;                            /* :scheme https */
    section[n++] = 0x50;                            /* :authority (01, N = 0, T = 1, index 0), then the value */
    n += qp_prefixed(section + n, 9, 7, 0x00);
    memcpy(section + n, "localhost", 9);
    n += 9;
    size_t target_length = strlen(target);
    section[n++] = 0x51;                            /* :path (index 1) */
    n += qp_prefixed(section + n, target_length, 7, 0x00);
    memcpy(section + n, target, target_length);
    n += target_length;
    if (body_length > 0) {
        char digits[24];
        int d = snprintf(digits, sizeof digits, "%zu", body_length);
        section[n++] = 0x54;                        /* content-length (index 4) */
        n += qp_prefixed(section + n, (uint64_t)d, 7, 0x00);
        memcpy(section + n, digits, (size_t)d);
        n += (size_t)d;
    }
    size_t at = 0;
    out[at++] = 0x01;                               /* HEADERS */
    at += qp_varint(out + at, n);
    memcpy(out + at, section, n);
    return at + n;
}

/* qp_h3_frames: the DATA frames' payloads of an HTTP/3 answer's whole stream (raw[0..length)) copied into body (capacity
 * octets at most); every other frame - HEADERS, an unknown type - skipped. Returns the body's length, QP_ROOM, or
 * QP_ANSWER for a stream that does not end on a frame's end. */
static long qp_h3_frames(const uint8_t *raw, size_t length, uint8_t *body, size_t capacity)
{
    size_t at = 0, got = 0;
    while (at < length) {
        uint64_t field[2];
        for (int f = 0; f < 2; f++) {
            if (at >= length)
                return QP_ANSWER;
            size_t size = (size_t)1 << (raw[at] >> 6);
            if (at + size > length)
                return QP_ANSWER;
            uint64_t v = raw[at] & 0x3F;
            for (size_t i = 1; i < size; i++)
                v = (v << 8) | raw[at + i];
            field[f] = v;
            at += size;
        }
        if (field[1] > length - at)
            return QP_ANSWER;
        if (field[0] == 0x00) {
            if (field[1] > capacity - got)
                return QP_ROOM;
            memcpy(body + got, raw + at, (size_t)field[1]);
            got += (size_t)field[1];
        }
        at += (size_t)field[1];
    }
    return (long)got;
}

/* qp_h3: one HTTP/3 request on a new connection of its own to 127.0.0.1 (or ::1) at port, as qp_get's: at the handshake's
 * end the control stream, the encoder stream's first part, then the request - HEADERS, and with request_body its DATA
 * and a trailer section ("x-t: 1") - with the FIN; the encoder stream's rest in the next datagram. With request_first the
 * request is written before the other two (the core sends streams in the order their data was written), so the
 * server decodes its HEADERS before any encoder instruction comes: the section's acknowledgment flush is then the
 * connection's first, the one that makes the server's decoder stream chunk (M4 step 7c: the fault program fails that
 * allocation there, where the connection's failure must stop the request it decoded - h3_section_done's H3C_FAILED
 * test). The answer's stream is read to its FIN (its octets kept, up to qp_raw's room) and its DATA copied into body.
 * Returns the body's length, or QP_* (QP_RESET with the reset's code in *reset). (Unused by the programs that make
 * hq-interop requests alone - forks.c - whose -Werror would refuse an unused static function otherwise.) */
__attribute__((unused))
static long qp_h3(int ipv6, uint16_t port, const char *target, const uint8_t *request_body, size_t request_length,
                  uint8_t *body, size_t capacity, int timeout_ms, uint64_t *reset, int request_first)
{
    static uint8_t in[65536];
    static uint8_t request[4096];
    static uint8_t raw[(1u << 20) + 4096];          /* the answer's stream: HEADERS, DATA's heads, the body */
    httpasm_quic_event events[64];
    int family = ipv6 ? AF_INET6 : AF_INET;
    struct sockaddr_storage local, server;
    socklen_t local_length = sizeof local, server_length;
    memset(&server, 0, sizeof server);
    if (ipv6) {
        struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)&server;
        s6->sin6_family = AF_INET6;
        s6->sin6_port = htons(port);
        s6->sin6_addr = in6addr_loopback;
        server_length = sizeof *s6;
    } else {
        struct sockaddr_in *s4 = (struct sockaddr_in *)&server;
        s4->sin_family = AF_INET;
        s4->sin_port = htons(port);
        s4->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        server_length = sizeof *s4;
    }
    /* The request's octets: HEADERS, then (with a body) DATA and the trailers' HEADERS ("x-t: 1": a literal with a
     * literal name, 001 N H and a 3-bit length, then the value). */
    size_t request_used = qp_h3_head(request, target, request_length);
    if (request_length > 0) {
        if (request_length > sizeof request - request_used - 32)
            return QP_SETUP;
        request[request_used++] = 0x00;             /* DATA */
        request_used += qp_varint(request + request_used, request_length);
        memcpy(request + request_used, request_body, request_length);
        request_used += request_length;
        static const uint8_t trailers[] = { 0x01, 0x08, 0x00, 0x00, 0x23, 'x', '-', 't', 0x01, '1' };
        memcpy(request + request_used, trailers, sizeof trailers);
        request_used += sizeof trailers;
    }
    int fd = socket(family, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    httpasm_quic_connection *c = aligned_alloc(16, sizeof *c);
    const httpasm_quic_config *as = qp_h3_as != NULL ? qp_h3_as : &qp_client_h3;
    uint8_t *memory = malloc(as->memory);
    long result = QP_SETUP;
    if (fd < 0 || c == NULL || memory == NULL
        || connect(fd, (struct sockaddr *)&server, server_length) != 0
        || getsockname(fd, (struct sockaddr *)&local, &local_length) != 0)
        goto out_free;
    httpasm_quic_path path;
    memset(&path, 0, sizeof path);
    path.local.family = path.remote.family = (uint16_t)family;
    path.remote.port = port;
    if (ipv6) {
        path.local.port = ntohs(((struct sockaddr_in6 *)&local)->sin6_port);
        memcpy(path.local.address, &in6addr_loopback, 16);
        memcpy(path.remote.address, &in6addr_loopback, 16);
    } else {
        uint32_t loopback = htonl(INADDR_LOOPBACK);
        path.local.port = ntohs(((struct sockaddr_in *)&local)->sin_port);
        memcpy(path.local.address, &loopback, 4);
        memcpy(path.remote.address, &loopback, 4);
    }
    memset(c, 0, sizeof *c);
    if (httpasm_quic_connect(c, as, memory, as->memory, &path, NULL, qp_now()) != 0)
        goto out_free;
    uint64_t end = qp_now() + (uint64_t)timeout_ms * 1000u;
    int connected = 0, ended = 0, done = 0, encoder_rest = 0;
    int64_t stream = -1, encoder = -1;
    size_t got = 0;
    result = QP_HANDSHAKE;
    while (!done && !ended) {
        qp_send(fd, c, (struct sockaddr *)&server, server_length);
        if (encoder >= 0 && !encoder_rest) {
            /* the encoder stream's instruction completed in a datagram of its own, after the one that cut it */
            encoder_rest = 1;
            if (httpasm_quic_stream_write(c, (uint64_t)encoder, qp_h3_encoder_rest, sizeof qp_h3_encoder_rest, 0) != 0)
                ended = 1;
            continue;
        }
        uint64_t now = qp_now();
        if (now >= end || (qp_h3_leave != NULL && atomic_load(qp_h3_leave)))
            break;
        uint64_t deadline = httpasm_quic_deadline(c);
        uint64_t until = deadline < end ? deadline : end;
        int wait_ms = until > now ? (int)((until - now + 999) / 1000) : 0;
        if (qp_h3_leave != NULL && wait_ms > 1)
            wait_ms = 1;                            /* (nothing comes with the word to go) */
        struct pollfd p = { .fd = fd, .events = POLLIN };
        int ready = poll(&p, 1, wait_ms);
        if (ready < 0 && errno != EINTR)
            break;
        int64_t count = 0;
        for (;;) {
            if (ready <= 0) {
                if (qp_now() < httpasm_quic_deadline(c))
                    break;
                count = httpasm_quic_expire(c, qp_now(), events, sizeof events / sizeof events[0]);
            } else {
                ssize_t n = recv(fd, in, sizeof in, 0);
                if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)
                    ended = 1;
                if (n <= 0)
                    break;
                count = httpasm_quic_receive(c, in, (size_t)n, &path, 0, qp_now(), events, sizeof events / sizeof events[0]);
            }
            if (count < 0) {
                ended = 1;
                break;
            }
            for (int64_t i = 0; i < count; i++) {
                httpasm_quic_event *e = &events[i];
                if (e->kind == HTTPASM_QUIC_EVENT_CONNECTED && !connected) {
                    connected = 1;
                    result = QP_ANSWER;
                    int64_t control = httpasm_quic_stream_open(c, 1);
                    encoder = httpasm_quic_stream_open(c, 1);
                    stream = httpasm_quic_stream_open(c, 0);
                    /* (the request's write first when asked: write order is the order the core sends the streams in) */
                    if (control < 0 || encoder < 0 || stream < 0
                        || (request_first && httpasm_quic_stream_write(c, (uint64_t)stream, request, request_used, 1) != 0)
                        || httpasm_quic_stream_write(c, (uint64_t)control, qp_h3_control, sizeof qp_h3_control, 0) != 0
                        || (qp_h3_push && httpasm_quic_stream_write(c, (uint64_t)control, qp_h3_max_push, sizeof qp_h3_max_push, 0) != 0)
                        || httpasm_quic_stream_write(c, (uint64_t)encoder, qp_h3_encoder_first, sizeof qp_h3_encoder_first, 0) != 0
                        || (!request_first && httpasm_quic_stream_write(c, (uint64_t)stream, request, request_used, 1) != 0))
                        ended = 1;
                } else if (e->kind == HTTPASM_QUIC_EVENT_CLOSED) {
                    ended = 1;
                } else if (e->kind == HTTPASM_QUIC_EVENT_STREAM && (int64_t)e->a == stream) {
                    if (e->length > sizeof raw - got) {
                        result = QP_ROOM;
                        ended = 1;
                        break;
                    }
                    if (e->length > 0) {
                        memcpy(raw + got, e->data, e->length);
                        got += e->length;
                        (void)httpasm_quic_stream_consumed(c, e->a, e->length);
                    }
                    if (e->flags & HTTPASM_QUIC_EF_FIN) {
                        result = qp_h3_frames(raw, got, body, capacity);
                        done = 1;
                    }
                } else if (e->kind == HTTPASM_QUIC_EVENT_STREAM_RESET && (int64_t)e->a == stream) {
                    if (reset != NULL)
                        *reset = e->b;
                    result = QP_RESET;
                    done = 1;
                } else if (e->kind == HTTPASM_QUIC_EVENT_STREAM && e->length > 0) {
                    (void)httpasm_quic_stream_consumed(c, e->a, e->length);   /* the server's control and decoder streams */
                }
            }
            if (ready <= 0 || done || ended)
                break;
        }
    }
    if (httpasm_quic_close(c, 0x100, 1, NULL, 0) == 0)     /* H3_NO_ERROR */
        qp_send(fd, c, (struct sockaddr *)&server, server_length);
    httpasm_quic_wipe(c);
out_free:
    if (fd >= 0)
        close(fd);
    free(memory);
    free(c);
    return result;
}

/* qp_visitor: (2027-01-01) a client's connection that stays, for the programs that hold several at once. What it says on its streams is the program's to write (httpasm_quic_stream_write, which reads the octets until they are
 * acknowledged); what came of it is counted here, as qp_turn takes it. */
struct qp_visitor {
    int fd;
    struct sockaddr_in server;
    httpasm_quic_connection *quic;
    uint8_t *memory;            /* the connection's */
    httpasm_quic_path path;
    int open;                   /* its handshake is over */
    int answered;               /* streams whose end came */
    int resets;                 /* streams that the server reset, */
    uint64_t reset;             /* the last of them with this code */
    int over;                   /* its connection ended, */
    uint64_t closed;            /* with this code */
};

/* qp_turn: what a visitor has to send is sent, and what comes is taken, consumed and acknowledged.
 *   v   the client
 *   ms  how long it waits for something to come, at the most; its own timers may end that. */
__attribute__((unused))     /* (this and the next three: most programs make one request on a connection) */
static void qp_turn(struct qp_visitor *v, long ms)
{
    static uint8_t in[65536];
    httpasm_quic_event events[64];
    qp_send(v->fd, v->quic, (const struct sockaddr *)&v->server, sizeof v->server);
    uint64_t now = qp_now(), deadline = httpasm_quic_deadline(v->quic), most = now + (uint64_t)ms * 1000;
    struct pollfd p = { .fd = v->fd, .events = POLLIN };
    poll(&p, 1, deadline <= now ? 0 : (int)(((deadline < most ? deadline : most) - now + 999) / 1000));
    for (;;) {
        ssize_t n = recv(v->fd, in, sizeof in, MSG_DONTWAIT);
        if (n <= 0 && qp_now() < httpasm_quic_deadline(v->quic))
            break;
        int64_t count = n > 0 ? httpasm_quic_receive(v->quic, in, (size_t)n, &v->path, 0, qp_now(), events, sizeof events / sizeof events[0])
                              : httpasm_quic_expire(v->quic, qp_now(), events, sizeof events / sizeof events[0]);
        v->over |= count < 0;
        for (int64_t i = 0; i < count; i++) {
            const httpasm_quic_event *e = &events[i];
            if (e->kind == HTTPASM_QUIC_EVENT_CONNECTED) {
                v->open = 1;
            } else if (e->kind == HTTPASM_QUIC_EVENT_CLOSED) {
                v->over = 1;
                v->closed = e->a;
            } else if (e->kind == HTTPASM_QUIC_EVENT_STREAM) {
                if (e->length > 0)
                    (void)httpasm_quic_stream_consumed(v->quic, e->a, e->length);
                v->answered += (e->flags & HTTPASM_QUIC_EF_FIN) != 0;
            } else if (e->kind == HTTPASM_QUIC_EVENT_STREAM_RESET) {
                v->resets++;
                v->reset = e->b;
            }
        }
        if (n <= 0)
            break;
    }
    qp_send(v->fd, v->quic, (const struct sockaddr *)&v->server, sizeof v->server);
}

/* qp_until: turns until something is so of a visitor, or its connection is over, or the time is.
 *   v   the client
 *   so  one of its counts
 *   ms  how long at the most.
 * Returns the count: 0 where it did not come to it. */
__attribute__((unused))
static int qp_until(struct qp_visitor *v, const int *so, long ms)
{
    for (uint64_t end = qp_now() + (uint64_t)ms * 1000; !*so && !v->over && qp_now() < end;)
        qp_turn(v, 100);
    return *so;
}

/* qp_leave: a visitor goes, without a word to its server, and what it held is free again. (Of one that qp_visit refused as well.)
 *   v  the client. */
__attribute__((unused))
static void qp_leave(struct qp_visitor *v)
{
    if (v->fd >= 0)
        close(v->fd);
    if (v->quic != NULL)
        httpasm_quic_wipe(v->quic);
    free(v->quic);
    free(v->memory);
    memset(v, 0, sizeof *v);
    v->fd = -1;
}

/* qp_visit: a visitor's connection to 127.0.0.1, whose handshake is over when this returns.
 *   v     where it goes; qp_leave lets go of it again
 *   as    what it speaks: qp_client (hq-interop), qp_client_h3, or one made from them; read for as long as the connection is there
 *   port  the server's
 *   ms    how long the handshake may take.
 * Returns 0, or -1: nothing is held then. */
__attribute__((unused))
static int qp_visit(struct qp_visitor *v, const httpasm_quic_config *as, uint16_t port, long ms)
{
    struct sockaddr_in local;
    socklen_t length = sizeof local;
    memset(v, 0, sizeof *v);
    v->server = (struct sockaddr_in){ .sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    v->fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    v->quic = aligned_alloc(16, sizeof *v->quic);
    v->memory = malloc(as->memory);
    if (v->quic != NULL)
        memset(v->quic, 0, sizeof *v->quic);    /* (so that it may be wiped, whatever fails from here on) */
    if (v->fd >= 0 && v->quic != NULL && v->memory != NULL && connect(v->fd, (struct sockaddr *)&v->server, sizeof v->server) == 0 && getsockname(v->fd, (struct sockaddr *)&local, &length) == 0) {
        v->path.local.family = v->path.remote.family = AF_INET;
        v->path.local.port = ntohs(local.sin_port);
        v->path.remote.port = port;
        memcpy(v->path.local.address, &v->server.sin_addr, sizeof v->server.sin_addr);
        memcpy(v->path.remote.address, &v->server.sin_addr, sizeof v->server.sin_addr);
        if (httpasm_quic_connect(v->quic, as, v->memory, as->memory, &v->path, NULL, qp_now()) == 0 && qp_until(v, &v->open, ms))
            return 0;
    }
    qp_leave(v);
    return -1;
}

#endif
