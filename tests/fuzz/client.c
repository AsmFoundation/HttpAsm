/*
 * client.c - fuzzes the HTTP/1.1 client (client.asm) end to end: a server thread in this process
 * answers the real client's request with the input's octets, then closes; httpasm_client_send
 * must read them exactly as HttpAsm's own parsers read them. A client that frames a response
 * differently from its parser, or hangs or crashes on a hostile server, is a client a server
 * can attack.
 *
 * The input: its first octet's bit 0 chooses the request's method (GET, or HEAD, which changes
 * the framing); the rest is the server's whole answer. The server thread reads the request's
 * head, sends the answer, half-closes, and reads until the client closes (so its close is a FIN,
 * never a reset that could destroy the answer in flight).
 *
 * For every input it requires:
 *   - the client returns within its timeout (2 s), with 0, -(HTTPASM_ERROR_RULE + HTTPASM_ERROR_*)
 *     (an invalid response) or -errno; then the connection is closed or reusable as documented;
 *   - a 0 agrees with the parsers: the first final head of the answer (1xx skipped) read by
 *     httpasm_h1_parse_response has the client's status, fields and flags; the body is what the
 *     framing says - Content-Length octets, the chunked body decoded by httpasm_h1_chunked_decode
 *     with its trailers by httpasm_h1_parse_trailers, the rest to the close, or none;
 *   - a refusal agrees with them too: the answer holds no complete, valid final response.
 *
 * HTTPS (M2 step 5): client_tls.c compiles this file with FUZZ_TLS: the server thread speaks TLS
 * 1.3 through the engine (tls_peer.h), the client connects with httpasm_client_connect_tls, and
 * the answer travels in records of the size the first octet's bits 2-3 pick (16 KiB, 1, 7 or
 * 1000 octets of plaintext each), followed by close_notify when its bit 1 is set. The oracle
 * adds RFC 9112 9.8's rule: a body that runs to the close is whole only at close_notify - after
 * a FIN without it the client must refuse the answer with -ECONNRESET.
 */
#include "fuzz.h"
#ifdef FUZZ_TLS
#include "tls_peer.h"
#endif

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <pthread.h>
#include <sys/socket.h>
#include <unistd.h>

/* (2026-12-18, one address type everywhere: httpasm_client_connect and _tls took an IPv4 address and a port before)
 * 127.0.0.1 with a port, as the library's httpasm_address holds it: the family, the port in host order, the four
 * octets in network order, the rest zero. */
static httpasm_address loopback_address(uint16_t port)
{
    httpasm_address a;
    memset(&a, 0, sizeof a);
    a.family = AF_INET;
    a.port = port;
    uint32_t octets = htonl(INADDR_LOOPBACK);
    memcpy(a.address, &octets, sizeof octets);
    return a;
}

/* The head's field records: the client reads a head under the default limits (128 fields). */
enum { MAX_FIELDS = 128 };

static int listener;
static uint16_t port;
/* The handshake between an input and the server thread. answer is the harness's own copy of
 * the input's answer: libFuzzer frees an input when its call returns, and the server may still
 * be sending the answer's end after the client stopped reading (ASan caught exactly that). An
 * input waits for its connection to be served to the end (served) before it returns, so the
 * copy is never overwritten while in use and a connection never takes the next input's answer. */
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t ready = PTHREAD_COND_INITIALIZER, done = PTHREAD_COND_INITIALIZER;
static uint8_t answer[FUZZ_MAX];
static size_t answer_length;
static int answer_pending, served;
#ifdef FUZZ_TLS
/* The input's control octet (its bits 1-3: close_notify, the record size), the answer's twin;
 * and the configurations, made once (LLVMFuzzerInitialize): the server's under the pair, the
 * client's offering http/1.1. */
static uint8_t answer_control;
static httpasm_private_key tls_key;
static httpasm_tls13_server_config tls_server;
static httpasm_tls13_client_config tls_client;
static uint8_t tls_server_certificate[400], tls_client_certificate[8];
static const uint8_t tls_protocols[] = "\x08http/1.1";

/* serve_tls: one connection's TLS side (the server thread's, FUZZ_TLS): the handshake, the
 * request's head read out of the records, the answer sealed in records of the chosen size, then
 * close_notify when chosen, the FIN, and the drain until the client closes. A step that fails
 * (the client gave up) ends the connection: the client's verdict is what the input judges. */
static void serve_tls(int fd, const uint8_t *a, size_t n, uint8_t control)
{
    static struct tls_peer peer;
    static uint8_t head[8192];
    size_t got = 0;
    int64_t deadline = tls_peer_now_ms() + 5000;
    memset(&peer.c, 0, sizeof peer.c);
    peer.have = 0;
    peer.fd = fd;
    peer.connected = peer.closed = peer.failed = 0;
    peer.memory = malloc(tls_server.memory);
    FUZZ_CHECK(peer.memory != NULL, "the server connection's memory");
    if (httpasm_tls13_server_init(&peer.c, &tls_server, peer.memory, tls_server.memory) == 0
        && tls_peer_handshake(&peer, deadline, head, &got, sizeof head) == 0) {
        while (got < sizeof head && memmem(head, got, "\r\n\r\n", 4) == NULL)
            if (tls_peer_receive(&peer, head, &got, sizeof head, deadline) != 1)
                break;
        if (tls_peer_write(&peer, a, n, tls_peer_records[(control >> 2) & 3], deadline, NULL, NULL, 0) == 0 && (control & 2)) {
            httpasm_tls13_close(&peer.c);
            tls_peer_flush(&peer, deadline, NULL, NULL, 0);
        }
    }
    shutdown(fd, SHUT_WR);
    char drain[4096];
    while (recv(fd, drain, sizeof drain, 0) > 0)
        ;
    tls_peer_end(&peer);
}
#endif

/* serve: the server thread: per connection, reads the request head, sends the current answer,
 * half-closes, and drains until the client closes. */
static void *serve(void *unused)
{
    (void)unused;
    for (;;) {
        int fd = accept(listener, NULL, NULL);
        if (fd < 0)
            continue;
        pthread_mutex_lock(&lock);
        while (!answer_pending)
            pthread_cond_wait(&ready, &lock);
        size_t n = answer_length;
        answer_pending = 0;
        pthread_mutex_unlock(&lock);
        const uint8_t *a = answer;
#ifdef FUZZ_TLS
        serve_tls(fd, a, n, answer_control);
        close(fd);
        pthread_mutex_lock(&lock);
        served = 1;
        pthread_cond_signal(&done);
        pthread_mutex_unlock(&lock);
        continue;
#endif
        char head[8192];
        size_t got = 0;
        while (got < sizeof head) {
            ssize_t r = recv(fd, head + got, sizeof head - got, 0);
            if (r <= 0)
                break;
            got += (size_t)r;
            if (got >= 4 && memmem(head, got, "\r\n\r\n", 4) != NULL)
                break;
        }
        for (size_t sent = 0; sent < n;) {
            ssize_t w = send(fd, a + sent, n - sent, MSG_NOSIGNAL);
            if (w <= 0)
                break;
            sent += (size_t)w;
        }
        shutdown(fd, SHUT_WR);
        char drain[4096];
        while (recv(fd, drain, sizeof drain, 0) > 0)
            ;
        close(fd);
        pthread_mutex_lock(&lock);
        served = 1;
        pthread_cond_signal(&done);
        pthread_mutex_unlock(&lock);
    }
    return NULL;
}

/* LLVMFuzzerInitialize: the listening socket and the server thread. Aborts if they fail. */
int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc;
    (void)argv;
    listener = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in at = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    socklen_t len = sizeof at;
    FUZZ_CHECK(listener >= 0 && bind(listener, (struct sockaddr *)&at, sizeof at) == 0 && listen(listener, 16) == 0
                   && getsockname(listener, (struct sockaddr *)&at, &len) == 0,
               "the listener: %d", errno);
    port = ntohs(at.sin_port);
#ifdef FUZZ_TLS
    tls_peer_server_config(&tls_server, &tls_key, tls_server_certificate, sizeof tls_server_certificate, tls_protocols,
                           sizeof tls_protocols - 1);
    tls_peer_client_config(&tls_client, tls_client_certificate, sizeof tls_client_certificate, tls_protocols, sizeof tls_protocols - 1);
#endif
    pthread_t t;
    FUZZ_CHECK(pthread_create(&t, NULL, serve, NULL) == 0, "the server thread");
    return 0;
}

/* same_field: two fields with the same name and value octets. */
static int same_field(const httpasm_field *a, const httpasm_field *b)
{
    return a->name_length == b->name_length && a->value_length == b->value_length && memcmp(a->name, b->name, a->name_length) == 0
        && memcmp(a->value, b->value, a->value_length) == 0;
}

/* expected: what the parsers say the answer is, for a request of this method: 1 with the
 * final head, its fields and the body's octets (decoded) and trailers when the answer holds a
 * complete valid final response; 0 when it does not. buf is writable (obs-fold is rewritten). */
static int expected(uint8_t *buf, size_t n, uint32_t method, httpasm_response_head *h, httpasm_field *fields, uint8_t **body,
                    size_t *body_length, httpasm_field *trailers, uint32_t *trailer_count)
{
    size_t at = 0;
    httpasm_h1_limits limits = { .max_fields = MAX_FIELDS };
    for (;;) {
        memset(h, 0, sizeof *h);
        size_t scan = 0;
        int64_t r = httpasm_h1_parse_response(buf + at, n - at, &scan, &limits, method, h, fields);
        if (r <= 0)
            return 0;
        at += (size_t)r;
        /* Interim answers are 1xx only: 000-099 are invalid final ones, framed as a 5xx's
         * (RFC 9110 15; h1/response.asm), which the client returns. */
        if (h->status < 100 || h->status >= 200)
            break;
        /* 101 (Switching Protocols) is no interim answer to skip: after it the connection
         * speaks another protocol (RFC 9110 15.2.2), one this client never asked for (it sends
         * no Upgrade; RFC 9110 7.8: a server must not switch to a protocol the request did not
         * name). The client refuses it (HTTPASM_ERROR_STATUS's rule code), and so does this oracle: CI's
         * fuzzing found the oracle skipping "101 Continue" as an interim answer (2026-11-26). */
        if (h->status == 101)
            return 0;
    }
    *body = buf + at;
    *body_length = 0;
    *trailer_count = 0;
    if (h->flags & HTTPASM_RESPONSE_HEAD_NO_BODY)
        return 1;
    if (h->flags & HTTPASM_RESPONSE_HEAD_CONTENT_LENGTH) {
        if (h->content_length > n - at)
            return 0;
        *body_length = (size_t)h->content_length;
        return 1;
    }
    if (h->flags & HTTPASM_RESPONSE_HEAD_UNTIL_CLOSE) {
        *body_length = n - at;
        return 1;
    }
    httpasm_h1_chunked state;
    memset(&state, 0, sizeof state);
    state.flags = HTTPASM_CHUNKED_PADDED;       /* (M5's client, C5) as the client reads an answer's */
    size_t produced = 0;
    int64_t used = httpasm_h1_chunked_decode(&state, buf + at, n - at, &produced);
    if (used < 0 || state.state != HTTPASM_CHUNKED_TRAILERS)
        return 0;
    *body_length = produced;
    /* The trailers take the client's records the head left (httpasm.h, HTTPASM_CLIENT_FIELDS):
     * this oracle once gave them the head's 128, and a 10-minute campaign (2026-11-27) found the
     * client taking 133 trailer fields the oracle refused. */
    httpasm_h1_limits trailer_limits = { .max_fields = HTTPASM_CLIENT_FIELDS - h->field_count, .flags = HTTPASM_H1_JOIN_FOLDS };
    size_t scan = 0;
    int64_t t = httpasm_h1_parse_trailers(buf + at + used, n - at - (size_t)used, &scan, &trailer_limits, trailers, trailer_count);
    return t > 0;
}

/* LLVMFuzzerTestOneInput: libFuzzer's entry, once per input. Always returns 0. */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static uint8_t copy[FUZZ_MAX];
    static httpasm_field fields[MAX_FIELDS], trailers[HTTPASM_CLIENT_FIELDS];
    if (size < 1 || size > FUZZ_MAX)
        return 0;
    uint32_t method = data[0] & 1 ? HTTPASM_METHOD_HEAD : HTTPASM_METHOD_GET;

    pthread_mutex_lock(&lock);
    memcpy(answer, data + 1, size - 1);
    answer_length = size - 1;
#ifdef FUZZ_TLS
    answer_control = data[0];
#endif
    answer_pending = 1;
    served = 0;
    pthread_cond_signal(&ready);
    pthread_mutex_unlock(&lock);

    int error = 0;
    httpasm_address at = loopback_address(port);
#ifdef FUZZ_TLS
    httpasm_client *client = httpasm_client_connect_tls(&at, 2000, &tls_client, NULL, &error);
#else
    httpasm_client *client = httpasm_client_connect(&at, 2000, &error);
#endif
    FUZZ_CHECK(client != NULL, "connect: %d", error);
    httpasm_request q;
    memset(&q, 0, sizeof q);
    q.method = (const uint8_t *)(method == HTTPASM_METHOD_HEAD ? "HEAD" : "GET");
    q.method_length = method == HTTPASM_METHOD_HEAD ? 4 : 3;
    q.target = (const uint8_t *)"/";
    q.target_length = 1;
    q.authority = (const uint8_t *)"fuzz";
    q.authority_length = 4;
    httpasm_client_response resp;
    memset(&resp, 0, sizeof resp);
    int r = httpasm_client_send(client, &q, NULL, 0, &resp);

    memcpy(copy, data + 1, size - 1);
    httpasm_response_head h;
    uint8_t *body = NULL;
    size_t body_length = 0;
    uint32_t trailer_count = 0;
    int valid = expected(copy, size - 1, method, &h, fields, &body, &body_length, trailers, &trailer_count);
#ifdef FUZZ_TLS
    /* A body that runs to the close is whole only at close_notify (RFC 9112 9.8): after a FIN
     * without it, anyone on the path may have cut it short, and the client must say so. */
    if (valid && !(data[0] & 2) && (h.flags & HTTPASM_RESPONSE_HEAD_UNTIL_CLOSE)) {
        FUZZ_CHECK(r == -ECONNRESET, "a body ended by a FIN without close_notify was taken (%d)", r);
        valid = 0;
    }
#endif
    if (r == 0) {
        FUZZ_CHECK(valid, "the client took an answer the parsers find incomplete or invalid");
        /* (M5's client, C5) A server that keeps a connection for one second ("Keep-Alive: timeout=1") leaves none for another request: the
         * client takes KEEP_ALIVE from its answer, which the parser told. (Not where octets behind the answer ended the connection first.) */
        uint32_t either = h.idle_seconds == 1 ? HTTPASM_RESPONSE_HEAD_KEEP_ALIVE : 0;
        FUZZ_CHECK(resp.head.status == h.status && resp.head.field_count == h.field_count && (resp.head.flags | either) == (h.flags | either),
                   "status %u/%u, fields %u/%u, flags 0x%x/0x%x (client/parsers)", resp.head.status, h.status, resp.head.field_count,
                   h.field_count, resp.head.flags, h.flags);
        for (uint32_t i = 0; i < h.field_count; i++)
            FUZZ_CHECK(same_field(&resp.head.fields[i], &fields[i]), "field %u differs", i);
        FUZZ_CHECK(resp.body_length == body_length && (body_length == 0 || memcmp(resp.body, body, body_length) == 0),
                   "the body: %zu octets from the client, %zu by the framing", resp.body_length, body_length);
        FUZZ_CHECK(resp.trailer_count == trailer_count, "%u trailers from the client, %u parsed", resp.trailer_count, trailer_count);
        for (uint32_t i = 0; i < trailer_count; i++)
            FUZZ_CHECK(same_field(&resp.trailers[i], &trailers[i]), "trailer %u differs", i);
    } else {
        FUZZ_CHECK(r < 0, "result %d", r);
        /* Every refusal is a rule's, -(HTTPASM_ERROR_RULE + HTTPASM_ERROR_*: 1 to 37), or -errno
         * (Linux's run to 133): never a parser's status, which the client returned for a refused
         * trailer section until 2026-11-27, and which an earlier check, taking all else for I/O,
         * let pass. */
        int rule = r <= -(HTTPASM_ERROR_RULE + 1) && r >= -(HTTPASM_ERROR_RULE + 0xFF);
        FUZZ_CHECK(rule || r >= -133, "result %d is neither a rule's code nor -errno", r);
        FUZZ_CHECK(r != -ETIMEDOUT, "the client timed out on an answer the server had finished");
        /* A refusal of the response itself (a rule's code): the parsers must find no valid
         * complete one. -errno codes are I/O, the server's doing, not a verdict - apart from the
         * rules' since M3 step 7d (they shared the numbers 1 to 37: ENOMEM was FIELD_VALUE's). */
        if (rule)
            FUZZ_CHECK(!valid, "the client refused (%d) what the parsers read as a valid response", r);
    }
    httpasm_client_close(client);
    /* The connection served to its end (the server saw the client's close) before the next
     * input may touch the answer. */
    pthread_mutex_lock(&lock);
    while (!served)
        pthread_cond_wait(&done, &lock);
    pthread_mutex_unlock(&lock);
    return 0;
}
