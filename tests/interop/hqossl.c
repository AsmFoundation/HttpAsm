/*
 * tests/interop/hqossl.c - interop (M4 step 6b): HttpAsm's server over QUIC - its datapath (a UDP socket per worker and
 * family beside the TCP listeners, the steering program, the workers' ID tables and timer heaps, batched receives,
 * datagram trains sent with UDP_SEGMENT) and hq-interop, the first application it runs over QUIC (HTTP/0.9: "GET
 * /path\r\n" on a client's bidirectional stream, the body back with the stream's FIN, any other status as the stream's
 * reset) - against OpenSSL 3.5.9's own QUIC client (OSSL_QUIC_client_method), a QUIC implementation written apart from
 * ours, over real UDP sockets on loopback. The server runs in this process (its workers are threads of it), created
 * through the public API as any caller creates one; each case's OpenSSL client is a blocking connection of its own
 * (OpenSSL's QUIC runs its timers inside its blocking calls), driven from the main thread.
 *
 * The server's handler answers by the request's target: "/size/N" N octets of a pattern (octet i = i x 31 + 7, so a
 * client checks every octet it got, not only the count); "/status/N" status N, no body (a 2xx: an empty body and the FIN;
 * anything else: the stream reset with N as its code); "/defer/N" deferred, then answered from another thread N
 * milliseconds later; anything else "hello <target>". It records which worker thread answered each request.
 *
 * The cases (one line each):
 *   - "hq get": a connection, one request, the body checked;
 *   - "hq large": 32 MiB on one stream - the server's congestion window, pacer and datagram trains against OpenSSL's flow
 *     control, every octet checked (the rate is printed for the record, not judged);
 *   - "hq streams": 64 requests at once on one connection, each its own stream and size, each body checked;
 *   - "hq status": a 404 and a 503 read as OpenSSL's stream resets with those codes, a 204 as an empty body with the FIN;
 *   - "hq deferred": requests answered from another thread after their handlers returned;
 *   - "hq key update": OpenSSL's client updates its keys (SSL_key_update) during a 16 MiB transfer, which completes;
 *   - "hq key updates back to back": the same with the second update as soon as OpenSSL takes it, which makes OpenSSL
 *     drop a whole flight of ours for a PTO (M4 step 7c: the hang CI run 48102622921 met, case_key_updates_back_to_back);
 *     each read of either waits 20 s at most, so a transfer that stops fails its case;
 *   - "hq retry": a server that asks every client for a Retry (HTTPASM_SERVER_QUIC_RETRY): OpenSSL follows it;
 *   - "hq ipv6": a server listening on both families, the client over ::1;
 *   - "hq workers": 32 connections at once to a server of four workers, each request answered, on more than one worker;
 *   - "hq alpn": a client offering "h3" alone to a server offering "hq-interop": the handshake fails (TLS's
 *     no_application_protocol: QUIC's CRYPTO_ERROR 0x178);
 *   - "hq stop": a connection idle when the server stops is closed by it with NO_ERROR, and the stop returns at once.
 *
 * Usage: hqossl    (prints one line a case: "case <name> ok" or "case <name> fail <why>"; exits 1 when any case failed,
 *                   2 when the setup failed)
 * Built by tests/interop/run.sh (the peer "hqossl") against the Release libhttpasm.so and tests/interop/openssl/
 * build.sh's static OpenSSL 3.5.9, as quicossl.c is.
 */
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/quic.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <httpasm.h>

/* The protocol the server speaks, and the one a client offers in the ALPN case. */
static const uint8_t hq_interop[] = { 10, 'h', 'q', '-', 'i', 'n', 't', 'e', 'r', 'o', 'p' };
static const uint8_t h3[] = { 2, 'h', '3' };

/* The server's credentials: a P-256 key and its self-signed certificate, made here. */
static uint8_t server_der[2048];
static size_t server_der_length;
static httpasm_private_key our_key;

/* The server's configurations (made once; every server of the run shares them). */
static httpasm_tls13_server_config tls_server;
static uint8_t certificate[4096];
static httpasm_quic_config quic_config;
static httpasm_aes_gcm_key token_key __attribute__((aligned(16)));
static uint8_t reset_key[32];

static int failures;

/* The workers that answered (pthread_self of each answer, the distinct ones kept; "hq workers" counts them). */
enum { THREADS_MAX = 64 };
static pthread_t answered_by[THREADS_MAX];
static int answered_count;
static pthread_mutex_t answered_lock = PTHREAD_MUTEX_INITIALIZER;

/* now_ms: CLOCK_MONOTONIC in milliseconds. */
static uint64_t now_ms(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000u + (uint64_t)t.tv_nsec / 1000000u;
}

/* report: one case's verdict line (why: NULL for ok). */
static void report(const char *name, const char *why)
{
    if (why == NULL) {
        printf("case %s ok\n", name);
    } else {
        printf("case %s fail %s\n", name, why);
        failures++;
    }
    fflush(stdout);
}

/* pattern: the octet at offset i of a "/size/N" body. */
static uint8_t pattern(size_t i)
{
    return (uint8_t)(i * 31 + 7);
}

/* ---- the server ---- */

/* A deferred answer's thread: waits, then answers the exchange from outside the worker. */
struct later {
    httpasm_exchange *exchange;
    unsigned ms;
};

static void *answer_later(void *arg)
{
    struct later *l = arg;
    struct timespec pause = { (time_t)(l->ms / 1000), (long)(l->ms % 1000) * 1000000L };
    nanosleep(&pause, NULL);
    static const char body[] = "deferred";
    httpasm_exchange_respond(l->exchange, 200, NULL, 0, (const uint8_t *)body, sizeof body - 1);
    free(l);
    return NULL;
}

/* handle: the server's handler (this file's header). */
static void handle(void *context, httpasm_exchange *exchange)
{
    (void)context;
    const httpasm_request *r = httpasm_exchange_request(exchange);
    char target[256];
    size_t n = r->target_length < sizeof target - 1 ? r->target_length : sizeof target - 1;
    memcpy(target, r->target, n);
    target[n] = 0;
    pthread_mutex_lock(&answered_lock);
    int known = 0;
    for (int i = 0; i < answered_count; i++)
        known |= pthread_equal(answered_by[i], pthread_self());
    if (!known && answered_count < THREADS_MAX)
        answered_by[answered_count++] = pthread_self();
    pthread_mutex_unlock(&answered_lock);
    if (r->version != 9) {
        httpasm_exchange_respond(exchange, 500, NULL, 0, NULL, 0);
        return;
    }
    if (strncmp(target, "/size/", 6) == 0) {
        size_t size = strtoull(target + 6, NULL, 10);
        uint8_t *body = malloc(size ? size : 1);
        if (body == NULL) {
            httpasm_exchange_respond(exchange, 500, NULL, 0, NULL, 0);
            return;
        }
        for (size_t i = 0; i < size; i++)
            body[i] = pattern(i);
        httpasm_exchange_respond(exchange, 200, NULL, 0, body, size);    /* (copied: freed at once) */
        free(body);
    } else if (strncmp(target, "/status/", 8) == 0) {
        httpasm_exchange_respond(exchange, (uint16_t)atoi(target + 8), NULL, 0, NULL, 0);
    } else if (strncmp(target, "/defer/", 7) == 0) {
        struct later *l = malloc(sizeof *l);
        pthread_t t;
        if (l == NULL || httpasm_exchange_defer(exchange) != 0) {
            free(l);
            httpasm_exchange_respond(exchange, 500, NULL, 0, NULL, 0);
            return;
        }
        l->exchange = exchange;
        l->ms = (unsigned)atoi(target + 7);
        pthread_create(&t, NULL, answer_later, l);
        pthread_detach(t);
    } else {
        char body[300];
        int length = snprintf(body, sizeof body, "hello %s", target);
        httpasm_exchange_respond(exchange, 200, NULL, 0, (const uint8_t *)body, (size_t)length);
    }
}

/* start_server: a server of `workers` workers answering over QUIC (and TCP) on loopback - both families when ipv6 -
 * with extra HTTPASM_SERVER_* flags. Returns it (its port in *port), or NULL. */
static httpasm_server *start_server(uint32_t workers, int ipv6, uint16_t flags, uint16_t *port)
{
    httpasm_server_options o;
    memset(&o, 0, sizeof o);
    o.handler = handle;
    o.workers = workers;
    o.address4 = htonl(INADDR_LOOPBACK);
    o.flags = (uint16_t)(flags | (ipv6 ? HTTPASM_SERVER_IPV4 | HTTPASM_SERVER_IPV6 : 0));
    if (ipv6)
        o.address6[15] = 1;                     /* ::1 */
    o.quic = &quic_config;
    int error = 0;
    httpasm_server *s = httpasm_server_create(&o, &error);
    if (s == NULL) {
        fprintf(stderr, "httpasm_server_create: %d\n", error);
        return NULL;
    }
    int started = httpasm_server_start(s);
    if (started != 0) {
        fprintf(stderr, "httpasm_server_start: %d\n", started);
        httpasm_server_destroy(s);
        return NULL;
    }
    *port = httpasm_server_port(s);
    return s;
}

/* ---- OpenSSL's client ---- */

/* client: a blocking OpenSSL QUIC connection to the server's port over a UDP socket of its own (IPv4 or IPv6), offering
 * the protocols given, handshaken. Returns it, or NULL (OpenSSL's error queue printed). */
static SSL *client(SSL_CTX *ctx, int ipv6, uint16_t port, const uint8_t *alpn, size_t alpn_length)
{
    int family = ipv6 ? AF_INET6 : AF_INET;
    int fd = socket(family, SOCK_DGRAM, 0);
    if (fd < 0)
        return NULL;
    BIO *bio = BIO_new(BIO_s_datagram());
    SSL *s = SSL_new(ctx);
    BIO_ADDR *peer = BIO_ADDR_new();
    struct in_addr four = { htonl(INADDR_LOOPBACK) };
    struct in6_addr six = IN6ADDR_LOOPBACK_INIT;
    if (bio == NULL || s == NULL || peer == NULL || !BIO_socket_nbio(fd, 1)
        || BIO_ADDR_rawmake(peer, family, ipv6 ? (const void *)&six : (const void *)&four, ipv6 ? sizeof six : sizeof four,
                            htons(port)) != 1) {
        close(fd);
        BIO_free(bio);
        SSL_free(s);
        BIO_ADDR_free(peer);
        return NULL;
    }
    BIO_set_fd(bio, fd, BIO_CLOSE);
    SSL_set_bio(s, bio, bio);
    int ok = SSL_set1_initial_peer_addr(s, peer) == 1 && SSL_set_alpn_protos(s, alpn, (unsigned)alpn_length) == 0
             && SSL_set_tlsext_host_name(s, "localhost") == 1
             && SSL_set_default_stream_mode(s, SSL_DEFAULT_STREAM_MODE_NONE) == 1 && SSL_connect(s) == 1;
    BIO_ADDR_free(peer);
    if (!ok) {
        SSL_free(s);
        return NULL;
    }
    return s;
}

/* request: a new stream carrying "GET target\r\n" and its FIN. Returns the stream, or NULL. */
static SSL *request(SSL *s, const char *target)
{
    char line[300];
    int n = snprintf(line, sizeof line, "GET %s\r\n", target);
    SSL *st = SSL_new_stream(s, 0);
    size_t written = 0;
    if (st == NULL || SSL_write_ex(st, line, (size_t)n, &written) != 1 || written != (size_t)n || SSL_stream_conclude(st, 0) != 1) {
        SSL_free(st);
        return NULL;
    }
    return st;
}

/* read_by: what a stream has, waited for until `deadline` (now_ms's clock) - SSL_poll processing OpenSSL's events
 * meanwhile, as a blocking read does - so a transfer that stops fails its case at the deadline instead of holding the
 * program until run.sh kills it (M4 step 7c: CI run 48102622921 lost 600 s so, in the key update case). Returns 1 with
 * *n octets read; 0 at the stream's FIN or reset, or the connection's end (SSL_get_error and the stream's state tell
 * which); -1 when nothing came by the deadline. */
static int read_by(SSL *s, SSL *st, uint8_t *buffer, size_t capacity, size_t *n, uint64_t deadline)
{
    for (;;) {
        uint64_t now = now_ms();
        if (now >= deadline)
            return -1;
        /* The stream readable (data or the FIN) or reset, or the connection ended: either wakes the wait. */
        SSL_POLL_ITEM items[2];
        memset(items, 0, sizeof items);
        items[0].desc = SSL_as_poll_descriptor(st);
        items[0].events = SSL_POLL_EVENT_R | SSL_POLL_EVENT_ER;
        items[1].desc = SSL_as_poll_descriptor(s);
        items[1].events = SSL_POLL_EVENT_EC;
        struct timeval wait = { (time_t)((deadline - now) / 1000), (suseconds_t)((deadline - now) % 1000 * 1000) };
        size_t ready = 0;
        if (SSL_poll(items, 2, sizeof items[0], &wait, 0, &ready) != 1 || (items[1].revents & SSL_POLL_EVENT_EC) != 0)
            return 0;
        if (items[0].revents != 0)
            return SSL_read_ex(st, buffer, capacity, n) == 1 ? 1 : 0;
        /* (nothing yet: the wait timed out or woke for nothing of ours - the deadline decides) */
    }
}

/* answer: reads a stream to its end into a buffer of capacity octets. Returns the octets (*fin 1 at the FIN), or -1 with
 * *reset the peer's reset code when the stream was reset, or -2 on any other failure (or a body past capacity). */
static long long answer(SSL *st, uint8_t *buffer, size_t capacity, int *fin, uint64_t *reset)
{
    size_t got = 0;
    *fin = 0;
    for (;;) {
        size_t n = 0;
        if (got == capacity) {
            uint8_t extra;
            if (SSL_read_ex(st, &extra, 1, &n) == 1)
                return -2;                      /* more than expected */
        } else if (SSL_read_ex(st, buffer + got, capacity - got, &n) == 1) {
            got += n;
            continue;
        }
        if (SSL_get_error(st, 0) == SSL_ERROR_ZERO_RETURN) {
            *fin = 1;
            return (long long)got;
        }
        if (SSL_get_stream_read_state(st) == SSL_STREAM_STATE_RESET_REMOTE && SSL_get_stream_read_error_code(st, reset) == 1)
            return -1;
        return -2;
    }
}

/* check_size: whether a "/size/N" answer is whole: n octets, the FIN, every octet the pattern's. */
static const char *check_size(long long got, size_t n, int fin, const uint8_t *body)
{
    if (got < 0)
        return got == -1 ? "the stream was reset" : "the stream failed";
    if ((size_t)got != n)
        return "a short or long body";
    if (!fin)
        return "no FIN";
    for (size_t i = 0; i < n; i++)
        if (body[i] != pattern(i))
            return "an octet differs from the pattern";
    return NULL;
}

/* finish: closes a client connection (SSL_shutdown until done, bounded) and frees it. */
static void finish(SSL *s)
{
    if (s == NULL)
        return;
    /* (M4 step 7c) Rapid, no stream flush: the CONNECTION_CLOSE goes and the connection is done, without OpenSSL's
     * terminating wait of 3 PTOs - which a test's own pattern makes long. OpenSSL's blocking client runs a connection
     * only inside its calls, so a connection the case leaves unread while it works another (hq workers: 32 answers read
     * one after the other, then 32 closes) processes the server's acknowledgments seconds late and takes that for its
     * round-trip time: OpenSSL's frames showed a 6.6 s RTT sample, then a 21.7 s close; each close lengthening the next
     * connection's wait, the case took 192 s here and hung CI run 48024418258 past its job's 120 minutes. Every answer
     * a case waits for has come by its finish, so nothing of the streams' is still owed the server. */
    for (int i = 0; i < 100 && SSL_shutdown_ex(s, SSL_SHUTDOWN_FLAG_RAPID | SSL_SHUTDOWN_FLAG_NO_STREAM_FLUSH, NULL, 0) == 0; i++)
        ;
    SSL_free(s);
}

/* ---- the cases ---- */

static uint8_t big[32 << 20];

static void case_get(SSL_CTX *ctx, uint16_t port)
{
    const char *why = NULL;
    SSL *s = client(ctx, 0, port, hq_interop, sizeof hq_interop);
    SSL *st = s ? request(s, "/hello") : NULL;
    uint8_t body[64];
    int fin;
    uint64_t reset;
    long long n = st ? answer(st, body, sizeof body, &fin, &reset) : -2;
    if (s == NULL)
        why = "no connection";
    else if (n != 12 || !fin || memcmp(body, "hello /hello", 12) != 0)
        why = "not the body expected";
    report("hq get", why);
    SSL_free(st);
    finish(s);
}

static void case_large(SSL_CTX *ctx, uint16_t port)
{
    const char *why = "no connection";
    SSL *s = client(ctx, 0, port, hq_interop, sizeof hq_interop);
    if (s != NULL) {
        char target[64];
        snprintf(target, sizeof target, "/size/%zu", sizeof big);
        uint64_t start = now_ms();
        SSL *st = request(s, target);
        int fin;
        uint64_t reset;
        long long n = st ? answer(st, big, sizeof big, &fin, &reset) : -2;
        uint64_t took = now_ms() - start;
        why = check_size(n, sizeof big, fin, big);
        printf("record hq large: %zu octets in %llu ms (%.1f MB/s, one connection, loopback)\n", sizeof big,
               (unsigned long long)took, took ? (double)sizeof big / 1000.0 / (double)took : 0.0);
        SSL_free(st);
    }
    report("hq large", why);
    finish(s);
}

/* The streams case reads its answers as they come, every stream non-blocking in turn: read one after the other, blocking,
 * 2 MB of answers sent round-robin (as the server's sender does) would fill OpenSSL's 768 KiB connection window with
 * every stream's first octets while the reader waits on one stream's last - a window that opens only as the application
 * reads, which a reader blocked on that one stream never does: a deadlock of the test's making, not the server's. */
static void case_streams(SSL_CTX *ctx, uint16_t port)
{
    enum { STREAMS = 64 };
    const char *why = NULL;
    SSL *s = client(ctx, 0, port, hq_interop, sizeof hq_interop);
    SSL *st[STREAMS] = { 0 };
    static uint8_t body[STREAMS][STREAMS * 1000];
    size_t got[STREAMS] = { 0 };
    int done[STREAMS] = { 0 }, fin[STREAMS] = { 0 }, left = STREAMS;
    if (s == NULL)
        why = "no connection";
    for (int i = 0; why == NULL && i < STREAMS; i++) {
        char target[32];
        snprintf(target, sizeof target, "/size/%d", i * 1000);
        if ((st[i] = request(s, target)) == NULL || SSL_set_blocking_mode(st[i], 0) != 1)
            why = "a stream could not be opened";
    }
    uint64_t start = now_ms();
    while (why == NULL && left > 0) {
        int progress = 0;
        for (int i = 0; i < STREAMS; i++) {
            if (done[i])
                continue;
            size_t n = 0;
            if (SSL_read_ex(st[i], body[i] + got[i], sizeof body[i] - got[i], &n) == 1) {
                got[i] += n;
                progress = 1;
                continue;
            }
            int e = SSL_get_error(st[i], 0);
            if (e == SSL_ERROR_WANT_READ)
                continue;
            done[i] = 1;                        /* the FIN, or a reset or failure (judged below) */
            fin[i] = e == SSL_ERROR_ZERO_RETURN;
            left--;
            progress = 1;
        }
        if (!progress) {
            if (now_ms() - start > 20000) {
                why = "the answers did not all come within 20 s";
                break;
            }
            SSL_handle_events(s);
            struct timespec pause = { 0, 1000000L };
            nanosleep(&pause, NULL);
        }
    }
    for (int i = 0; why == NULL && i < STREAMS; i++)
        why = check_size((long long)got[i], (size_t)i * 1000, fin[i], body[i]);
    report("hq streams", why);
    for (int i = 0; i < STREAMS; i++)
        SSL_free(st[i]);
    finish(s);
}

static void case_status(SSL_CTX *ctx, uint16_t port)
{
    const char *why = NULL;
    SSL *s = client(ctx, 0, port, hq_interop, sizeof hq_interop);
    if (s == NULL) {
        report("hq status", "no connection");
        return;
    }
    static const struct {
        const char *target;
        long long expect;                       /* the octets, or -1: a reset */
        uint64_t code;
    } cases[] = { { "/status/404", -1, 404 }, { "/status/503", -1, 503 }, { "/status/204", 0, 0 } };
    for (size_t i = 0; why == NULL && i < sizeof cases / sizeof cases[0]; i++) {
        SSL *st = request(s, cases[i].target);
        uint8_t body[16];
        int fin = 0;
        uint64_t reset = 0;
        long long n = st ? answer(st, body, sizeof body, &fin, &reset) : -2;
        if (n != cases[i].expect || (n == -1 && reset != cases[i].code) || (n == 0 && !fin))
            why = cases[i].expect < 0 ? "no reset with the status as its code" : "no empty body with the FIN";
        SSL_free(st);
    }
    report("hq status", why);
    finish(s);
}

static void case_deferred(SSL_CTX *ctx, uint16_t port)
{
    const char *why = NULL;
    SSL *s = client(ctx, 0, port, hq_interop, sizeof hq_interop);
    SSL *st[3] = { 0 };
    if (s == NULL)
        why = "no connection";
    for (int i = 0; why == NULL && i < 3; i++) {
        char target[32];
        snprintf(target, sizeof target, "/defer/%d", 20 + i * 30);
        if ((st[i] = request(s, target)) == NULL)
            why = "a stream could not be opened";
    }
    for (int i = 0; why == NULL && i < 3; i++) {
        uint8_t body[16];
        int fin;
        uint64_t reset;
        long long n = answer(st[i], body, sizeof body, &fin, &reset);
        if (n != 8 || !fin || memcmp(body, "deferred", 8) != 0)
            why = "a deferred answer did not come whole";
    }
    report("hq deferred", why);
    for (int i = 0; i < 3; i++)
        SSL_free(st[i]);
    finish(s);
}

/* key_updates: a key update case (`name`) - a 16 MiB transfer, read in pieces of 64 KiB at most, each waited for 20 s at
 * most (read_by), during which OpenSSL's client updates its keys twice (SSL_key_update): first a quarter of the way in,
 * then once `second` octets came - asked again on every read until OpenSSL takes it, as it refuses an update before the
 * last one's first packet is acknowledged (RFC 9001 6.1-5#2), each refusal's error cleared (a later SSL_get_error would
 * read it as the stream's). The transfer completes, every octet checked, the FIN after them. */
static void key_updates(SSL_CTX *ctx, uint16_t port, const char *name, size_t second)
{
    const char *why = "no connection";
    enum { SIZE = 16 << 20 };
    static char stalled[128];
    SSL *s = client(ctx, 0, port, hq_interop, sizeof hq_interop);
    if (s != NULL) {
        char target[32];
        snprintf(target, sizeof target, "/size/%d", SIZE);
        SSL *st = request(s, target);
        size_t got = 0;
        int updates = 0, fin = 0;
        why = st ? NULL : "no stream";
        while (why == NULL && !fin) {
            /* the body's next piece; past its end one octet more, which must be the FIN */
            size_t n = 0, room = SIZE - got < 65536 ? SIZE - got : 65536;
            int r = read_by(s, st, big + got, room ? room : 1, &n, now_ms() + 20000);
            if (r < 0) {
                snprintf(stalled, sizeof stalled, "the transfer stalled 20 s after %zu octets, %d update%s taken", got,
                         updates, updates == 1 ? "" : "s");
                why = stalled;
            } else if (r == 0) {
                if (SSL_get_error(st, 0) == SSL_ERROR_ZERO_RETURN)
                    fin = 1;
                else
                    why = "the transfer failed";
            } else if (room == 0) {
                why = "more than the body";
            } else {
                got += n;
                if ((updates == 0 && got >= SIZE / 4) || (updates == 1 && got >= second)) {
                    if (SSL_key_update(s, SSL_KEY_UPDATE_REQUESTED) == 1)
                        updates++;
                    else
                        ERR_clear_error();
                }
            }
        }
        if (why == NULL)
            why = check_size((long long)got, SIZE, fin, big);
        if (why == NULL && updates < 2)
            why = "OpenSSL took fewer than two key updates";
        SSL_free(st);
    }
    report(name, why);
    finish(s);
}

/* The key update cases: the second update three quarters of the way in (the first's long acknowledged, both sides'
 * previous keys long gone), and back to back - the second as soon as OpenSSL takes it, our answer to the first barely
 * sent. Back to back, OpenSSL 3.5.9 still waits one PTO before it takes the keys of a third generation (its RX key update
 * state UPDATING), so it drops our answer to its second update for that long: the whole flight our records hold, lost.
 * Until M4 step 7c's fix (quic_ack.asm) the server then sent PINGs alone forever, their acknowledgments counted for
 * nothing - CI run 48102622921 met it in the first case, its second update come soon by chance. */
static void case_key_update(SSL_CTX *ctx, uint16_t port)
{
    key_updates(ctx, port, "hq key update", (16u << 20) / 4 * 3);
}

static void case_key_updates_back_to_back(SSL_CTX *ctx, uint16_t port)
{
    key_updates(ctx, port, "hq key updates back to back", 0);
}

static void case_retry(SSL_CTX *ctx)
{
    uint16_t port = 0;
    httpasm_server *server = start_server(1, 0, HTTPASM_SERVER_QUIC_RETRY, &port);
    if (server == NULL) {
        report("hq retry", "the server did not start");
        return;
    }
    SSL *s = client(ctx, 0, port, hq_interop, sizeof hq_interop);
    SSL *st = s ? request(s, "/after-retry") : NULL;
    uint8_t body[64];
    int fin;
    uint64_t reset;
    long long n = st ? answer(st, body, sizeof body, &fin, &reset) : -2;
    report("hq retry", s == NULL ? "no connection" : n != 18 || !fin || memcmp(body, "hello /after-retry", 18) != 0
                                                         ? "not the body expected"
                                                         : NULL);
    SSL_free(st);
    finish(s);
    httpasm_server_destroy(server);
}

static void case_ipv6(SSL_CTX *ctx)
{
    uint16_t port = 0;
    httpasm_server *server = start_server(2, 1, 0, &port);
    if (server == NULL) {
        report("hq ipv6", "the server did not start");
        return;
    }
    SSL *s = client(ctx, 1, port, hq_interop, sizeof hq_interop);
    SSL *st = s ? request(s, "/six") : NULL;
    uint8_t body[64];
    int fin;
    uint64_t reset;
    long long n = st ? answer(st, body, sizeof body, &fin, &reset) : -2;
    report("hq ipv6", s == NULL ? "no connection" : n != 10 || !fin || memcmp(body, "hello /six", 10) != 0
                                                        ? "not the body expected"
                                                        : NULL);
    SSL_free(st);
    finish(s);
    httpasm_server_destroy(server);
}

static void case_workers(SSL_CTX *ctx)
{
    enum { CONNECTIONS = 32 };
    uint16_t port = 0;
    httpasm_server *server = start_server(4, 0, 0, &port);
    if (server == NULL) {
        report("hq workers", "the server did not start");
        return;
    }
    pthread_mutex_lock(&answered_lock);
    answered_count = 0;
    pthread_mutex_unlock(&answered_lock);
    SSL *s[CONNECTIONS] = { 0 }, *st[CONNECTIONS] = { 0 };
    const char *why = NULL;
    for (int i = 0; why == NULL && i < CONNECTIONS; i++)
        if ((s[i] = client(ctx, 0, port, hq_interop, sizeof hq_interop)) == NULL)
            why = "a connection failed";
    for (int i = 0; why == NULL && i < CONNECTIONS; i++) {
        char target[32];
        snprintf(target, sizeof target, "/c%d", i);
        if ((st[i] = request(s[i], target)) == NULL)
            why = "a stream could not be opened";
    }
    for (int i = 0; why == NULL && i < CONNECTIONS; i++) {
        uint8_t body[32];
        char expect[32];
        int length = snprintf(expect, sizeof expect, "hello /c%d", i), fin;
        uint64_t reset;
        long long n = answer(st[i], body, sizeof body, &fin, &reset);
        if (n != length || !fin || memcmp(body, expect, (size_t)length) != 0)
            why = "an answer was not the one expected";
    }
    pthread_mutex_lock(&answered_lock);
    int workers = answered_count;
    pthread_mutex_unlock(&answered_lock);
    if (why == NULL && workers < 2)
        why = "every connection was answered by one worker";
    printf("record hq workers: %d connections answered by %d of 4 workers\n", CONNECTIONS, workers);
    report("hq workers", why);
    for (int i = 0; i < CONNECTIONS; i++) {
        SSL_free(st[i]);
        finish(s[i]);
    }
    httpasm_server_destroy(server);
}

static void case_alpn(SSL_CTX *ctx, uint16_t port)
{
    SSL *s = client(ctx, 0, port, h3, sizeof h3);
    report("hq alpn", s != NULL ? "a handshake for h3 completed" : NULL);
    finish(s);
    ERR_clear_error();
}

/* The server stop for the stop case runs on its own thread: it returns only when every worker exited. */
static void *stop_server(void *arg)
{
    httpasm_server_stop(arg);
    return NULL;
}

static void case_stop(SSL_CTX *ctx)
{
    uint16_t port = 0;
    httpasm_server *server = start_server(1, 0, 0, &port);
    if (server == NULL) {
        report("hq stop", "the server did not start");
        return;
    }
    const char *why = NULL;
    SSL *s = client(ctx, 0, port, hq_interop, sizeof hq_interop);
    SSL *st = s ? request(s, "/before-stop") : NULL;
    uint8_t body[64];
    int fin;
    uint64_t reset;
    if (s == NULL || st == NULL || answer(st, body, sizeof body, &fin, &reset) != 18)
        why = "no answer before the stop";
    pthread_t stopper;
    uint64_t start = now_ms();
    pthread_create(&stopper, NULL, stop_server, server);
    SSL_CONN_CLOSE_INFO info;
    memset(&info, 0, sizeof info);
    int closed = 0;
    while (why == NULL && now_ms() - start < 3000 && !(closed = SSL_get_conn_close_info(s, &info, sizeof info))) {
        SSL_handle_events(s);
        struct timespec pause = { 0, 5000000L };
        nanosleep(&pause, NULL);
    }
    pthread_join(stopper, NULL);
    uint64_t took = now_ms() - start;
    if (why == NULL && !closed)
        why = "OpenSSL saw no close";
    else if (why == NULL && (info.error_code != 0 || (info.flags & SSL_CONN_CLOSE_FLAG_LOCAL) != 0))
        why = "the close was not the server's NO_ERROR";
    else if (why == NULL && took > 2500)
        why = "the stop waited for an idle connection";
    report("hq stop", why);
    SSL_free(st);
    finish(s);
    httpasm_server_destroy(server);
}

/* ---- setup ---- */

/* make_credential: a P-256 key and its self-signed certificate (CN localhost, a day either side of now), the DER kept and
 * the key loaded as ours. Returns 0 or -1. */
static int make_credential(void)
{
    EVP_PKEY *key = EVP_EC_gen("P-256");
    X509 *cert = X509_new();
    if (key == NULL || cert == NULL)
        return -1;
    X509_set_version(cert, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(cert), 1);
    X509_gmtime_adj(X509_getm_notBefore(cert), -86400);
    X509_gmtime_adj(X509_getm_notAfter(cert), 86400);
    X509_set_pubkey(cert, key);
    X509_NAME *name = X509_get_subject_name(cert);
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, (const unsigned char *)"localhost", -1, -1, 0);
    X509_set_issuer_name(cert, name);
    int n;
    if (X509_sign(cert, key, EVP_sha256()) == 0 || (n = i2d_X509(cert, NULL)) <= 0 || (size_t)n > sizeof server_der)
        return -1;
    uint8_t *p = server_der;
    i2d_X509(cert, &p);
    server_der_length = (size_t)n;
    BIO *bio = BIO_new(BIO_s_mem());
    if (bio == NULL || PEM_write_bio_PrivateKey(bio, key, NULL, NULL, 0, NULL, NULL) == 0)
        return -1;
    char *pem;
    long length = BIO_get_mem_data(bio, &pem);
    int loaded = httpasm_private_key_load(&our_key, (const uint8_t *)pem, (size_t)length);
    BIO_free(bio);
    X509_free(cert);
    EVP_PKEY_free(key);
    return loaded > 0 ? 0 : -1;
}

/* configure: the server's TLS 1.3 configuration (QUIC's, offering hq-interop) and its QUIC configuration (a server's,
 * with a reset key and a token key, transport parameters a real endpoint sends). Returns 0 or -1. */
static int configure(void)
{
    const uint8_t *chain[1] = { server_der };
    size_t lengths[1] = { server_der_length };
    tls_server.key = &our_key;
    tls_server.random = httpasm_tls_random;
    tls_server.time = httpasm_tls_time;
    tls_server.flags = HTTPASM_TLS_QUIC;
    tls_server.alpn = hq_interop;
    tls_server.alpn_length = sizeof hq_interop;
    if (httpasm_tls13_server_config_init(&tls_server, chain, lengths, 1, certificate, sizeof certificate) != 0)
        return -1;
    uint8_t token_octets[16];
    if (httpasm_tls_random(NULL, token_octets, 16) != 0 || httpasm_tls_random(NULL, reset_key, 32) != 0
        || httpasm_aes_gcm_init(&token_key, token_octets, 16) != 0)
        return -1;
    quic_config.flags = HTTPASM_QUIC_CF_SERVER;
    quic_config.tls_server = &tls_server;
    quic_config.params.max_idle_timeout = 30000;
    quic_config.params.initial_max_data = 16 << 20;
    quic_config.params.initial_max_stream_data_bidi_local = 1 << 20;
    quic_config.params.initial_max_stream_data_bidi_remote = 1 << 20;
    quic_config.params.initial_max_stream_data_uni = 1 << 20;
    quic_config.params.initial_max_streams_bidi = 128;
    quic_config.params.initial_max_streams_uni = 3;
    quic_config.params.present = (1ull << 0x01) | (1ull << 0x04) | (1ull << 0x05) | (1ull << 0x06) | (1ull << 0x07)
                                 | (1ull << 0x08) | (1ull << 0x09);
    quic_config.versions[0] = HTTPASM_QUIC_V1;
    quic_config.versions[1] = HTTPASM_QUIC_V2;
    quic_config.random = httpasm_tls_random;
    quic_config.reset_key = reset_key;
    quic_config.token_key = &token_key;
    return httpasm_quic_config_init(&quic_config) == 0 ? 0 : -1;
}

int main(void)
{
    if (make_credential() != 0 || configure() != 0) {
        fprintf(stderr, "hqossl: the setup failed\n");
        return 2;
    }
    SSL_CTX *ctx = SSL_CTX_new(OSSL_QUIC_client_method());
    if (ctx == NULL) {
        ERR_print_errors_fp(stderr);
        return 2;
    }
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);     /* the server's certificate is self-signed: not this test's subject */
    uint16_t port = 0;
    httpasm_server *server = start_server(2, 0, 0, &port);
    if (server == NULL)
        return 2;
    case_get(ctx, port);
    case_large(ctx, port);
    case_streams(ctx, port);
    case_status(ctx, port);
    case_deferred(ctx, port);
    case_key_update(ctx, port);
    case_key_updates_back_to_back(ctx, port);
    case_alpn(ctx, port);
    httpasm_server_destroy(server);
    case_retry(ctx);
    case_ipv6(ctx);
    case_workers(ctx);
    case_stop(ctx);
    SSL_CTX_free(ctx);
    OPENSSL_cleanse(&our_key, sizeof our_key);          /* the key's octets are the secret */
    return failures ? 1 : 0;
}
