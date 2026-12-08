/*
 * serve.c - httpasm-serve: HttpAsm's server as a program, for what drives a server from outside
 * (docs/DESIGN.md M2 step 6): tlsfuzzer's scripts, interop with curl and browsers, and the
 * benchmarks against nginx and h2o. One process serving HTTP/1.1 and HTTP/2 over TLS 1.3 and (M3
 * step 9) TLS 1.2 - the library's default, both offered - (or in the clear without a certificate)
 * on one port until SIGINT or SIGTERM:
 *
 *   GET /             a small page naming the connection (protocol, TLS version - "over TLS 1.2" or
 *                     "over TLS 1.3" (M3 step 10c) -, suite, group, scheme, whether it resumed or
 *                     came in 0-RTT): what a person in a browser checks;
 *   GET /bytes/N      N octets of 'x' (16 MiB at most): throughput;
 *   POST /echo        the body back;
 *   GET /push         (M4 step 8) server push: /pushed.css promised first (HTTP/2 and HTTP/3; nothing
 *                     where the version has no push or the client refuses it) and answered with
 *                     "body{}", then a line saying whether it was;
 *   anything else     the small page.
 *
 * Options (each a word and its value, any order):
 *   --port N           the port (default 4433; 0: any, printed)
 *   --bind ADDRESS     the address, IPv4 (A.B.C.D) or IPv6 (::1; M4 step 6a) - the server listens
 *                      on that family alone (default 127.0.0.1)
 *   --cert FILE        the certificate chain (PEM, the leaf first); with --key: TLS
 *   --key FILE         its private key (PEM or DER)
 *   --client-auth MODE none (default), request (a certificate asked for), require, or post (none
 *                      asked in the handshake, the chain's span kept for --pha's request)
 *   --client-trust FILE (M3 6f, with --client-auth) a PEM bundle of anchors: the engine validates
 *                      every client chain against them (clientAuth), its alert ending a handshake
 *                      whose chain fails; the page then says "client verified"
 *   --groups LIST      NamedGroups in order, comma-separated numbers (0x1d or 29), default the
 *                      library's
 *   --suites LIST      cipher suites in order, as --groups (0x1301 ...), default the library's
 *   --group-order on   HTTPASM_TLS_SERVER_GROUP_ORDER: our first group the client supports, even
 *                      at a HelloRetryRequest's cost (default off: a shared group is taken)
 *   --alpn LIST        protocols offered, comma-separated (default h2,http/1.1; "none": none)
 *   --tickets N        tickets after a full handshake (default 2; 0: no tickets, no resumption)
 *   --early-data N     0-RTT octets a ticket allows (default 0: no 0-RTT); 0-RTT runs on a
 *                      single-use ticket store (RFC 9846 8.1) shared by the workers
 *   --compression L    certificate compression algorithms, comma-separated: zlib, brotli, zstd
 *   --legacy-pkcs1 on  RFC 9963's rsa_pkcs1_*_legacy offered for client certificates
 *   --keylog FILE      the key log (SSLKEYLOGFILE lines, RFC 9850) appended to FILE: for
 *                      reading a capture in Wireshark. NEVER in production
 *   --uring on         every worker on its own io_uring (default epoll)
 *   --workers N        worker threads (default: the CPUs)
 *   --max-message N    the largest handshake message taken (default the engine's 16,384: a
 *                      bound against memory exhaustion; tlsfuzzer's large-hello scripts send
 *                      64 KiB and more)
 *   --echo on          no HTTP: a raw TLS echo server (1.3 and 1.2) on the engine itself (one connection
 *                      at a time, every read written back, until close_notify) - what
 *                      tlsfuzzer's length and record scripts expect of a server (as its own
 *                      tlslite server's echo mode); client authentication, groups, suites,
 *                      ALPN, tickets and the key log as above
 *   --pha on           (with --echo and --client-auth) a certificate asked for right after the
 *                      handshake (httpasm_tls13_request_certificate, RFC 9846 4.7.2) of a client
 *                      that offered post_handshake_auth: tlsfuzzer's post-handshake script
 *   --key-update on    (with --echo) a read that begins "GET /keyupdate" is echoed after a
 *                      KeyUpdate of ours that asks the peer to update too (httpasm_tls13_key_update,
 *                      4.7.3): tlsfuzzer's server KeyUpdate script
 *   --ech-config FILE  (all three together) Encrypted Client Hello (RFC 9849), shared mode: one
 *   --ech-key FILE     ECHConfig and its raw private key, and the ECHConfigList sent as
 *   --ech-list FILE    retry_configs - the files `bssl generate-ech` writes (-out-ech-config,
 *                      -out-private-key, -out-ech-config-list); the page then says whether the
 *                      connection's ECH was accepted
 *   --versions V       (M3 step 10c) the TLS versions spoken: both (default - TLS 1.3, and TLS 1.2
 *                      to a hello that offers no more, its ServerHello's random ending in RFC 9846
 *                      4.1.3's DOWNGRD sentinel), 1.3 (HTTPASM_TLS_TLS13_ONLY: a TLS 1.2 hello
 *                      refused with protocol_version), or 1.2 (HTTPASM_TLS_TLS12_ONLY: TLS 1.2 even
 *                      to a hello offering 1.3, with no sentinel - a 1.3-capable client checks that,
 *                      which is what the interop cases held to it prove; a hello offering 1.3
 *                      alone refused with protocol_version). Init refuses 1.2 beside --ech-config
 *   --h3 on            (M4 step 7d; with --cert and --key, not with --versions 1.2 or --echo) HTTP/3 over QUIC
 *                      on the port's UDP side too, under the same key and chain (a configuration of its own:
 *                      QUIC's TLS offers "h3" alone); the HTTPS answers of HTTP/1.1 and HTTP/2 then advertise it
 *                      (Alt-Svc: h3=":PORT"; ma=86400, httpasm.h) - how curl's alt-svc cache and the browsers
 *                      learn of it - and the page names HTTP/3 when it came over it
 *   --alt-svc off      (M4 step 7d, with --h3 on) no advertisement (HTTPASM_SERVER_NO_ALT_SVC): what it costs is
 *                      measured against the same build with it
 *
 * It prints "httpasm-serve: listening on ADDR:PORT ..." once it serves, then waits for a signal.
 * Exit status: 0 after a clean stop; 2 for a bad option or file; 1 when the server would not
 * start.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "httpasm.h"

/* ---- Options. */

/* The options as parsed (main's). */
static struct {
    unsigned port;
    const char *bind;
    const char *cert, *key;
    uint32_t auth_flags;
    uint16_t groups[HTTPASM_TLS_GROUPS_MAX];
    uint32_t group_count;
    uint16_t suites[4];
    uint32_t suite_count;
    int group_order;
    const char *alpn;
    unsigned tickets;
    uint32_t early_data;
    uint32_t compression;
    int legacy_pkcs1;
    const char *keylog;
    int uring;
    unsigned workers;
    uint32_t max_message;
    int echo;
    int pha;
    int key_update;
    const char *ech_config, *ech_key, *ech_list;
    const char *client_trust;           /* (6f) the anchors clients' chains are validated against */
    uint32_t version_flags;             /* (10c) --versions: 0 (both), HTTPASM_TLS_TLS13_ONLY or _TLS12_ONLY */
    int h3;                             /* (M4 step 7d) --h3: HTTP/3 over QUIC on the port's UDP side too */
    int no_alt_svc;                     /* (M4 step 7d) --alt-svc off: HTTPASM_SERVER_NO_ALT_SVC */
} opt = { .port = 4433, .bind = "127.0.0.1", .alpn = "h2,http/1.1", .tickets = 2 };

/* usage: the bad option's message and exit 2.
 *   what  what was wrong. */
static void usage(const char *what)
{
    fprintf(stderr, "httpasm-serve: %s (see the options in tests/interop/serve.c)\n", what);
    exit(2);
}

/* speaks: (M3 step 10c) the TLS versions the configuration speaks, as --versions chose them, for the
 * listening line - which tests/interop/run.sh reads for "listening" and the port alone (tlsfuzzer's
 * runner waits on the port itself), so these words may change without breaking a script; a person
 * reads which versions the server serves.
 * Returns a constant string. */
static const char *speaks(void)
{
    return opt.version_flags == HTTPASM_TLS_TLS12_ONLY   ? "TLS 1.2"
           : opt.version_flags == HTTPASM_TLS_TLS13_ONLY ? "TLS 1.3"
                                                         : "TLS 1.3 and 1.2";
}

/* numbers: a comma-separated list of numbers (decimal or 0x hex) into out.
 *   text  the list; out, room  the array and its entries. Returns the count; a bad entry exits. */
static uint32_t numbers(const char *text, uint16_t *out, uint32_t room)
{
    uint32_t n = 0;
    while (*text != '\0') {
        char *end;
        unsigned long v = strtoul(text, &end, 0);
        if (end == text || v > 0xFFFF || n == room)
            usage("a list of numbers expected");
        out[n++] = (uint16_t)v;
        text = *end == ',' ? end + 1 : end;
        if (*end != ',' && *end != '\0')
            usage("a list of numbers expected");
    }
    return n;
}

/* ---- The files. */

/* read_file: a whole file into a new buffer, its length in *length. Exits 2 when it cannot.
 *   path  the file. */
static uint8_t *read_file(const char *path, size_t *length)
{
    FILE *f = fopen(path, "rb");
    if (f == NULL) {
        fprintf(stderr, "httpasm-serve: %s: %s\n", path, strerror(errno));
        exit(2);
    }
    size_t capacity = 4096, n = 0;
    uint8_t *data = malloc(capacity);
    for (;;) {
        if (data == NULL)
            usage("out of memory");
        n += fread(data + n, 1, capacity - n, f);
        if (n < capacity)
            break;
        capacity *= 2;
        data = realloc(data, capacity);
    }
    fclose(f);
    *length = n;
    return data;
}

/* ---- The single-use ticket store, 0-RTT's (shared by the workers: a lock). */

#define STORE_SLOTS 4096
static struct {
    int used;
    uint8_t identity[16];
    httpasm_tls13_ticket_state state;
} store[STORE_SLOTS];
static unsigned store_next;
static pthread_mutex_t store_lock = PTHREAD_MUTEX_INITIALIZER;

/* store_put: keeps a ticket's state under 16 random octets (httpasm_tls_ticket_store_fn).
 *   context  unused; state  the ticket's; identity, capacity  the identity's room. Returns 16,
 *   or 0 (no ticket) without room or randomness. The oldest of STORE_SLOTS is overwritten. */
static int64_t store_put(void *context, const httpasm_tls13_ticket_state *state, uint8_t *identity, size_t capacity)
{
    (void)context;
    uint8_t id[16];
    if (capacity < 16 || httpasm_tls_random(NULL, id, sizeof id) != 0)
        return 0;
    pthread_mutex_lock(&store_lock);
    unsigned slot = store_next++ % STORE_SLOTS;
    memcpy(store[slot].identity, id, 16);
    store[slot].state = *state;
    store[slot].used = 1;
    pthread_mutex_unlock(&store_lock);
    memcpy(identity, id, 16);
    return 16;
}

/* store_take: an identity's state, deleted as it is taken (httpasm_tls_ticket_take_fn: single
 * use, RFC 9846 8.1). A linear search: a test server's store is small.
 *   context  unused; identity, length  the offered identity; state  filled. Returns 0, or -1. */
static int store_take(void *context, const uint8_t *identity, size_t length, httpasm_tls13_ticket_state *state)
{
    (void)context;
    if (length != 16)
        return -1;
    int found = -1;
    pthread_mutex_lock(&store_lock);
    for (int i = 0; i < STORE_SLOTS; i++) {
        if (store[i].used && memcmp(store[i].identity, identity, 16) == 0) {
            *state = store[i].state;
            store[i].used = 0;
            memset(&store[i].state, 0, sizeof store[i].state);   /* (its PSK) */
            found = 0;
            break;
        }
    }
    pthread_mutex_unlock(&store_lock);
    return found;
}

/* ---- The key log (--keylog). */

static FILE *keylog_file;
static pthread_mutex_t keylog_lock = PTHREAD_MUTEX_INITIALIZER;

/* keylog: one secret as an SSLKEYLOGFILE line (httpasm_tls_keylog_fn), under a lock (every
 * worker logs).
 *   context  unused; label, random, secret, length  the engine's. */
static void keylog(void *context, const char *label, const uint8_t random[32], const uint8_t *secret, size_t length)
{
    (void)context;
    pthread_mutex_lock(&keylog_lock);
    fprintf(keylog_file, "%s ", label);
    for (int i = 0; i < 32; i++)
        fprintf(keylog_file, "%02x", random[i]);
    fputc(' ', keylog_file);
    for (size_t i = 0; i < length; i++)
        fprintf(keylog_file, "%02x", secret[i]);
    fputc('\n', keylog_file);
    fflush(keylog_file);
    pthread_mutex_unlock(&keylog_lock);
}

/* ---- The handler. */

/* x16m: /bytes/N's octets ('x' up to 16 MiB). */
static uint8_t x16m[16 << 20];

/* target_starts: whether the request-target starts with prefix (its length into *n). */
static int target_starts(const httpasm_request *r, const char *prefix, size_t *n)
{
    *n = strlen(prefix);
    return r->target_length >= *n && memcmp(r->target, prefix, *n) == 0;
}

/* handler: the routes in this file's header. Synchronous: every answer goes at once.
 *   context  unused; exchange  the request's. */
static void handler(void *context, httpasm_exchange *exchange)
{
    (void)context;
    const httpasm_request *r = httpasm_exchange_request(exchange);
    size_t n;
    if (target_starts(r, "/bytes/", &n)) {
        unsigned long size = 0;
        for (size_t i = n; i < r->target_length && r->target[i] >= '0' && r->target[i] <= '9' && size <= sizeof x16m; i++)
            size = size * 10 + (unsigned long)(r->target[i] - '0');
        if (size > sizeof x16m)
            size = sizeof x16m;
        httpasm_exchange_respond(exchange, 200, NULL, 0, x16m, size);
        return;
    }
    if (target_starts(r, "/echo", &n) && r->target_length == n) {
        size_t length = 0;
        const uint8_t *body = httpasm_exchange_body(exchange, &length);
        httpasm_exchange_respond(exchange, 200, NULL, 0, body, length);
        return;
    }
    if (target_starts(r, "/push", &n) && r->target_length == n) {
        /* (M4 step 8) A stylesheet promised before the page and answered at once; the page says whether it went (a
           version without push, or a client refusing it, gets NULL: nothing promised). */
        static const httpasm_request style = { .method = (const uint8_t *)"GET", .method_length = 3,
                                               .target = (const uint8_t *)"/pushed.css", .target_length = 11 };
        static const httpasm_field css = { (const uint8_t *)"content-type", (const uint8_t *)"text/css", 12, 8, 0, 0, 0 };
        httpasm_exchange *promise = httpasm_exchange_push(exchange, &style);
        if (promise != NULL)
            httpasm_exchange_respond(promise, 200, &css, 1, (const uint8_t *)"body{}", 6);
        const char *said = promise != NULL ? "pushed /pushed.css\n" : "pushed nothing\n";
        httpasm_exchange_respond(exchange, 200, NULL, 0, (const uint8_t *)said, strlen(said));
        return;
    }
    /* the page: what this connection negotiated */
    char page[1024];
    int len;
    const httpasm_tls13_connection *tls = httpasm_exchange_tls(exchange);
    const char *version = r->version == 30 ? "HTTP/3" : r->version == 20 ? "HTTP/2" : r->version == 10 ? "HTTP/1.0" : "HTTP/1.1";
    if (tls != NULL) {
        uint32_t suite = 0, group = 0, scheme = 0;
        httpasm_tls13_negotiated(tls, &suite, &group, &scheme);
        int resumed = httpasm_tls13_resumed(tls, NULL);
        int ech = httpasm_tls13_ech(tls, NULL, NULL);
        int verified = httpasm_tls13_peer_verified(tls, NULL);
        /* (M3 step 10c) the version the connection speaks: TLS 1.2 when the hello offered no more (M3 step 9), so
           the interop cases held to TLS 1.2 can tell it from TLS 1.3 by the page alone */
        const char *tls_version = httpasm_tls13_version(tls) == 0x0303 ? "1.2" : "1.3";
        len = snprintf(page, sizeof page,
                       "<!doctype html><title>HttpAsm</title><h1>HttpAsm</h1><p>%s over TLS %s: suite 0x%04x, group 0x%04x, "
                       "scheme 0x%04x%s%s%s%s.</p>\n",
                       version, tls_version, suite, group, scheme, resumed > 0 ? ", resumed" : "",
                       (r->flags & HTTPASM_REQUEST_EARLY_DATA) ? ", this request in 0-RTT" : "",
                       ech == HTTPASM_TLS_ECH_ACCEPTED ? ", ECH accepted" : ech == HTTPASM_TLS_ECH_REJECTED ? ", ECH rejected" : "",
                       verified != 0 ? ", client verified" : "");
    } else {
        len = snprintf(page, sizeof page, "<!doctype html><title>HttpAsm</title><h1>HttpAsm</h1><p>%s in the clear.</p>\n", version);
    }
    static const httpasm_field type = { (const uint8_t *)"content-type", (const uint8_t *)"text/html; charset=utf-8", 12, 24, 0, 0, 0 };
    httpasm_exchange_respond(exchange, 200, &type, 1, (const uint8_t *)page, (size_t)len);
}

/* ---- The program. */

static volatile sig_atomic_t stopping;

/* ---- --echo: a raw TLS echo server on the engine itself. */

/* send_all: octets to a socket, every one (EINTR retried). Returns 0, or -1. */
static int send_all(int fd, const uint8_t *data, size_t n)
{
    while (n > 0) {
        ssize_t sent = send(fd, data, n, MSG_NOSIGNAL);
        if (sent < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        data += sent;
        n -= (size_t)sent;
    }
    return 0;
}

/* flush_output: the engine's whole output to the socket. Returns 0, or -1. */
static int flush_output(httpasm_tls13_connection *c, int fd)
{
    const uint8_t *out;
    size_t n;
    while ((n = httpasm_tls13_output(c, &out)) > 0) {
        if (send_all(fd, out, n) != 0)
            return -1;
        httpasm_tls13_output_done(c, n);
    }
    return 0;
}

/* echo_connection: one connection served: the handshake, then every application data read
 * written back, until the peer's close_notify (ours answers it), its FIN, a failure (our alert
 * sent first) or the socket's error.
 *   fd  the accepted socket; config  the TLS configuration. */
static void echo_connection(int fd, const httpasm_tls13_server_config *config)
{
    httpasm_tls13_connection *c = aligned_alloc(64, (sizeof *c + 63) / 64 * 64);
    /* the memory the configuration asks, and two whole records more: the output span is the rest,
     * and with room for a whole record each read goes back in one record as it came (an output
     * of the flight's size alone cuts a 16 KiB read in two - allowed, but tlsfuzzer's length
     * scripts expect one record) */
    size_t memory_length = config->memory + 2 * (5 + 16384 + 256);
    uint8_t *memory = malloc(memory_length);
    size_t capacity = (size_t)config->max_message + 64 * 1024;   /* records of the largest message */
    uint8_t *in = malloc(capacity);
    if (c == NULL || memory == NULL || in == NULL || httpasm_tls13_server_init(c, config, memory, memory_length) != 0)
        goto out;
    size_t start = 0, end = 0;
    for (;;) {
        httpasm_tls13_event e;
        int64_t n = end - start >= 5 ? httpasm_tls13_receive(c, in + start, end - start, &e) : 0;
        if (n < 0) {
            flush_output(c, fd);               /* our alert, if it was ours */
            break;
        }
        if (n > 0) {
            start += (size_t)n;
            if (e.kind == HTTPASM_TLS_EVENT_CONNECTED && opt.pha) {
                /* post-handshake authentication asked at once, after the tickets the engine
                 * queued with the handshake's end; -1 (nothing queued) for a client that did not
                 * offer it, which is then never asked */
                httpasm_tls13_request_certificate(c);
            } else if (e.kind == HTTPASM_TLS_EVENT_DATA || e.kind == HTTPASM_TLS_EVENT_EARLY_DATA) {
                /* the key update asked for by the read's first words: ours goes first (asking
                 * the peer's too), so the echo below is the first record under our next key */
                static const char ask[] = "GET /keyupdate";
                if (opt.key_update && e.kind == HTTPASM_TLS_EVENT_DATA && e.length >= sizeof ask - 1
                    && memcmp(e.data, ask, sizeof ask - 1) == 0 && httpasm_tls13_key_update(c, 1) != 0)
                    goto out;
                /* back as it came (0.5-RTT for early data): as much as the engine takes, the
                 * output written between */
                size_t done = 0;
                while (done < e.length) {
                    int64_t took = httpasm_tls13_send(c, e.data + done, e.length - done);
                    if (took < 0 || flush_output(c, fd) != 0)
                        goto out;
                    done += (size_t)took;
                }
            } else if (e.kind == HTTPASM_TLS_EVENT_CLOSED) {
                httpasm_tls13_close(c);
                flush_output(c, fd);
                break;
            }
            if (flush_output(c, fd) != 0)
                break;
            continue;
        }
        if (flush_output(c, fd) != 0)
            break;
        /* no whole record: room made, then more read */
        if (start > 0) {
            memmove(in, in + start, end - start);
            end -= start;
            start = 0;
        }
        if (end == capacity)
            break;
        ssize_t got = recv(fd, in + end, capacity - end, 0);
        if (got <= 0) {
            if (got < 0 && errno == EINTR && !stopping)
                continue;
            break;                              /* the peer's FIN, or a stop */
        }
        end += (size_t)got;
    }
out:
    if (c != NULL)
        httpasm_tls13_wipe(c);
    free(c);
    free(memory);
    free(in);
    shutdown(fd, SHUT_WR);
    close(fd);
}

/* run_echo: the echo server's accept loop on bind:port, one connection at a time, until a
 * signal. Returns 0, or 1 when it cannot listen.
 *   address  the IPv4 address (network order); config  the TLS configuration. */
static int run_echo(uint32_t address, const httpasm_tls13_server_config *config)
{
    int listener = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    int one = 1;
    setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons((uint16_t)opt.port), .sin_addr.s_addr = address };
    socklen_t length = sizeof a;
    if (listener < 0 || bind(listener, (struct sockaddr *)&a, sizeof a) != 0 || listen(listener, 64) != 0
        || getsockname(listener, (struct sockaddr *)&a, &length) != 0) {
        fprintf(stderr, "httpasm-serve: cannot listen: %s\n", strerror(errno));
        return 1;
    }
    printf("httpasm-serve: listening on %s:%u (%s, echo)\n", opt.bind, ntohs(a.sin_port), speaks());
    fflush(stdout);
    while (!stopping) {
        int fd = accept4(listener, NULL, NULL, SOCK_CLOEXEC);
        if (fd < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        int nodelay = 1;
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof nodelay);
        echo_connection(fd, config);
    }
    close(listener);
    return 0;
}

/* on_signal: SIGINT and SIGTERM end the wait. */
static void on_signal(int sig)
{
    (void)sig;
    stopping = 1;
}

/* alpn_list: a comma-separated protocol list into a ProtocolNameList's contents. Returns its
 * octets (0 for "none").
 *   text  the list; out  room for 512 octets. */
static uint32_t alpn_list(const char *text, uint8_t *out)
{
    if (strcmp(text, "none") == 0)
        return 0;
    uint32_t n = 0;
    while (*text != '\0') {
        const char *comma = strchr(text, ',');
        size_t len = comma != NULL ? (size_t)(comma - text) : strlen(text);
        if (len == 0 || len > 255 || n + 1 + len > 512)
            usage("a bad --alpn list");
        out[n++] = (uint8_t)len;
        memcpy(out + n, text, len);
        n += (uint32_t)len;
        text += len + (comma != NULL);
    }
    return n;
}

int main(int argc, char **argv)
{
    for (int i = 1; i < argc; i++) {
        const char *name = argv[i];
        if (i + 1 >= argc)
            usage("an option without its value");
        const char *value = argv[++i];
        if (strcmp(name, "--port") == 0)
            opt.port = (unsigned)strtoul(value, NULL, 10);
        else if (strcmp(name, "--bind") == 0)
            opt.bind = value;
        else if (strcmp(name, "--cert") == 0)
            opt.cert = value;
        else if (strcmp(name, "--key") == 0)
            opt.key = value;
        else if (strcmp(name, "--client-auth") == 0)
            opt.auth_flags = strcmp(value, "require") == 0   ? HTTPASM_TLS_CLIENT_AUTH_REQUIRE
                             : strcmp(value, "request") == 0 ? HTTPASM_TLS_CLIENT_AUTH_REQUEST
                             : strcmp(value, "post") == 0    ? HTTPASM_TLS_CLIENT_AUTH_POST
                             : strcmp(value, "none") == 0    ? 0
                                                             : (usage("--client-auth none|request|require|post"), 0);
        else if (strcmp(name, "--client-trust") == 0)
            opt.client_trust = value;
        else if (strcmp(name, "--groups") == 0)
            opt.group_count = numbers(value, opt.groups, HTTPASM_TLS_GROUPS_MAX);
        else if (strcmp(name, "--suites") == 0)
            opt.suite_count = numbers(value, opt.suites, 4);
        else if (strcmp(name, "--group-order") == 0)
            opt.group_order = strcmp(value, "on") == 0;
        else if (strcmp(name, "--alpn") == 0)
            opt.alpn = value;
        else if (strcmp(name, "--tickets") == 0)
            opt.tickets = (unsigned)strtoul(value, NULL, 10);
        else if (strcmp(name, "--early-data") == 0)
            opt.early_data = (uint32_t)strtoul(value, NULL, 10);
        else if (strcmp(name, "--compression") == 0) {
            if (strstr(value, "zlib") != NULL)
                opt.compression |= HTTPASM_TLS_COMPRESS_ZLIB;
            if (strstr(value, "brotli") != NULL)
                opt.compression |= HTTPASM_TLS_COMPRESS_BROTLI;
            if (strstr(value, "zstd") != NULL)
                opt.compression |= HTTPASM_TLS_COMPRESS_ZSTD;
        } else if (strcmp(name, "--legacy-pkcs1") == 0)
            opt.legacy_pkcs1 = strcmp(value, "on") == 0;
        else if (strcmp(name, "--keylog") == 0)
            opt.keylog = value;
        else if (strcmp(name, "--uring") == 0)
            opt.uring = strcmp(value, "on") == 0;
        else if (strcmp(name, "--workers") == 0)
            opt.workers = (unsigned)strtoul(value, NULL, 10);
        else if (strcmp(name, "--max-message") == 0)
            opt.max_message = (uint32_t)strtoul(value, NULL, 10);
        else if (strcmp(name, "--echo") == 0)
            opt.echo = strcmp(value, "on") == 0;
        else if (strcmp(name, "--pha") == 0)
            opt.pha = strcmp(value, "on") == 0;
        else if (strcmp(name, "--ech-config") == 0)
            opt.ech_config = value;
        else if (strcmp(name, "--ech-key") == 0)
            opt.ech_key = value;
        else if (strcmp(name, "--ech-list") == 0)
            opt.ech_list = value;
        else if (strcmp(name, "--key-update") == 0)
            opt.key_update = strcmp(value, "on") == 0;
        else if (strcmp(name, "--h3") == 0)
            opt.h3 = strcmp(value, "on") == 0;
        else if (strcmp(name, "--alt-svc") == 0)
            opt.no_alt_svc = strcmp(value, "off") == 0;
        else if (strcmp(name, "--versions") == 0)
            /* (10c) an unknown value is a usage error, never "both": a case meant to hold the server to one
               version must not pass by speaking both */
            opt.version_flags = strcmp(value, "1.2") == 0    ? HTTPASM_TLS_TLS12_ONLY
                                : strcmp(value, "1.3") == 0  ? HTTPASM_TLS_TLS13_ONLY
                                : strcmp(value, "both") == 0 ? 0
                                                             : (usage("--versions both|1.3|1.2"), 0);
        else
            usage("an unknown option");
    }
    if ((opt.cert == NULL) != (opt.key == NULL))
        usage("--cert and --key go together");
    memset(x16m, 'x', sizeof x16m);

    /* TLS: the key, the chain, the configuration */
    static httpasm_tls13_server_config config;
    static httpasm_tls13_ticket_keys keys;
    static uint8_t alpn[512];
    httpasm_private_key *key = NULL;
    if (opt.cert != NULL) {
        size_t key_length, chain_length;
        uint8_t *key_text = read_file(opt.key, &key_length);
        uint8_t *chain_text = read_file(opt.cert, &chain_length);
        key = aligned_alloc(64, (sizeof *key + 63) / 64 * 64);
        if (key == NULL || httpasm_private_key_load(key, key_text, key_length) <= 0)
            usage("the key does not load");
        size_t capacity = 0, count = 0;
        httpasm_pem_certificates(chain_text, chain_length, NULL, &capacity, NULL, NULL, &count);
        if (count == 0 || count > 16)
            usage("the certificate file holds no chain (or more than 16 certificates)");
        static const uint8_t *certificates[16];
        static size_t lengths[16];
        uint8_t *der = malloc(capacity);
        count = 16;
        if (der == NULL || httpasm_pem_certificates(chain_text, chain_length, der, &capacity, certificates, lengths, &count) != 0)
            usage("the certificate file does not read");
        config.key = key;
        config.random = httpasm_tls_random;
        config.time = httpasm_tls_time;
        memcpy(config.groups, opt.groups, sizeof opt.groups);
        config.group_count = opt.group_count;
        memcpy(config.suites, opt.suites, sizeof opt.suites);
        config.suite_count = opt.suite_count;
        config.flags = opt.auth_flags | (opt.group_order ? HTTPASM_TLS_SERVER_GROUP_ORDER : 0)
                       | (opt.legacy_pkcs1 ? HTTPASM_TLS_LEGACY_PKCS1 : 0) | opt.version_flags;
        config.alpn_length = alpn_list(opt.alpn, alpn);
        config.alpn = config.alpn_length != 0 ? alpn : NULL;
        config.compression = opt.compression;
        config.max_message = opt.max_message;
        if (opt.client_trust != NULL) {
            /* (6f) the anchors loaded by the library's own loader (allocated to fit, kept for the
               program's life: every connection reads them) */
            const char *paths[1] = { opt.client_trust };
            int error = 0;
            httpasm_trust_store *store = httpasm_trust_store_load(paths, 1, &error);
            if (store == NULL || store->count == 0)
                usage("--client-trust names no PEM bundle of anchors");
            config.trust = store;
        }
        if (opt.tickets > 0) {
            config.tickets = (uint8_t)opt.tickets;
            if (opt.early_data > 0) {
                config.ticket_store = store_put;
                config.ticket_take = store_take;
                config.max_early_data = opt.early_data;
            } else {
                uint8_t name[16], secret[32];
                if (httpasm_tls_random(NULL, name, 16) != 0 || httpasm_tls_random(NULL, secret, 32) != 0
                    || httpasm_tls13_ticket_keys_add(&keys, name, secret) != 0)
                    usage("the ticket keys");
                config.ticket_keys = &keys;
            }
        }
        if (opt.keylog != NULL) {
            keylog_file = fopen(opt.keylog, "a");
            if (keylog_file == NULL)
                usage("the key log does not open");
            config.keylog = keylog;
        }
        /* ECH (shared mode): the one key, its config, and the list sent as retry_configs - the
         * engine keeps them by pointer, so they live as long as the program */
        if ((opt.ech_config != NULL) + (opt.ech_key != NULL) + (opt.ech_list != NULL) != 0) {
            if (opt.ech_config == NULL || opt.ech_key == NULL || opt.ech_list == NULL)
                usage("--ech-config, --ech-key and --ech-list go together");
            static httpasm_tls_ech_key ech;
            ech.config = read_file(opt.ech_config, &ech.config_length);
            ech.key = read_file(opt.ech_key, &ech.key_length);
            size_t list_length;
            config.ech_retry = read_file(opt.ech_list, &list_length);
            config.ech_retry_length = list_length;
            config.ech_keys = &ech;
            config.ech_key_count = 1;
        }
        int r = httpasm_tls13_server_config_init(&config, certificates, lengths, count, NULL, 0);
        uint8_t *buffer = NULL;
        if (r == -3) {
            buffer = malloc(config.certificate_length);
            r = buffer == NULL ? -1 : httpasm_tls13_server_config_init(&config, certificates, lengths, count, buffer, config.certificate_length);
        }
        if (r != 0) {
            fprintf(stderr, "httpasm-serve: the TLS configuration was refused (%d)\n", r);
            return 2;
        }
    }

    /* (M4 step 7d) --h3: HTTP/3 over QUIC beside TCP - a TLS configuration of QUIC's own (HTTPASM_TLS_QUIC, "h3" alone:
     * QUIC is TLS 1.3's, RFC 9001 4.2) under the same key and chain, and the server's QUIC configuration with the
     * transport parameters a real endpoint sends (hqossl.c's, HTTP/3's three unidirectional streams among them: RFC
     * 9114 6.2), a random reset key and token key - all static: the server keeps them by pointer for its life. */
    static httpasm_tls13_server_config quic_tls;
    static httpasm_quic_config quic;
    static httpasm_aes_gcm_key token_key __attribute__((aligned(16)));
    static uint8_t reset_key[32];
    if (opt.h3) {
        static const uint8_t h3_alpn[] = { 2, 'h', '3' };
        if (opt.cert == NULL || opt.echo || opt.version_flags == HTTPASM_TLS_TLS12_ONLY)
            usage("--h3 needs --cert and --key, and neither --echo nor --versions 1.2");
        quic_tls.key = key;
        quic_tls.random = httpasm_tls_random;
        quic_tls.time = httpasm_tls_time;
        quic_tls.flags = HTTPASM_TLS_QUIC;
        quic_tls.alpn = h3_alpn;
        quic_tls.alpn_length = sizeof h3_alpn;
        size_t chain_length;
        uint8_t *chain_text = read_file(opt.cert, &chain_length);
        size_t capacity = 0, count = 0;
        httpasm_pem_certificates(chain_text, chain_length, NULL, &capacity, NULL, NULL, &count);
        static const uint8_t *quic_certificates[16];
        static size_t quic_lengths[16];
        uint8_t *der = malloc(capacity);
        count = 16;
        if (der == NULL
            || httpasm_pem_certificates(chain_text, chain_length, der, &capacity, quic_certificates, quic_lengths, &count) != 0)
            usage("the certificate file does not read");
        int r = httpasm_tls13_server_config_init(&quic_tls, quic_certificates, quic_lengths, count, NULL, 0);
        if (r == -3) {
            uint8_t *buffer = malloc(quic_tls.certificate_length);
            r = buffer == NULL ? -1
                               : httpasm_tls13_server_config_init(&quic_tls, quic_certificates, quic_lengths, count, buffer,
                                                                   quic_tls.certificate_length);
        }
        uint8_t token_octets[16];
        if (r != 0 || httpasm_tls_random(NULL, token_octets, 16) != 0 || httpasm_tls_random(NULL, reset_key, 32) != 0
            || httpasm_aes_gcm_init(&token_key, token_octets, 16) != 0) {
            fprintf(stderr, "httpasm-serve: QUIC's TLS configuration or keys were refused (%d)\n", r);
            return 2;
        }
        quic.flags = HTTPASM_QUIC_CF_SERVER;
        quic.tls_server = &quic_tls;
        quic.params.max_idle_timeout = 30000;
        quic.params.initial_max_data = 16 << 20;
        quic.params.initial_max_stream_data_bidi_local = 1 << 20;
        quic.params.initial_max_stream_data_bidi_remote = 1 << 20;
        quic.params.initial_max_stream_data_uni = 1 << 20;
        quic.params.initial_max_streams_bidi = 128;
        quic.params.initial_max_streams_uni = 3;
        quic.params.present = (1ull << 0x01) | (1ull << 0x04) | (1ull << 0x05) | (1ull << 0x06) | (1ull << 0x07)
                              | (1ull << 0x08) | (1ull << 0x09);
        quic.versions[0] = HTTPASM_QUIC_V1;
        quic.versions[1] = HTTPASM_QUIC_V2;
        quic.random = httpasm_tls_random;
        quic.reset_key = reset_key;
        quic.token_key = &token_key;
        if (httpasm_quic_config_init(&quic) != 0) {
            fprintf(stderr, "httpasm-serve: the QUIC configuration was refused\n");
            return 2;
        }
    }

    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_signal;                  /* (no SA_RESTART: accept and pause return) */
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    if (opt.pha && (!opt.echo || opt.auth_flags == 0))
        usage("--pha needs --echo and --client-auth (the request needs the chain's span)");
    if (opt.key_update && !opt.echo)
        usage("--key-update needs --echo");
    if (opt.echo) {
        struct in_addr echo_address;
        if (opt.cert == NULL)
            usage("--echo needs --cert and --key");
        if (inet_pton(AF_INET, opt.bind, &echo_address) != 1)
            usage("--bind takes an IPv4 address");
        return run_echo(echo_address.s_addr, &config);
    }

    httpasm_server_options o;
    memset(&o, 0, sizeof o);
    o.handler = handler;
    o.workers = opt.workers;
    o.port = (uint16_t)opt.port;
    o.flags = opt.uring ? HTTPASM_SERVER_URING : 0;
    o.max_body = 16 << 20;
    /* (M4 step 6a) An IPv4 or an IPv6 address, and that family's flag: the server listens on the
     * address it was given and nowhere else (httpasm.h, HTTPASM_SERVER_IPV4's rule). */
    struct in_addr address;
    if (inet_pton(AF_INET, opt.bind, &address) == 1) {
        o.address4 = address.s_addr;
        o.flags |= HTTPASM_SERVER_IPV4;
    } else if (inet_pton(AF_INET6, opt.bind, o.address6) == 1) {
        o.flags |= HTTPASM_SERVER_IPV6;
    } else {
        usage("--bind takes an IPv4 or an IPv6 address");
    }
    o.tls = opt.cert != NULL ? &config : NULL;
    o.quic = opt.h3 ? &quic : NULL;             /* (7d) */
    if (opt.no_alt_svc) {
        if (!opt.h3)
            usage("--alt-svc off needs --h3 on (without HTTP/3 there is no advertisement to turn off)");
        o.flags |= HTTPASM_SERVER_NO_ALT_SVC;
    }
    int error = 0;
    httpasm_server *s = httpasm_server_create(&o, &error);
    if (s == NULL) {
        fprintf(stderr, "httpasm-serve: httpasm_server_create: %d\n", error);
        return 1;
    }
    if (httpasm_server_start(s) != 0) {
        fprintf(stderr, "httpasm-serve: httpasm_server_start failed\n");
        httpasm_server_destroy(s);
        return 1;
    }
    /* (an IPv6 address in brackets, as a URL writes it: its colons would run into the port's) */
    int six = (o.flags & HTTPASM_SERVER_IPV6) != 0;
    printf("httpasm-serve: listening on %s%s%s:%u (%s%s, %s)\n", six ? "[" : "", opt.bind, six ? "]" : "", httpasm_server_port(s),
           opt.cert != NULL ? speaks() : "cleartext", opt.h3 ? ", HTTP/3 on UDP" : "",
           httpasm_server_io(s) == HTTPASM_SERVER_IO_NONE ? "?" : opt.uring ? "io_uring asked" : "epoll");
    fflush(stdout);
    while (!stopping)
        pause();
    httpasm_server_stop(s);
    httpasm_server_destroy(s);
    if (key != NULL)
        memset(key, 0, sizeof *key);
    return 0;
}
