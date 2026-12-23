/*
 * tests/interop/qns/endpoint.c - httpasm-qns (M4 step 12c): HttpAsm as both endpoints of the QUIC interop runner
 * (quic-interop-runner, the commit tests/interop/qns/build.sh pins), the program its Docker image runs
 * (run_endpoint.sh). The runner starts one container as the server and one as the client, a network simulator
 * between them, and judges each test case by the files the client downloaded and by the capture it decrypts with
 * the endpoints' key logs.
 *
 * The server (ROLE=server): HttpAsm's server - every worker a UDP socket of each family on port 443 (QNS_PORT), the
 * QUIC connections and HTTP over QUIC the library's own - offering "hq-interop" (HTTP/0.9 over QUIC, the runner's
 * protocol for every test case but http3) and "h3" (HTTP/3), the client's ALPN choosing. A request "GET /NAME" is
 * answered with the file /www/NAME (QNS_WWW), whole, or 404 (over hq-interop the stream's reset with 404 as its code:
 * HTTP/0.9 has no status). The certificate chain and key are the runner's (/certs/cert.pem, /certs/priv.key; QNS_CERTS).
 * Every connection may resume and send 0-RTT (tickets with early data on a single-use store, RFC 9846 8.1), so the
 * resumption and 0-RTT cases need nothing of their own; per TESTCASE:
 *   retry       a Retry for every connection (HTTPASM_SERVER_QUIC_RETRY)
 *   chacha20    TLS_CHACHA20_POLY1305_SHA256 alone
 *   v2          QUIC version 2 preferred: a client offering it in version_information is moved to it (RFC 9368's
 *               compatible negotiation); every other case prefers version 1, so a client offering version 2 stays
 *               in version 1, which the runner's version check expects there
 *   handshake, transfer, resumption, zerortt, http3, multiconnect, ecn   nothing more
 *   connectionmigration, and any other name   exit 127: the runner's "unsupported" (the server does not listen on a
 *               preferred address of its own yet - its datapath has one port)
 *
 * The client (ROLE=client): HttpAsm's QUIC client (httpasm_client_connect_quic), which offers "hq-interop" or, for
 * http3, "h3", downloading REQUESTS (space-separated https URLs, all of one authority) into /downloads (QNS_DOWNLOADS),
 * each file under its URL's last path segment, validating the server's chain against the runner's CA
 * (/certs/ca.pem) and the URL's host name. Per TESTCASE:
 *   handshake, transfer, retry (the client follows a Retry by itself), chacha20 (ChaCha20 offered alone), http3, v2
 *               (the client offers version 2 in every case: RFC 9368), ecn (the client marks and counts by itself): one
 *               connection, every request at once (httpasm_client_send_many)
 *   keyupdate   the same, the keys updated between the connect and the requests (httpasm_client_update_keys: the call
 *               waits for the handshake's confirmation), so the transfer runs under the next generation from its start
 *   multiconnect   a connection for each request, one after another
 *   resumption, zerortt   the first request on a connection of its own, whose session the second connection resumes
 *               with the rest - in 0-RTT when the server's ticket allows it (the client's own rule: safe requests go
 *               in 0-RTT whenever they can)
 *   anything else   exit 127
 *
 * The client over the asynchronous upstream client (QNS_ENGINE=upstream; M5's client, C4f): the same downloads through
 * httpasm_upstream_post on a server that never listens, one worker, one HTTPASM_UPSTREAM_MEMBER_H3 member - the engine
 * HttpClient's handler and the proxy speak HTTP/3 through, whose sockets, timers and sessions are its own, not
 * httpasm_client's. It speaks HTTP/3 alone, so of the runner's cases it takes http3, and tests/interop/qns/http3_cases.py
 * gives it the others' networks and checks over HTTP/3. Per TESTCASE:
 *   http3       every request at once on one connection
 *   http3multiconnect   a connection for each request, one after another, each shaking hands in full
 *   http3resumption     the first request on a connection of its own, the rest at once on a second that resumes its session
 *   http3zerortt        the same with HTTPASM_UPSTREAM_EARLY_DATA: the rest in 0-RTT where the server's ticket allows it
 *   anything else   exit 127
 * It exits 127 too where every request failed for the server's no_application_protocol: some servers speak HTTP/0.9 alone when
 * told a case such as "retry", and that says nothing of a client that speaks HTTP/3.
 *
 * Environment: ROLE, TESTCASE, REQUESTS (the client's), SSLKEYLOGFILE (both: the TLS secrets as SSLKEYLOGFILE lines,
 * which the runner's capture decryption needs - NEVER in production), and for runs outside the runner's containers
 * QNS_WWW, QNS_DOWNLOADS, QNS_CERTS and QNS_PORT. QNS_HOST (the client's) replaces every URL's host for the address,
 * not the name - a test on one machine's loopback. QNS_GROUPS (the client's; unset in the image the runner judges)
 * names the key shares' groups instead of the library's order: NamedGroup numbers, comma-separated, as C reads them
 * (0x001d alone: X25519, a one-datagram ClientHello) - the measurement of 2026-12-11 that set the library's default
 * hybrid hello (two datagrams) beside X25519 alone in the runner's loss and 0-RTT cases (build.sh's QNS_GROUPS makes
 * such an image). QNS_ENGINE (the client's): "upstream" for the asynchronous upstream client, else httpasm_client.
 * Exit status: 0 the role succeeded (the server: stopped by SIGTERM or SIGINT); 1 it failed; 2 a setup or usage error;
 * 127 the test case is not supported (the runner's convention).
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <netinet/in.h>
#include <pthread.h>
#include <semaphore.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include "httpasm.h"

/* The runner's "unsupported" exit status. */
enum { EXIT_UNSUPPORTED = 127 };

/* The most requests a client run takes: the runner's multiplexing case asks for 1,999 files. */
enum { MAX_REQUESTS = 4096 };

/* The program's name in every message. */
static const char *const self = "httpasm-qns";

/* ---- Small helpers. */

/* env_or: an environment variable, or the fallback when it is unset or empty.
 *   name  the variable; fallback  the value otherwise. Returns the value (never NULL when fallback is not). */
static const char *env_or(const char *name, const char *fallback)
{
    const char *value = getenv(name);
    return value != NULL && value[0] != '\0' ? value : fallback;
}

/* fail_setup: a setup error's message and exit 2 - a run that cannot even start proves nothing either way.
 *   what  what failed. */
static void fail_setup(const char *what)
{
    fprintf(stderr, "%s: %s\n", self, what);
    exit(2);
}

/* read_file: a whole file into memory (malloc'd, the caller frees). NULL when it does not open or read, or memory
 * runs out - the caller decides whether that is a setup error (certificates) or a 404 (a request).
 *   path  the file; length  set to its octets. */
static uint8_t *read_file(const char *path, size_t *length)
{
    FILE *f = fopen(path, "rb");
    if (f == NULL)
        return NULL;
    struct stat st;
    if (fstat(fileno(f), &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0) {
        fclose(f);
        return NULL;
    }
    /* (one octet more than the file: an empty file still gets a valid, non-NULL buffer) */
    uint8_t *data = malloc((size_t)st.st_size + 1);
    if (data == NULL || fread(data, 1, (size_t)st.st_size, f) != (size_t)st.st_size) {
        free(data);
        fclose(f);
        return NULL;
    }
    fclose(f);
    *length = (size_t)st.st_size;
    return data;
}

/* ---- The key log (SSLKEYLOGFILE): both roles'. */

static FILE *keylog_file;
static pthread_mutex_t keylog_lock = PTHREAD_MUTEX_INITIALIZER;

/* keylog: one secret as an SSLKEYLOGFILE line (httpasm_tls_keylog_fn). Under a lock and flushed at once: the
 * server's workers call it from their own threads, and the runner reads the file after it kills the container, so a
 * line left in a buffer would leave its connection undecryptable.
 *   context  unused; label  the secret's label; random  the ClientHello's random; secret, length  the secret. */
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

/* keylog_open: SSLKEYLOGFILE opened for appending when set (its directory made first: the runner names /logs/keys.log
 * in a container that may not have /logs). Returns whether a key log is kept. Exits 2 when it is named but cannot be
 * opened: the runner would then judge an undecryptable capture, a failure that is the setup's, not the protocol's. */
static int keylog_open(void)
{
    const char *path = getenv("SSLKEYLOGFILE");
    if (path == NULL || path[0] == '\0')
        return 0;
    char directory[4096];
    snprintf(directory, sizeof directory, "%s", path);
    char *slash = strrchr(directory, '/');
    if (slash != NULL && slash != directory) {
        *slash = '\0';
        mkdir(directory, 0755);             /* (an existing directory is fine: EEXIST is ignored) */
    }
    keylog_file = fopen(path, "a");
    if (keylog_file == NULL)
        fail_setup("SSLKEYLOGFILE does not open");
    return 1;
}

/* ---- The server. */

/* The files' directory (QNS_WWW), set before the server starts and read by its workers. */
static const char *www;

/* The single-use ticket store, 0-RTT's (RFC 9846 8.1: a ticket that allows early data is taken once, so a replayed
 * ClientHello's 0-RTT is refused), shared by the workers under a lock. */
#define STORE_SLOTS 8192
static struct {
    int used;
    uint8_t identity[16];
    httpasm_tls13_ticket_state state;
} store[STORE_SLOTS];
static unsigned store_next;
static pthread_mutex_t store_lock = PTHREAD_MUTEX_INITIALIZER;

/* store_put: keeps a ticket's state under 16 random octets (httpasm_tls_ticket_store_fn). The oldest of STORE_SLOTS
 * is overwritten: a run's connections are few, and an overwritten ticket only resumes in full.
 *   context  unused; state  the ticket's; identity, capacity  the identity's room.
 * Returns 16, or 0 (no ticket) without room or randomness. */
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

/* store_take: an identity's state, deleted as it is taken (httpasm_tls_ticket_take_fn: single use). A linear search:
 * a test server's store is small, and only a resumption pays it.
 *   context  unused; identity, length  the offered identity; state  filled.
 * Returns 0, or -1 when no such ticket is held (the handshake then goes on in full). */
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
            memset(&store[i].state, 0, sizeof store[i].state);   /* (its resumption secret) */
            found = 0;
            break;
        }
    }
    pthread_mutex_unlock(&store_lock);
    return found;
}

/* handler: a request for a file: "/NAME" answered with QNS_WWW/NAME whole (the library copies the body before
 * httpasm_exchange_respond returns, so the buffer goes at once), 404 when there is no such file, 400 for a target
 * that is no plain absolute path or that would climb out of the directory ("..", a NUL) - the runner never sends one,
 * but the program serves a directory, and must not serve more of the file system than it.
 *   context  unused; exchange  the request's. */
static void handler(void *context, httpasm_exchange *exchange)
{
    (void)context;
    const httpasm_request *r = httpasm_exchange_request(exchange);
    if (r->target_length < 2 || r->target_length > 1024 || r->target[0] != '/'
        || memchr(r->target, '\0', r->target_length) != NULL || memmem(r->target, r->target_length, "..", 2) != NULL) {
        httpasm_exchange_respond(exchange, 400, NULL, 0, NULL, 0);
        return;
    }
    char path[4096 + 1024 + 2];
    snprintf(path, sizeof path, "%s%.*s", www, (int)r->target_length, (const char *)r->target);
    size_t length = 0;
    uint8_t *body = read_file(path, &length);
    if (body == NULL) {
        httpasm_exchange_respond(exchange, 404, NULL, 0, NULL, 0);
        return;
    }
    httpasm_exchange_respond(exchange, 200, NULL, 0, body, length);
    free(body);
}

/* A stop asked for (SIGTERM, SIGINT): the main thread polls it. */
static volatile sig_atomic_t stopping;

/* on_signal: notes the stop; the main thread does the rest (a signal handler may run on a library thread).
 *   signal  unused. */
static void on_signal(int signal)
{
    (void)signal;
    stopping = 1;
}

/* run_server: the server for the test case until SIGTERM or SIGINT.
 *   testcase  TESTCASE. Returns the exit status (0 after a clean stop; 1 when the server would not start; 127 for a
 *   case it does not support). Exits 2 on a setup error (certificates, keys, configuration). */
static int run_server(const char *testcase)
{
    int retry = strcmp(testcase, "retry") == 0;
    int chacha20 = strcmp(testcase, "chacha20") == 0;
    int v2 = strcmp(testcase, "v2") == 0;
    static const char *const plain[] = { "handshake", "transfer", "resumption", "zerortt", "http3", "multiconnect", "ecn" };
    int supported = retry || chacha20 || v2;
    for (size_t i = 0; i < sizeof plain / sizeof plain[0]; i++)
        supported |= strcmp(testcase, plain[i]) == 0;
    if (!supported) {
        fprintf(stderr, "%s: the server does not support the test case \"%s\"\n", self, testcase);
        return EXIT_UNSUPPORTED;
    }
    www = env_or("QNS_WWW", "/www");
    const char *certs = env_or("QNS_CERTS", "/certs");
    unsigned port = (unsigned)strtoul(env_or("QNS_PORT", "443"), NULL, 10);

    /* The key and chain: the runner's ECDSA P-256 leaf and its intermediates (more of them, and an inflated leaf, in
     * the amplification case) - every certificate of cert.pem goes, leaf first. */
    char path[4200];
    size_t key_length = 0, chain_length = 0;
    snprintf(path, sizeof path, "%s/priv.key", certs);
    uint8_t *key_text = read_file(path, &key_length);
    snprintf(path, sizeof path, "%s/cert.pem", certs);
    uint8_t *chain_text = read_file(path, &chain_length);
    if (key_text == NULL || chain_text == NULL)
        fail_setup("the certificate chain or its key does not read (QNS_CERTS: cert.pem, priv.key)");
    httpasm_private_key *key = aligned_alloc(64, (sizeof *key + 63) / 64 * 64);
    if (key == NULL || httpasm_private_key_load(key, key_text, key_length) <= 0)
        fail_setup("the key does not load");
    size_t capacity = 0, count = 0;
    httpasm_pem_certificates(chain_text, chain_length, NULL, &capacity, NULL, NULL, &count);
    if (count == 0 || count > 16)
        fail_setup("cert.pem holds no chain (or more than 16 certificates)");
    static const uint8_t *certificates[16];
    static size_t lengths[16];
    uint8_t *der = malloc(capacity);
    count = 16;
    if (der == NULL || httpasm_pem_certificates(chain_text, chain_length, der, &capacity, certificates, lengths, &count) != 0)
        fail_setup("cert.pem does not read");

    /* QUIC's TLS configuration: both protocols, the client choosing (RFC 7301: the server takes the first of its own
     * the client offers - hq-interop first, so a client offering both runs the runner's protocol); tickets on the
     * single-use store, each allowing 0-RTT (QUIC's max_early_data_size is 0xFFFFFFFF, RFC 9001 4.6.1). Static: the
     * server keeps every configuration by pointer for its life. */
    static const uint8_t alpn[] = { 10, 'h', 'q', '-', 'i', 'n', 't', 'e', 'r', 'o', 'p', 2, 'h', '3' };
    static httpasm_tls13_server_config tls;
    tls.key = key;
    tls.random = httpasm_tls_random;
    tls.time = httpasm_tls_time;
    tls.flags = HTTPASM_TLS_QUIC;
    tls.alpn = alpn;
    tls.alpn_length = sizeof alpn;
    tls.tickets = 2;
    tls.ticket_store = store_put;
    tls.ticket_take = store_take;
    tls.max_early_data = 0xFFFFFFFF;
    if (chacha20) {
        tls.suites[0] = 0x1303;             /* TLS_CHACHA20_POLY1305_SHA256 */
        tls.suite_count = 1;
    }
    if (keylog_open())
        tls.keylog = keylog;
    int r = httpasm_tls13_server_config_init(&tls, certificates, lengths, count, NULL, 0);
    if (r == -3) {
        /* (the chain did not fit the configuration's own room - the amplification case's inflated leaf: a buffer of
           the length init asked for, kept for the program's life) */
        uint8_t *buffer = malloc(tls.certificate_length);
        r = buffer == NULL ? -1 : httpasm_tls13_server_config_init(&tls, certificates, lengths, count, buffer, tls.certificate_length);
    }
    if (r != 0) {
        fprintf(stderr, "%s: the TLS configuration was refused (%d)\n", self, r);
        exit(2);
    }

    /* The server's QUIC configuration: a real endpoint's transport parameters (serve.c's: HTTP/3's three
     * unidirectional streams among them, RFC 9114 6.2; 128 bidirectional streams at once, which the runner's
     * multiplexing case wants at most 1,000 of, raised as streams end), version 1 preferred but in the v2 case,
     * random reset and token keys. */
    static httpasm_quic_config quic;
    static httpasm_aes_gcm_key token_key __attribute__((aligned(16)));
    static uint8_t reset_key[32];
    uint8_t token_octets[16];
    if (httpasm_tls_random(NULL, token_octets, 16) != 0 || httpasm_tls_random(NULL, reset_key, 32) != 0
        || httpasm_aes_gcm_init(&token_key, token_octets, 16) != 0)
        fail_setup("the reset or token key");
    quic.flags = HTTPASM_QUIC_CF_SERVER;
    quic.tls_server = &tls;
    quic.params.max_idle_timeout = 30000;
    quic.params.initial_max_data = 16 << 20;
    quic.params.initial_max_stream_data_bidi_local = 1 << 20;
    quic.params.initial_max_stream_data_bidi_remote = 1 << 20;
    quic.params.initial_max_stream_data_uni = 1 << 20;
    quic.params.initial_max_streams_bidi = 128;
    quic.params.initial_max_streams_uni = 3;
    quic.params.present = (1ull << 0x01) | (1ull << 0x04) | (1ull << 0x05) | (1ull << 0x06) | (1ull << 0x07)
                          | (1ull << 0x08) | (1ull << 0x09);
    quic.versions[0] = v2 ? HTTPASM_QUIC_V2 : HTTPASM_QUIC_V1;
    quic.versions[1] = v2 ? HTTPASM_QUIC_V1 : HTTPASM_QUIC_V2;
    quic.random = httpasm_tls_random;
    quic.reset_key = reset_key;
    quic.token_key = &token_key;
    if (httpasm_quic_config_init(&quic) != 0)
        fail_setup("the QUIC configuration was refused");

    /* Both families on every address (0.0.0.0 and ::): the runner's server is server4 and server6 at once, and its
     * ipv6 case reaches it over IPv6 alone. The TCP side listens too (the library's), unused - no TLS configuration,
     * so nothing is advertised there. */
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_signal;
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    httpasm_server_options o;
    memset(&o, 0, sizeof o);
    o.handler = handler;
    o.port = (uint16_t)port;
    o.flags = HTTPASM_SERVER_IPV4 | HTTPASM_SERVER_IPV6 | (retry ? HTTPASM_SERVER_QUIC_RETRY : 0);
    o.max_body = 1 << 20;
    o.quic = &quic;
    int error = 0;
    httpasm_server *server = httpasm_server_create(&o, &error);
    if (server == NULL) {
        fprintf(stderr, "%s: httpasm_server_create: %d\n", self, error);
        return 1;
    }
    int started = httpasm_server_start(server);
    if (started != 0) {
        fprintf(stderr, "%s: httpasm_server_start: %d\n", self, started);
        httpasm_server_destroy(server);
        return 1;
    }
    fprintf(stderr, "%s: serving %s on port %u (%s)\n", self, www, port, testcase);
    /* (a poll rather than pause(): the signal may be taken by one of the library's threads, which pause() here would
       never see) */
    while (!stopping)
        usleep(100 * 1000);
    httpasm_server_stop(server);
    httpasm_server_destroy(server);
    if (keylog_file != NULL)
        fclose(keylog_file);
    return 0;
}

/* ---- The client. */

/* One URL of REQUESTS, split: the authority's host (the server name), its port, the path (the request's target) and
 * the file name the download takes (the path's last segment). */
struct url {
    char host[256];
    unsigned port;
    char path[1024];
    const char *name;
};

/* parse_url: "https://HOST[:PORT]/PATH" into u (a bracketed IPv6 literal taken as the host without its brackets).
 *   text  the URL; length  its octets; u  filled.
 * Returns 0, or -1 for a URL of another shape - another scheme, no path, a part past its room, a port past 65535. */
static int parse_url(const char *text, size_t length, struct url *u)
{
    static const char scheme[] = "https://";
    if (length <= sizeof scheme - 1 || strncmp(text, scheme, sizeof scheme - 1) != 0)
        return -1;
    const char *p = text + sizeof scheme - 1, *end = text + length;
    const char *slash = memchr(p, '/', (size_t)(end - p));
    if (slash == NULL || slash == p)
        return -1;
    const char *host = p, *host_end = slash, *colon = NULL;
    if (*host == '[') {
        const char *close = memchr(host, ']', (size_t)(slash - host));
        if (close == NULL)
            return -1;
        host_end = close;
        host++;
        if (close + 1 < slash && close[1] == ':')
            colon = close + 1;
    } else {
        colon = memchr(host, ':', (size_t)(slash - host));
        if (colon != NULL)
            host_end = colon;
    }
    if (host_end - host <= 0 || (size_t)(host_end - host) >= sizeof u->host || (size_t)(end - slash) >= sizeof u->path)
        return -1;
    memcpy(u->host, host, (size_t)(host_end - host));
    u->host[host_end - host] = '\0';
    u->port = 443;
    if (colon != NULL) {
        unsigned long port = 0;
        const char *d = colon + 1;
        for (; d < slash && *d >= '0' && *d <= '9' && port <= 65535; d++)
            port = port * 10 + (unsigned long)(*d - '0');
        if (d != slash || d == colon + 1 || port == 0 || port > 65535)
            return -1;
        u->port = (unsigned)port;
    }
    memcpy(u->path, slash, (size_t)(end - slash));
    u->path[end - slash] = '\0';
    const char *last = strrchr(u->path, '/');
    u->name = last + 1;
    return u->name[0] != '\0' ? 0 : -1;
}

/* resolve: a host's address of either family for QUIC (getaddrinfo's first UDP answer: the runner's names resolve
 * through the containers' hosts files - server4 to IPv4, server6 to IPv6, server46 to both, IPv4 first).
 *   host  the name or literal; port  the port; address  filled. Returns 0, or -1 when nothing resolves. */
static int resolve(const char *host, unsigned port, httpasm_address *address)
{
    struct addrinfo hints, *list = NULL;
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_DGRAM;
    if (getaddrinfo(host, NULL, &hints, &list) != 0 || list == NULL)
        return -1;
    memset(address, 0, sizeof *address);
    address->port = (uint16_t)port;
    int found = -1;
    for (struct addrinfo *a = list; a != NULL && found != 0; a = a->ai_next) {
        if (a->ai_family == AF_INET) {
            address->family = AF_INET;
            memcpy(address->address, &((const struct sockaddr_in *)a->ai_addr)->sin_addr, 4);
            found = 0;
        } else if (a->ai_family == AF_INET6) {
            address->family = AF_INET6;
            memcpy(address->address, &((const struct sockaddr_in6 *)a->ai_addr)->sin6_addr, 16);
            address->scope_id = ((const struct sockaddr_in6 *)a->ai_addr)->sin6_scope_id;
            found = 0;
        }
    }
    freeaddrinfo(list);
    return found;
}

/* save: a downloaded body as QNS_DOWNLOADS/NAME.
 *   downloads  the directory; u  the request's URL (its name); body, length  the body.
 * Returns 0, or -1 when it cannot be written whole. */
static int save(const char *downloads, const struct url *u, const uint8_t *body, size_t length)
{
    char path[4096 + 1024 + 2];
    snprintf(path, sizeof path, "%s/%s", downloads, u->name);
    FILE *f = fopen(path, "wb");
    if (f == NULL)
        return -1;
    int ok = length == 0 || fwrite(body, 1, length, f) == length;
    ok &= fclose(f) == 0;
    return ok ? 0 : -1;
}

/* The client's run: its URLs, their requests, the connection's configuration and where things go. */
static struct url urls[MAX_REQUESTS];
static httpasm_request requests[MAX_REQUESTS];
static httpasm_client_response responses[MAX_REQUESTS];

/* exchange: one connection's requests - urls[first .. first + count) - sent at once (httpasm_client_send_many),
 * each answer saved.
 *   address  the server's; tls  the configuration; host  the server name; session, session_length  a session to resume
 *   (NULL: none); downloads  where the files go; first, count  the requests; saved, saved_capacity, saved_length  room
 *   for the newest session the connection's tickets gave (NULL: not kept); update_keys  non-zero: the keys updated
 *   between the connect and the requests (the keyupdate case).
 * Returns 0 when every request was answered 200 and saved, 1 otherwise (each failure printed). */
static int exchange(const httpasm_address *address, const httpasm_tls13_client_config *tls, const char *host,
                    const uint8_t *session, size_t session_length, const char *downloads, size_t first, size_t count,
                    uint8_t *saved, size_t saved_capacity, int64_t *saved_length, int update_keys)
{
    int error = 0;
    httpasm_client *client = httpasm_client_connect_quic(address, 10000, tls, host, session, session_length, &error);
    if (client == NULL) {
        fprintf(stderr, "%s: the connect failed: %d\n", self, error);
        return 1;
    }
    if (update_keys) {
        /* (the keyupdate case: the next generation before anything is sent, so the whole transfer runs under it - the
           call waits for the handshake's confirmation, which the core needs first) */
        int updated = httpasm_client_update_keys(client);
        if (updated != 0) {
            fprintf(stderr, "%s: the key update failed: %d\n", self, updated);
            httpasm_client_close(client);
            return 1;
        }
    }
    /* (a run's whole budget: the runner's own timeout is longer, and a stalled transfer must fail here first, with
       its reason printed, not be killed silently) */
    httpasm_client_limit(client, 0, 120000);
    int failed = 0;
    (void)httpasm_client_send_many(client, &requests[first], count, &responses[first]);
    for (size_t i = first; i < first + count; i++) {
        if (responses[i].result != 0 || responses[i].head.status != 200) {
            fprintf(stderr, "%s: %s: result %d status %u\n", self, urls[i].path, responses[i].result,
                    (unsigned)responses[i].head.status);
            failed = 1;
        } else if (save(downloads, &urls[i], responses[i].body, responses[i].body_length) != 0) {
            fprintf(stderr, "%s: %s: the download could not be written\n", self, urls[i].path);
            failed = 1;
        }
    }
    if (saved != NULL)
        *saved_length = httpasm_client_session(client, saved, saved_capacity);
    httpasm_client_close(client);
    return failed;
}

/* client_setup: what both of the client's engines start from: REQUESTS split into urls and requests, the server's
 * address, and QUIC's TLS configuration. Exits 2 on any error in them.
 *   http3     non-zero: "h3" is offered, else "hq-interop"
 *   chacha20  non-zero: TLS_CHACHA20_POLY1305_SHA256 alone
 *   address   filled: where the URLs' host resolves to
 *   tls       (static memory, zero) filled and initialized; its pointers name memory of this function's own, kept for the
 *             program's life, and *trust
 *   trust     the runner's CA, the caller's to free (httpasm_trust_store_free) once no connection uses tls
 * Returns the number of requests, 1 at least. */
static size_t client_setup(int http3, int chacha20, httpasm_address *address, httpasm_tls13_client_config *tls,
                           httpasm_trust_store **trust)
{
    const char *certs = env_or("QNS_CERTS", "/certs");

    /* REQUESTS: the URLs, split on spaces; every one of the first's authority (the runner's are). */
    const char *list = getenv("REQUESTS");
    if (list == NULL)
        fail_setup("REQUESTS is not set");
    size_t count = 0;
    for (const char *p = list; *p != '\0';) {
        while (*p == ' ')
            p++;
        const char *end = p;
        while (*end != '\0' && *end != ' ')
            end++;
        if (end == p)
            break;
        if (count == MAX_REQUESTS || parse_url(p, (size_t)(end - p), &urls[count]) != 0)
            fail_setup("a URL of REQUESTS is not https://HOST[:PORT]/PATH (or there are too many)");
        if (count > 0 && (strcmp(urls[count].host, urls[0].host) != 0 || urls[count].port != urls[0].port))
            fail_setup("the URLs of REQUESTS name more than one authority");
        count++;
        p = end;
    }
    if (count == 0)
        fail_setup("REQUESTS names no URL");
    memset(requests, 0, sizeof requests);
    for (size_t i = 0; i < count; i++) {
        requests[i].method = (const uint8_t *)"GET";
        requests[i].method_length = 3;
        requests[i].target = (const uint8_t *)urls[i].path;
        requests[i].target_length = (uint32_t)strlen(urls[i].path);
    }
    if (resolve(env_or("QNS_HOST", urls[0].host), urls[0].port, address) != 0)
        fail_setup("the server's host does not resolve");

    /* QUIC's TLS configuration: the runner's protocol (HTTP/3 for http3, hq-interop otherwise); ChaCha20 alone in
     * the chacha20 case; the runner's CA as the one anchor, so the chain is validated and held to the host's name;
     * the key log. */
    static const uint8_t hq_alpn[] = { 10, 'h', 'q', '-', 'i', 'n', 't', 'e', 'r', 'o', 'p' };
    static const uint8_t h3_alpn[] = { 2, 'h', '3' };
    static uint8_t certificate[8];
    tls->random = httpasm_tls_random;
    tls->time = httpasm_tls_time;
    tls->flags = HTTPASM_TLS_QUIC;
    tls->alpn = http3 ? h3_alpn : hq_alpn;
    tls->alpn_length = http3 ? sizeof h3_alpn : sizeof hq_alpn;
    if (chacha20) {
        tls->suites[0] = 0x1303;
        tls->suite_count = 1;
    }
    /* QNS_GROUPS (the header's): the groups in their order, a key share for each of the first (the library shares the
       first two at most by default), else the library's order - X25519MLKEM768 and X25519, a two-datagram hello. A
       number that is not one, or more than the configuration holds, is a setup error, not a silent default. */
    const char *groups = getenv("QNS_GROUPS");
    if (groups != NULL && groups[0] != '\0') {
        const char *p = groups;
        while (*p != '\0') {
            char *end;
            unsigned long group = strtoul(p, &end, 0);
            if (end == p || group == 0 || group > 0xFFFF || tls->group_count == HTTPASM_TLS_GROUPS_MAX
                || (*end != ',' && *end != '\0'))
                fail_setup("QNS_GROUPS is not a list of NamedGroup numbers (e.g. 0x001d)");
            tls->groups[tls->group_count++] = (uint16_t)group;
            p = *end == ',' ? end + 1 : end;
        }
        fprintf(stderr, "%s: the key shares' groups from QNS_GROUPS: %s\n", self, groups);
    }
    char ca[4200];
    snprintf(ca, sizeof ca, "%s/ca.pem", certs);
    const char *paths[1] = { ca };
    int error = 0;
    *trust = httpasm_trust_store_load(paths, 1, &error);
    if (*trust == NULL || (*trust)->count == 0)
        fail_setup("the runner's CA (QNS_CERTS/ca.pem) does not load");
    tls->trust = *trust;
    if (keylog_open())
        tls->keylog = keylog;
    if (httpasm_tls13_client_config_init(tls, NULL, NULL, 0, certificate, sizeof certificate) != 0)
        fail_setup("the TLS configuration was refused");
    return count;
}

/* run_client: the client for the test case, over httpasm_client.
 *   testcase  TESTCASE. Returns the exit status (0 every file downloaded; 1 any failed; 127 an unsupported case).
 * Exits 2 on a setup error (client_setup's). */
static int run_client(const char *testcase)
{
    int http3 = strcmp(testcase, "http3") == 0;
    int chacha20 = strcmp(testcase, "chacha20") == 0;
    int multiconnect = strcmp(testcase, "multiconnect") == 0;
    int resume = strcmp(testcase, "resumption") == 0 || strcmp(testcase, "zerortt") == 0;
    int keyupdate = strcmp(testcase, "keyupdate") == 0;
    static const char *const plain[] = { "handshake", "transfer", "retry", "v2", "ecn" };
    int supported = http3 || chacha20 || multiconnect || resume || keyupdate;
    for (size_t i = 0; i < sizeof plain / sizeof plain[0]; i++)
        supported |= strcmp(testcase, plain[i]) == 0;
    if (!supported) {
        fprintf(stderr, "%s: the client does not support the test case \"%s\"\n", self, testcase);
        return EXIT_UNSUPPORTED;
    }
    const char *downloads = env_or("QNS_DOWNLOADS", "/downloads");
    static httpasm_tls13_client_config tls;
    httpasm_address address;
    httpasm_trust_store *trust = NULL;
    size_t count = client_setup(http3, chacha20, &address, &tls, &trust);

    int failed = 0;
    if (multiconnect) {
        /* a connection each, one after another (the handshake-loss cases: each handshake its own trial) */
        for (size_t i = 0; i < count; i++)
            failed |= exchange(&address, &tls, urls[0].host, NULL, 0, downloads, i, 1, NULL, 0, NULL, 0);
    } else if (resume && count > 1) {
        /* the first request alone, then the rest on a connection resuming its session (0-RTT when its ticket allows) */
        static uint8_t session[1 << 16];
        int64_t session_length = 0;
        failed |= exchange(&address, &tls, urls[0].host, NULL, 0, downloads, 0, 1, session, sizeof session, &session_length,
                           0);
        if (session_length <= 0) {
            fprintf(stderr, "%s: the first connection gave no session to resume\n", self);
            failed = 1;
        }
        failed |= exchange(&address, &tls, urls[0].host, session_length > 0 ? session : NULL,
                           session_length > 0 ? (size_t)session_length : 0, downloads, 1, count - 1, NULL, 0, NULL, 0);
        memset(session, 0, sizeof session);     /* (a resumption secret) */
    } else {
        failed |= exchange(&address, &tls, urls[0].host, NULL, 0, downloads, 0, count, NULL, 0, NULL, keyupdate);
    }
    httpasm_trust_store_free(trust);
    if (keylog_file != NULL)
        fclose(keylog_file);
    return failed;
}

/* ---- The client over the asynchronous upstream client (QNS_ENGINE=upstream). */

/* What became of a request: written by its done() on the worker, read by the client's thread once the semaphore was
 * posted, which orders the two. */
static struct answer {
    sem_t done;
    int error;                      /* 0, or the library's */
    unsigned status, version;
    uint8_t *body;                  /* a copy (malloc'd): the response's own lives during done() alone */
    size_t length;
} answers[MAX_REQUESTS];

/* The upstream client's times. RESUME_IDLE_MS: how long the resumption cases' first connection may rest before the pool
 * closes it - long enough for a ticket that comes after the first answer, two round trips of the runner's usual 30 ms
 * many times over -, and RESUME_PAUSE_MS when the second connection's requests are posted: the first is closed by then,
 * so they dial. */
enum { RESUME_IDLE_MS = 500, RESUME_PAUSE_MS = 1500 };

/* NO_PROTOCOL: the error of a request whose dial the server ended with TLS's alert 120, no_application_protocol (RFC 7301 3.2);
 * and how many requests failed so, and how many failed at all (upstream_get). */
enum { NO_PROTOCOL = -(HTTPASM_ERROR_TLS_ALERT + HTTPASM_ERROR_TLS_PEER + 120) };
static size_t without_protocol, failures;

/* on_answer: a request's whole answer or its failure, on the worker (httpasm_upstream_done).
 *   context  its struct answer; exchange  unused; response  valid during the call alone, NULL on failure; error  0, or why. */
static void on_answer(void *context, httpasm_exchange *exchange, const httpasm_client_response *response, int error)
{
    (void)exchange;
    struct answer *a = context;
    a->error = error;
    if (response != NULL && error == 0) {
        a->status = response->head.status;
        a->version = response->head.version;
        a->length = response->body_length;
        a->body = malloc(a->length + 1);
        if (a->body == NULL)
            a->error = -ENOMEM;
        else if (a->length > 0)
            memcpy(a->body, response->body, a->length);
    }
    sem_post(&a->done);
}

/* upstream_get: urls[first .. first + count) posted at once, then each answer awaited and saved.
 *   server, upstream  whose workers and member; downloads  where the files go; first, count  the requests.
 * Returns 0 when every request was answered 200 over HTTP/3 and saved, 1 otherwise (each failure printed). */
static int upstream_get(httpasm_server *server, httpasm_upstream *upstream, const char *downloads, size_t first,
                        size_t count)
{
    int failed = 0;
    for (size_t i = first; i < first + count; i++) {
        sem_init(&answers[i].done, 0, 0);
        int refused = httpasm_upstream_post(server, upstream, &requests[i], NULL, 0, on_answer, &answers[i]);
        if (refused != 0) {
            /* (never handed to a worker: nothing else answers it) */
            answers[i].error = refused;
            sem_post(&answers[i].done);
        }
    }
    for (size_t i = first; i < first + count; i++) {
        struct answer *a = &answers[i];
        /* (without a limit of its own: the upstream's connect and response timeouts end every request) */
        while (sem_wait(&a->done) != 0)
            ;
        if (a->error != 0 || a->status != 200 || a->version != 30) {
            fprintf(stderr, "%s: %s: error %d status %u version %u\n", self, urls[i].path, a->error, a->status, a->version);
            without_protocol += a->error == NO_PROTOCOL;
            failures++;
            failed = 1;
        } else if (save(downloads, &urls[i], a->body, a->length) != 0) {
            fprintf(stderr, "%s: %s: the download could not be written\n", self, urls[i].path);
            failed = 1;
        }
        free(a->body);
        sem_destroy(&a->done);
    }
    return failed;
}

/* run_upstream: the client for the test case, over the asynchronous upstream client.
 *   testcase  TESTCASE. Returns the exit status (0 every file downloaded; 1 any failed; 127 an unsupported case).
 * Exits 2 on a setup error (client_setup's, a refused configuration, a server that does not start). */
static int run_upstream(const char *testcase)
{
    int multiconnect = strcmp(testcase, "http3multiconnect") == 0;
    int early = strcmp(testcase, "http3zerortt") == 0;
    int resume = early || strcmp(testcase, "http3resumption") == 0;
    if (!multiconnect && !resume && strcmp(testcase, "http3") != 0) {
        fprintf(stderr, "%s: the upstream client does not support the test case \"%s\"\n", self, testcase);
        return EXIT_UNSUPPORTED;
    }
    const char *downloads = env_or("QNS_DOWNLOADS", "/downloads");
    static httpasm_tls13_client_config tls;
    static httpasm_quic_config quic;
    static httpasm_tls13_client_options identity;
    httpasm_trust_store *trust = NULL;
    httpasm_upstream_member member;
    memset(&member, 0, sizeof member);
    size_t count = client_setup(1, 0, &member.address, &tls, &trust);
    if (httpasm_quic_config_h3_client(&quic, &tls) != 0)
        fail_setup("the QUIC configuration was refused");
    member.flags = HTTPASM_UPSTREAM_MEMBER_H3;
    identity.server_name = urls[0].host;
    identity.server_name_length = strlen(urls[0].host);
    for (size_t i = 0; i < count; i++) {
        requests[i].authority = (const uint8_t *)urls[i].host;
        requests[i].authority_length = (uint32_t)strlen(urls[i].host);
    }

    httpasm_upstream_options options;
    memset(&options, 0, sizeof options);
    options.members = &member;
    options.member_count = 1;
    options.quic = &quic;
    options.tls_options = &identity;
    options.connect_timeout_ms = 10000;         /* run_client's: the two engines are judged alike */
    options.response_timeout_ms = 120000;
    options.flags = HTTPASM_UPSTREAM_FAIL_FAST;
    if (multiconnect) {
        /* a connection past its lifetime takes no further request: every one dials, and offers no session */
        options.lifetime_ms = 1;
        options.flags |= HTTPASM_UPSTREAM_NO_RESUMPTION;
    }
    if (resume)
        options.keepalive_ms = RESUME_IDLE_MS;
    if (early)
        options.flags |= HTTPASM_UPSTREAM_EARLY_DATA;
    int error = 0;
    httpasm_upstream *upstream = httpasm_upstream_create(&options, &error);
    httpasm_server_options server_options;
    memset(&server_options, 0, sizeof server_options);
    server_options.flags = HTTPASM_SERVER_NO_LISTEN;
    server_options.workers = 1;                 /* one connection carries every request posted at once */
    httpasm_server *server = httpasm_server_create(&server_options, &error);
    if (upstream == NULL || server == NULL || httpasm_server_start(server) != 0)
        fail_setup("the upstream client did not start");

    int failed = 0;
    if (multiconnect) {
        for (size_t i = 0; i < count; i++)
            failed |= upstream_get(server, upstream, downloads, i, 1);
    } else if (resume && count > 1) {
        failed |= upstream_get(server, upstream, downloads, 0, 1);
        usleep(RESUME_PAUSE_MS * 1000);
        failed |= upstream_get(server, upstream, downloads, 1, count - 1);
    } else {
        failed |= upstream_get(server, upstream, downloads, 0, count);
    }
    httpasm_server_stop(server);                /* closes the connection: the peer hears CONNECTION_CLOSE */
    httpasm_server_destroy(server);
    httpasm_upstream_destroy(upstream);
    httpasm_trust_store_free(trust);
    if (keylog_file != NULL)
        fclose(keylog_file);
    if (failures > 0 && failures == without_protocol) {
        fprintf(stderr, "%s: the server speaks no HTTP/3 in this case (no_application_protocol)\n", self);
        return EXIT_UNSUPPORTED;
    }
    return failed;
}

/* main: the role ROLE names, for the test case TESTCASE.
 *   argc, argv  unused (the runner passes everything through the environment).
 * Returns the role's exit status (the file's header). */
int main(int argc, char **argv)
{
    (void)argc;
    (void)argv;
    const char *role = getenv("ROLE");
    const char *testcase = getenv("TESTCASE");
    if (role == NULL || testcase == NULL)
        fail_setup("ROLE and TESTCASE must be set (the runner's environment)");
    if (strcmp(role, "server") == 0)
        return run_server(testcase);
    if (strcmp(role, "client") == 0)
        return strcmp(env_or("QNS_ENGINE", ""), "upstream") == 0 ? run_upstream(testcase) : run_client(testcase);
    fail_setup("ROLE is neither server nor client");
    return 2;
}
