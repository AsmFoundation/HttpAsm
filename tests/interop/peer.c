/*
 * peer.c - httpasm-peer: HttpAsm's TLS 1.3 client, the engine itself over a socket, as a program
 * (docs/DESIGN.md M2 step 6e): what interop with other servers drives - OpenSSL's, GnuTLS's,
 * BoringSSL's and rustls's test servers, nginx, h2o. httpasm-serve (serve.c) is its server
 * counterpart. Its hello offers TLS 1.2 beside 1.3 (the library's default since M3 step 9c), so a
 * server held to TLS 1.2 is answered in TLS 1.2: version= says which was spoken (M3 step 10c's
 * cases hold each server peer to TLS 1.2 that way - the client has no TLS 1.2-only configuration).
 * One connection: the handshake under the options, then the request (an HTTP/1.1
 * GET by default) and everything the server sends until its close_notify, its FIN, a failure, or
 * a quiet spell; then our close_notify. What happened goes to standard output as KEY=VALUE lines,
 * for a script to check:
 *
 *   connected=1 version=0x0304|0x0303 (M3 step 10c) suite=0x1301 group=0x11ec scheme=0x0804
 *   resumed=0|1|2 early=none|accepted|rejected
 *   alpn=h2 tickets=N received=N end=notify|fin|quiet|failed alert=N alert_from=peer|ours
 *   send_failed=0|1 (the socket refused our request: the reading went on) ech=none|accepted|rejected
 *   peer_certificates=N verified=0|1|2 first_line=HTTP/1.1 200 OK
 *
 * Options (each a word and its value, any order):
 *   --host A.B.C.D      the server's IPv4 address (default 127.0.0.1)
 *   --port N            its port (required)
 *   --server-name NAME  the server_name sent (default "localhost"; "none": none)
 *   --groups LIST       NamedGroups in order, comma-separated numbers (0x1d or 29); default the
 *                       library's
 *   --shares N          key shares in the first hello (1 to 4; default the library's)
 *   --suites LIST       cipher suites in order, as --groups
 *   --alpn LIST         protocols offered, comma-separated (default none)
 *   --cert FILE         our certificate chain (PEM, the leaf first) for client authentication
 *   --key FILE          its key (PEM or DER)
 *   --post-auth on      offer post_handshake_auth (a later request answered with --cert, or
 *                       declined without one)
 *   --compression L     certificate compression offered: zlib, brotli, zstd (comma-separated)
 *   --session-in FILE   a session (httpasm_tls13_session_save's octets) to resume
 *   --session-out FILE  the newest session the server's tickets give, saved (TLS 1.2's - M3 step
 *                       10c - the one its NewSessionTicket inside the handshake makes)
 *   --early TEXT        0-RTT data, sent with the session (--session-in); C escapes \r \n \\
 *   --request TEXT      what is sent after the handshake (C escapes \r \n \\; "none": nothing);
 *                       default "GET / HTTP/1.1\r\nHost: NAME\r\nConnection: close\r\n\r\n"
 *   --key-update on     our KeyUpdate asking the server's, sent before the request
 *   --quiet-ms N        the quiet spell that ends the reading (default 2000)
 *   --keylog FILE       the key log (SSLKEYLOGFILE lines) appended to FILE. NEVER in production
 *   --ech-configs FILE  an ECHConfigList (`bssl generate-ech`'s -out-ech-config-list): Encrypted
 *                       Client Hello offered with its first usable config (RFC 9849)
 *   --trust FILE        (M3 6f) a PEM bundle of trust anchors: the engine validates the server's
 *                       chain against them and holds it to the reference identity (--identity,
 *                       else --server-name); verified= says how it went
 *   --identity HOST     the reference identity (a name, an IPv4 address, an IPv6 address bare or
 *                       in brackets), with --trust
 *
 * Exit status: 0 when the handshake completed and the server sent application data (or, with
 * --request none, when it completed); 1 otherwise; 2 for a bad option or file.
 * Without --trust the server's certificate is not judged (the engine proves the server holds its
 * key, nothing more): this is a test peer, nothing here may carry a secret.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "httpasm.h"

/* ---- Options. */

/* The options as parsed (main's). */
static struct {
    const char *host;
    unsigned port;
    const char *server_name;
    uint16_t groups[HTTPASM_TLS_GROUPS_MAX];
    uint32_t group_count;
    uint32_t shares;
    uint16_t suites[4];
    uint32_t suite_count;
    const char *alpn;
    const char *cert, *key;
    int post_auth;
    uint32_t compression;
    const char *session_in, *session_out;
    const char *early;
    const char *request;
    int key_update;
    int quiet_ms;
    const char *keylog;
    const char *ech_configs;
    const char *trust;                  /* (6f) a PEM bundle of anchors, or NULL */
    const char *identity;               /* the reference identity, or NULL: the server_name */
} opt = { .host = "127.0.0.1", .server_name = "localhost", .quiet_ms = 2000 };

/* usage: the bad option's message and exit 2.
 *   what  what was wrong. */
static void usage(const char *what)
{
    fprintf(stderr, "httpasm-peer: %s\n", what);
    exit(2);
}

/* numbers: a comma-separated list of numbers (decimal or 0x hex) into out. Returns the count.
 *   text  the list; out  room for max; max  the most taken. */
static uint32_t numbers(const char *text, uint16_t *out, uint32_t max)
{
    uint32_t n = 0;
    while (*text != '\0') {
        char *end;
        unsigned long v = strtoul(text, &end, 0);
        if (end == text || v > 0xFFFF || n == max)
            usage("a list of numbers expected");
        out[n++] = (uint16_t)v;
        text = *end == ',' ? end + 1 : end;
        if (*end != ',' && *end != '\0')
            usage("a list of numbers expected");
    }
    return n;
}

/* unescape: a copy of text with \r, \n and \\ turned into their octets (the request and early
 * data given on a command line). Returns the copy (malloc'd), its length in *length. */
static char *unescape(const char *text, size_t *length)
{
    size_t n = strlen(text);
    char *out = malloc(n + 1);
    if (out == NULL)
        usage("out of memory");
    size_t o = 0;
    for (size_t i = 0; i < n; i++) {
        if (text[i] == '\\' && i + 1 < n) {
            char c = text[++i];
            out[o++] = c == 'r' ? '\r' : c == 'n' ? '\n' : c;
        } else {
            out[o++] = text[i];
        }
    }
    out[o] = '\0';
    *length = o;
    return out;
}

/* read_file: a whole file into a malloc'd buffer. Returns it, its length in *length; exits 2
 * when it does not read.
 *   path  the file. */
static uint8_t *read_file(const char *path, size_t *length)
{
    FILE *f = fopen(path, "rb");
    if (f == NULL)
        usage("a file does not open");
    uint8_t *data = NULL;
    size_t n = 0, capacity = 0;
    for (;;) {
        if (n == capacity) {
            capacity = capacity == 0 ? 4096 : capacity * 2;
            data = realloc(data, capacity);
            if (data == NULL)
                usage("out of memory");
        }
        size_t got = fread(data + n, 1, capacity - n, f);
        if (got == 0)
            break;
        n += got;
    }
    fclose(f);
    *length = n;
    return data;
}

/* alpn_list: a comma-separated protocol list into a ProtocolNameList's contents. Returns its
 * octets.
 *   text  the list; out  room for 512 octets. */
static uint32_t alpn_list(const char *text, uint8_t *out)
{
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

/* ---- The key log. */

/* keylog_file: --keylog's file, or NULL. */
static FILE *keylog_file;

/* keylog: an httpasm_tls_keylog_fn writing each secret as an SSLKEYLOGFILE line (RFC 9850:
 * the label, the client random and the secret in hex) to keylog_file; one connection, one
 * thread: no lock.
 *   context  unused; label  the secret's label; random  the ClientHello's random; secret,
 *   length  the secret. */
static void keylog(void *context, const char *label, const uint8_t random[32], const uint8_t *secret, size_t length)
{
    (void)context;
    fprintf(keylog_file, "%s ", label);
    for (int i = 0; i < 32; i++)
        fprintf(keylog_file, "%02x", random[i]);
    fputc(' ', keylog_file);
    for (size_t i = 0; i < length; i++)
        fprintf(keylog_file, "%02x", secret[i]);
    fputc('\n', keylog_file);
    fflush(keylog_file);
}

/* ---- The connection. */

/* send_all: n octets to the socket, whole. Returns 0, or -1. */
static int send_all(int fd, const uint8_t *p, size_t n)
{
    while (n > 0) {
        ssize_t w = send(fd, p, n, MSG_NOSIGNAL);
        if (w < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        p += w;
        n -= (size_t)w;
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

/* send_data: plaintext sealed and sent, the output drained between (send takes what fits).
 * Returns 0, or -1 when the engine refused it or the socket failed. */
static int send_data(httpasm_tls13_connection *c, int fd, const uint8_t *p, size_t n)
{
    while (n > 0) {
        int64_t took = httpasm_tls13_send(c, p, n);
        if (took < 0 || flush_output(c, fd) != 0)
            return -1;
        p += took;
        n -= (size_t)took;
    }
    return 0;
}

/* save_session: the connection's session at index (httpasm_tls13_session_save's) written to
 * --session-out, replacing what the file held: a TLS 1.3 ticket's, or (M3 step 10c) TLS 1.2's, which
 * comes with CONNECTED. Nothing is written without --session-out, or when the engine has no session
 * at that index (the file then keeps what an earlier ticket saved). The copy on the stack is wiped:
 * a session holds its PSK (TLS 1.2's: the master secret) - this is a test peer, but the habit stands.
 *   c  the connection, right after the event that made the session (it is valid until the next
 *      receive call); index  the session's index - a TICKET event's length - 1, or 0 for TLS 1.2. */
static void save_session(const httpasm_tls13_connection *c, size_t index)
{
    if (opt.session_out == NULL)
        return;
    uint8_t saved[8192];
    int64_t m = httpasm_tls13_session_save(c, index, saved, sizeof saved);
    FILE *f = m > 0 ? fopen(opt.session_out, "wb") : NULL;
    if (f != NULL) {
        fwrite(saved, 1, (size_t)m, f);
        fclose(f);
    }
    memset(saved, 0, sizeof saved);
}

int main(int argc, char **argv)
{
    for (int i = 1; i < argc; i++) {
        const char *name = argv[i];
        if (i + 1 >= argc)
            usage("an option without its value");
        const char *value = argv[++i];
        if (strcmp(name, "--host") == 0)
            opt.host = value;
        else if (strcmp(name, "--port") == 0)
            opt.port = (unsigned)strtoul(value, NULL, 10);
        else if (strcmp(name, "--server-name") == 0)
            opt.server_name = strcmp(value, "none") == 0 ? NULL : value;
        else if (strcmp(name, "--groups") == 0)
            opt.group_count = numbers(value, opt.groups, HTTPASM_TLS_GROUPS_MAX);
        else if (strcmp(name, "--shares") == 0)
            opt.shares = (uint32_t)strtoul(value, NULL, 10);
        else if (strcmp(name, "--suites") == 0)
            opt.suite_count = numbers(value, opt.suites, 4);
        else if (strcmp(name, "--alpn") == 0)
            opt.alpn = value;
        else if (strcmp(name, "--cert") == 0)
            opt.cert = value;
        else if (strcmp(name, "--key") == 0)
            opt.key = value;
        else if (strcmp(name, "--post-auth") == 0)
            opt.post_auth = strcmp(value, "on") == 0;
        else if (strcmp(name, "--compression") == 0) {
            if (strstr(value, "zlib") != NULL)
                opt.compression |= HTTPASM_TLS_COMPRESS_ZLIB;
            if (strstr(value, "brotli") != NULL)
                opt.compression |= HTTPASM_TLS_COMPRESS_BROTLI;
            if (strstr(value, "zstd") != NULL)
                opt.compression |= HTTPASM_TLS_COMPRESS_ZSTD;
        } else if (strcmp(name, "--session-in") == 0)
            opt.session_in = value;
        else if (strcmp(name, "--session-out") == 0)
            opt.session_out = value;
        else if (strcmp(name, "--early") == 0)
            opt.early = value;
        else if (strcmp(name, "--request") == 0)
            opt.request = value;
        else if (strcmp(name, "--key-update") == 0)
            opt.key_update = strcmp(value, "on") == 0;
        else if (strcmp(name, "--quiet-ms") == 0)
            opt.quiet_ms = (int)strtol(value, NULL, 10);
        else if (strcmp(name, "--keylog") == 0)
            opt.keylog = value;
        else if (strcmp(name, "--ech-configs") == 0)
            opt.ech_configs = value;
        else if (strcmp(name, "--trust") == 0)
            opt.trust = value;
        else if (strcmp(name, "--identity") == 0)
            opt.identity = value;
        else
            usage("an unknown option");
    }
    if (opt.port == 0 || opt.port > 65535)
        usage("--port is required");
    if ((opt.cert == NULL) != (opt.key == NULL))
        usage("--cert and --key go together");
    if (opt.early != NULL && opt.session_in == NULL)
        usage("--early needs --session-in");

    /* the configuration: our key and chain when given, the lists, the clock (sessions) */
    static httpasm_tls13_client_config config;
    static uint8_t alpn[512];
    static httpasm_private_key key;
    const uint8_t *certificates[16];
    size_t lengths[16], count = 0;
    if (opt.cert != NULL) {
        size_t key_length, chain_length, capacity = 0;
        uint8_t *key_text = read_file(opt.key, &key_length);
        uint8_t *chain_text = read_file(opt.cert, &chain_length);
        if (httpasm_private_key_load(&key, key_text, key_length) <= 0)
            usage("the key does not load");
        httpasm_pem_certificates(chain_text, chain_length, NULL, &capacity, NULL, NULL, &count);
        if (count == 0 || count > 16)
            usage("the certificate file holds no chain (or more than 16 certificates)");
        uint8_t *der = malloc(capacity);
        count = 16;
        if (der == NULL || httpasm_pem_certificates(chain_text, chain_length, der, &capacity, certificates, lengths, &count) != 0)
            usage("the certificate file does not read");
        config.key = &key;
    }
    config.random = httpasm_tls_random;
    config.time = httpasm_tls_time;
    memcpy(config.groups, opt.groups, sizeof opt.groups);
    config.group_count = opt.group_count;
    memcpy(config.suites, opt.suites, sizeof opt.suites);
    config.suite_count = opt.suite_count;
    config.share_count = opt.shares;
    config.flags = (opt.post_auth ? HTTPASM_TLS_CLIENT_POST_AUTH : 0) | (opt.ech_configs != NULL ? HTTPASM_TLS_CLIENT_ECH : 0);
    config.compression = opt.compression;
    if (opt.alpn != NULL) {
        config.alpn_length = alpn_list(opt.alpn, alpn);
        config.alpn = alpn;
    }
    if (opt.keylog != NULL) {
        keylog_file = fopen(opt.keylog, "a");
        if (keylog_file == NULL)
            usage("the key log does not open");
        config.keylog = keylog;
    }
    if (opt.trust != NULL) {
        /* (6f) the anchors loaded by the library's own loader (allocated to fit: freed with the
           process); the engine validates against them at the clock above */
        const char *paths[1] = { opt.trust };
        int error = 0;
        httpasm_trust_store *store = httpasm_trust_store_load(paths, 1, &error);
        if (store == NULL || store->count == 0)
            usage("--trust names no PEM bundle of anchors");
        config.trust = store;
    }
    /* init's two calls: the Certificate's room measured (-3), then made in a buffer that size */
    uint8_t *certificate_buffer = NULL;
    int r = httpasm_tls13_client_config_init(&config, count != 0 ? certificates : NULL, count != 0 ? lengths : NULL, count, NULL, 0);
    if (r == -3) {
        certificate_buffer = malloc(config.certificate_length);
        r = certificate_buffer == NULL ? -1
                                       : httpasm_tls13_client_config_init(&config, certificates, lengths, count, certificate_buffer,
                                                                          config.certificate_length);
    }
    if (r != 0) {
        fprintf(stderr, "httpasm-peer: the TLS configuration was refused (%d)\n", r);
        return 2;
    }

    /* the connection: the options (server_name, session, 0-RTT), the memory, the socket */
    httpasm_tls13_client_options options;
    memset(&options, 0, sizeof options);
    uint8_t *session = NULL;
    size_t session_length = 0;
    if (opt.session_in != NULL) {
        session = read_file(opt.session_in, &session_length);
        options.session = session;
        options.session_length = session_length;
        if (opt.early != NULL)
            options.flags |= HTTPASM_TLS_RESUME_EARLY_DATA;
    }
    if (opt.ech_configs != NULL) {
        /* ECH: the list read whole; init takes its first usable config (the options are read
         * during init only, the list need not outlive it - kept anyway, as the session is) */
        size_t list_length;
        options.ech_configs = read_file(opt.ech_configs, &list_length);
        options.ech_configs_length = list_length;
    }
    if (opt.server_name != NULL) {
        options.server_name = opt.server_name;
        options.server_name_length = strlen(opt.server_name);
    }
    if (opt.identity != NULL) {
        options.identity = (const uint8_t *)opt.identity;
        options.identity_length = strlen(opt.identity);
    }
    httpasm_tls13_connection *c = aligned_alloc(64, (sizeof *c + 63) / 64 * 64);
    uint8_t *memory = malloc(config.memory);
    size_t capacity = (size_t)(config.max_message != 0 ? config.max_message : 16384) + 64 * 1024;
    uint8_t *in = malloc(capacity);
    if (c == NULL || memory == NULL || in == NULL)
        usage("out of memory");
    memset(c, 0, sizeof *c);
    if (httpasm_tls13_client_init(c, &config, memory, config.memory, &options) != 0) {
        fprintf(stderr, "httpasm-peer: the connection was refused at its start\n");
        return 2;
    }
    struct in_addr address;
    if (inet_pton(AF_INET, opt.host, &address) != 1)
        usage("--host takes an IPv4 address");
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    struct sockaddr_in to = { .sin_family = AF_INET, .sin_port = htons((uint16_t)opt.port), .sin_addr = address };
    if (fd < 0 || connect(fd, (struct sockaddr *)&to, sizeof to) != 0) {
        printf("connected=0\nend=refused\n");
        return 1;
    }
    int nodelay = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof nodelay);

    /* 0-RTT: the early data sealed now, behind the ClientHello (as much as the session allows) */
    size_t early_length = 0, request_length = 0;
    char *early = opt.early != NULL ? unescape(opt.early, &early_length) : NULL;
    char default_request[512];
    char *request;
    if (opt.request == NULL) {
        snprintf(default_request, sizeof default_request, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n",
                 opt.server_name != NULL ? opt.server_name : opt.host);
        request = default_request;
        request_length = strlen(request);
    } else if (strcmp(opt.request, "none") == 0) {
        request = NULL;
    } else {
        request = unescape(opt.request, &request_length);
    }
    if (early != NULL && send_data(c, fd, (const uint8_t *)early, early_length) != 0) {
        /* (a refusal here is the engine's: the session allows no 0-RTT) */
        printf("early_refused=1\n");
    }
    if (flush_output(c, fd) != 0) {
        printf("connected=0\nend=reset\n");
        return 1;
    }

    int connected = 0, sent = 0, tickets = 0, send_failed = 0;
    size_t received = 0, start = 0, end = 0;
    const char *ending = "quiet";
    uint32_t alert = 0, alert_flags = 0, connected_flags = 0;
    char first_line[128] = "";
    size_t first_line_length = 0;
    for (;;) {
        /* every whole record in the input taken */
        httpasm_tls13_event e;
        int64_t n = end - start >= 5 ? httpasm_tls13_receive(c, in + start, end - start, &e) : 0;
        if (n < 0) {
            flush_output(c, fd);                /* our alert, if it was ours */
            ending = "failed";
            alert = e.alert;
            alert_flags = e.flags;
            break;
        }
        if (n > 0) {
            start += (size_t)n;
            if (e.kind == HTTPASM_TLS_EVENT_CONNECTED) {
                connected = 1;
                connected_flags = e.flags;
                /* (M3 step 10c) TLS 1.2's ticket comes inside the handshake, before the server's Finished
                   (RFC 5077 3.3): its session is CONNECTED's (HTTPASM_TLS_EVENT_SESSION, index 0 until the
                   next receive call), counted and saved as a TLS 1.3 ticket's are */
                if ((e.flags & HTTPASM_TLS_EVENT_SESSION) != 0) {
                    tickets += 1;
                    save_session(c, 0);
                }
            } else if (e.kind == HTTPASM_TLS_EVENT_DATA) {
                received += e.length;
                for (size_t k = 0; k < e.length && first_line_length < sizeof first_line - 1; k++) {
                    if (e.data[k] == '\r' || e.data[k] == '\n') {
                        first_line_length = sizeof first_line - 1;   /* the first line is whole */
                        break;
                    }
                    first_line[first_line_length++] = (char)e.data[k];
                }
            } else if (e.kind == HTTPASM_TLS_EVENT_TICKET) {
                tickets += (int)e.length;
                save_session(c, e.length - 1);  /* the newest ticket's session, saved now (valid until the next receive) */
            } else if (e.kind == HTTPASM_TLS_EVENT_CLOSED) {
                ending = "notify";
                break;
            }
            if (!send_failed && flush_output(c, fd) != 0) {
                ending = "reset";
                break;
            }
            /* connected: our KeyUpdate first when asked, then the request, once. A send the
             * socket refuses (a server that answered the 0-RTT request and closed - bssl's -www
             * does) ends our sending, not the reading: what the server sent first still counts */
            if (connected && !sent) {
                sent = 1;
                if (opt.key_update && httpasm_tls13_key_update(c, 1) != 0) {
                    ending = "key_update_refused";
                    break;
                }
                if ((request != NULL && send_data(c, fd, (const uint8_t *)request, request_length) != 0)
                    || flush_output(c, fd) != 0)
                    send_failed = 1;
            }
            continue;
        }
        /* no whole record: room made, then more read (a quiet spell ends it) */
        if (start > 0) {
            memmove(in, in + start, end - start);
            end -= start;
            start = 0;
        }
        if (end == capacity) {
            ending = "overflow";
            break;
        }
        struct pollfd pf = { .fd = fd, .events = POLLIN };
        int ready = poll(&pf, 1, opt.quiet_ms);
        if (ready < 0 && errno == EINTR)
            continue;
        if (ready <= 0)
            break;                              /* quiet */
        ssize_t got = recv(fd, in + end, capacity - end, 0);
        if (got < 0 && errno == EINTR)
            continue;
        if (got <= 0) {
            ending = got == 0 ? "fin" : "reset";
            break;
        }
        end += (size_t)got;
    }

    /* the account */
    uint32_t suite = 0, group = 0, scheme = 0;
    httpasm_tls13_negotiated(c, &suite, &group, &scheme);
    const uint8_t *protocol = NULL;
    size_t protocol_length = httpasm_tls13_alpn(c, &protocol);
    /* (M3 step 10c) the version spoken: 0x0303 against a server held to TLS 1.2, 0x0304 otherwise; 0 before it settled */
    printf("connected=%d\nversion=0x%04x\nsuite=0x%04x\ngroup=0x%04x\nscheme=0x%04x\nresumed=%d\n", connected,
           (unsigned)httpasm_tls13_version(c), suite, group, scheme, httpasm_tls13_resumed(c, NULL));
    printf("early=%s\n", (connected_flags & HTTPASM_TLS_EVENT_EARLY_ACCEPTED) != 0   ? "accepted"
                         : (connected_flags & HTTPASM_TLS_EVENT_EARLY_REJECTED) != 0 ? "rejected"
                                                                                     : "none");
    printf("alpn=%.*s\ntickets=%d\nreceived=%zu\nend=%s\nsend_failed=%d\n", (int)protocol_length,
           protocol != NULL ? (const char *)protocol : "", tickets, received, ending, send_failed);
    if (alert != 0 || strcmp(ending, "failed") == 0)
        printf("alert=%u\nalert_from=%s\n", alert, (alert_flags & HTTPASM_TLS_EVENT_PEER) != 0 ? "peer" : "ours");
    int ech = httpasm_tls13_ech(c, NULL, NULL);
    printf("ech=%s\n", ech == HTTPASM_TLS_ECH_ACCEPTED ? "accepted" : ech == HTTPASM_TLS_ECH_REJECTED ? "rejected" : "none");
    printf("peer_certificates=%d\nverified=%d\nfirst_line=%s\n", httpasm_tls13_peer_certificates(c, NULL, NULL),
           httpasm_tls13_peer_verified(c, NULL), first_line);
    fflush(stdout);

    /* our close_notify, then the end */
    if (connected && strcmp(ending, "failed") != 0 && strcmp(ending, "reset") != 0) {
        httpasm_tls13_close(c);
        flush_output(c, fd);
    }
    httpasm_tls13_wipe(c);
    close(fd);
    if (session != NULL)
        memset(session, 0, session_length);
    return connected && (request == NULL || received > 0) ? 0 : 1;
}
