/*
 * upprobe.c: HttpAsm's server forwarding to an upstream through phase G's asynchronous upstream client
 * (httpasm_exchange_send): the worker that read a request drives the upstream connection in its own loop and
 * answers in done(). A measuring and smoke-testing instrument for the gateway work (the owner's picks of
 * 2026-12-01), beside gwprobe.c's inline and deferred modes; not the gateway itself (no configuration, one upstream,
 * no access log, no gate).
 *
 * What it answers, on every name:
 *   /local          200 "hello\n" from the handler itself
 *   anything else   sent to the upstream (its members in order, policy first), the answer relayed
 * With UPPROBE_PROXY=1 (phase G2) the server runs the library's proxy module instead of this file's handler:
 * httpasm_proxy_handler with one default route to the upstream, so every request (/local too) goes through the
 * proxy's own access check, forwarding rules and table read - what the gateway program will run, measured on the
 * same path as the handler above.
 *
 * Usage: upprobe <port> <chain.pem|-> <key.pem|-> <upstream ipv4:port>[,<ipv4:port>...]
 *   "-" for the chain and key serves cleartext HTTP (HTTP/1.1, and HTTP/2 with prior knowledge).
 * Environment: UPPROBE_URING=1 (every worker on io_uring), UPPROBE_PROXY=1 (the proxy module).
 * Exit status: 0 after SIGINT or SIGTERM; 1 when a set-up step fails (printed on stderr); 2 on bad usage.
 */
#define _GNU_SOURCE     /* strdup, sigwait and pthread_sigmask under -std=c11 */
#include <arpa/inet.h>
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "httpasm.h"

/* The upstream every forwarded request goes to; created in main before the server starts. */
static httpasm_upstream *g_upstream;

/*
 * Compares a field name (not NUL-terminated) with a lowercase literal, ignoring ASCII case.
 * Returns: 1 when equal, else 0.
 */
static int name_is(const uint8_t *name, uint32_t length, const char *literal)
{
    size_t n = strlen(literal);
    return length == n && strncasecmp((const char *)name, literal, n) == 0;
}

/*
 * Whether a field must not cross the proxy: hop-by-hop fields (RFC 9110 7.6.1), the framing the writers add, Host
 * (the authority carries it), Date (the server adds its own), and pseudo-fields.
 * Returns: 1 to drop it, 0 to forward it.
 */
static int hop_by_hop(const httpasm_field *f)
{
    if (f->name_length > 0 && f->name[0] == ':')
        return 1;
    static const char *const dropped[] = { "connection", "keep-alive", "proxy-connection", "te", "trailer",
                                           "transfer-encoding", "upgrade", "content-length", "host", "date" };
    for (size_t i = 0; i < sizeof dropped / sizeof dropped[0]; i++)
        if (name_is(f->name, f->name_length, dropped[i]))
            return 1;
    return 0;
}

/*
 * Answers with a short plain-text error. status: 502 or 500; text: the body. A failure to answer is left to the
 * server (it closes a connection whose exchange it cannot answer).
 */
static void answer_error(httpasm_exchange *exchange, uint16_t status, const char *text)
{
    static const httpasm_field type = { (const uint8_t *)"content-type", (const uint8_t *)"text/plain", 12, 10, 0, 0, 0 };
    (void)httpasm_exchange_respond(exchange, status, &type, 1, (const uint8_t *)text, strlen(text));
}

/*
 * The upstream's answer, on the exchange's own worker (phase G's done()): relayed with its end-to-end fields, or a
 * 502 that names the error. response's pointers live only until this returns; respond copies them first.
 * context: unused; exchange: the forwarded exchange (answered here, always); response: the answer, or NULL with
 * error < 0.
 */
static void done(void *context, httpasm_exchange *exchange, const httpasm_client_response *response, int error)
{
    (void)context;
    if (response == NULL) {
        char text[64];
        snprintf(text, sizeof text, "upstream failed (%d)\n", error);
        answer_error(exchange, 502, text);
        return;
    }
    httpasm_field relay[HTTPASM_CLIENT_FIELDS];
    uint32_t count = 0;
    for (uint32_t i = 0; i < response->head.field_count; i++)
        if (!hop_by_hop(&response->head.fields[i]))
            relay[count++] = response->head.fields[i];
    if (httpasm_exchange_respond(exchange, response->head.status, relay, count, response->body, response->body_length) != 0)
        answer_error(exchange, 502, "upstream answer refused\n");
}

/*
 * The server's handler: /local is answered at once; anything else is sent to the upstream with its end-to-end
 * fields and X-Forwarded-Proto/-Host (the request and these records may live on this stack: send copies them).
 * context: unused; exchange: the request.
 */
static void handler(void *context, httpasm_exchange *exchange)
{
    (void)context;
    const httpasm_request *in = httpasm_exchange_request(exchange);
    if (in->target_length == 6 && memcmp(in->target, "/local", 6) == 0) {
        static const httpasm_field type = { (const uint8_t *)"content-type", (const uint8_t *)"text/plain", 12, 10, 0, 0, 0 };
        (void)httpasm_exchange_respond(exchange, 200, &type, 1, (const uint8_t *)"hello\n", 6);
        return;
    }
    size_t body_length = 0;
    const uint8_t *body = httpasm_exchange_body(exchange, &body_length);
    httpasm_field fields[HTTPASM_CLIENT_FIELDS];
    uint32_t count = 0;
    for (uint32_t i = 0; i < in->field_count && count < HTTPASM_CLIENT_FIELDS - 2; i++)
        if (!hop_by_hop(&in->fields[i]))
            fields[count++] = in->fields[i];
    fields[count++] = (httpasm_field){ (const uint8_t *)"x-forwarded-proto", (const uint8_t *)"https", 17, 5, 0, 0, 0 };
    if (in->authority != NULL)
        fields[count++] = (httpasm_field){ (const uint8_t *)"x-forwarded-host", in->authority, 16, in->authority_length, 0, 0, 0 };
    httpasm_request out = { 0 };
    out.method = in->method;
    out.method_length = in->method_length;
    out.target = in->target;
    out.target_length = in->target_length;
    out.authority = in->authority;
    out.authority_length = in->authority_length;
    out.fields = fields;
    out.field_count = count;
    int r = httpasm_exchange_send(exchange, g_upstream, &out, body, body_length, done, NULL);
    if (r != 0) {
        char text[64];
        snprintf(text, sizeof text, "send refused (%d)\n", r);
        answer_error(exchange, 502, text);
    }
}

/*
 * Reads a whole file into a new buffer. path: the file; length: out, its octets.
 * Returns: the buffer (the caller frees it, wiping it first when it held a key), or NULL with errno set.
 */
static uint8_t *read_file(const char *path, size_t *length)
{
    FILE *f = fopen(path, "rb");
    if (f == NULL)
        return NULL;
    uint8_t *data = NULL;
    size_t used = 0, capacity = 0;
    for (;;) {
        if (used == capacity) {
            capacity = capacity ? capacity * 2 : 65536;
            uint8_t *bigger = realloc(data, capacity);
            if (bigger == NULL) {
                free(data);
                fclose(f);
                return NULL;
            }
            data = bigger;
        }
        size_t got = fread(data + used, 1, capacity - used, f);
        used += got;
        if (got == 0)
            break;
    }
    fclose(f);
    *length = used;
    return data;
}

/* Prints a failed set-up step and exits 1. what: the step; code: its return value. */
static void fail(const char *what, long code)
{
    fprintf(stderr, "upprobe: %s failed (%ld)\n", what, code);
    exit(1);
}

int main(int argc, char **argv)
{
    if (argc < 5) {
        fprintf(stderr, "usage: upprobe <port> <chain.pem|-> <key.pem|-> <ipv4:port>[,<ipv4:port>...]\n");
        return 2;
    }

    /* The upstream's members, from "a:p,a:p". */
    httpasm_upstream_member members[16];
    uint32_t member_count = 0;
    char *list = strdup(argv[4]);
    for (char *item = strtok(list, ","); item != NULL && member_count < 16; item = strtok(NULL, ",")) {
        char *colon = strrchr(item, ':');
        if (colon == NULL)
            fail("parsing a member", -1);
        *colon = '\0';
        struct in_addr address;
        if (inet_pton(AF_INET, item, &address) != 1)
            fail("a member's address", -1);
        /* (2026-12-18) a member's httpasm_address: the family, the port in host order, IPv4's four octets */
        httpasm_upstream_member member;
        memset(&member, 0, sizeof member);
        member.address.family = AF_INET;
        member.address.port = (uint16_t)atoi(colon + 1);
        memcpy(member.address.address, &address.s_addr, sizeof address.s_addr);
        member.flags = HTTPASM_UPSTREAM_MEMBER_PLAIN;
        members[member_count] = member;
        member_count++;
    }
    httpasm_upstream_options upstream_options = { 0 };
    upstream_options.members = members;
    upstream_options.member_count = member_count;
    upstream_options.policy = HTTPASM_UPSTREAM_FIRST;
    int error = 0;
    g_upstream = httpasm_upstream_create(&upstream_options, &error);
    if (g_upstream == NULL)
        fail("httpasm_upstream_create", error);

    /* TLS when a chain and key are given (as gwprobe.c does it); cleartext for "-". */
    static httpasm_private_key key;
    static httpasm_tls13_server_config tls;
    int with_tls = strcmp(argv[2], "-") != 0;
    if (with_tls) {
        size_t key_length = 0, chain_length = 0;
        uint8_t *key_text = read_file(argv[3], &key_length);
        if (key_text == NULL)
            fail("reading the key", errno);
        int kind = httpasm_private_key_load(&key, key_text, key_length);
        memset(key_text, 0, key_length);
        free(key_text);
        if (kind < 0)
            fail("httpasm_private_key_load", kind);
        uint8_t *chain_text = read_file(argv[2], &chain_length);
        if (chain_text == NULL)
            fail("reading the chain", errno);
        size_t der_capacity = 0, count = 0;
        int r = httpasm_pem_certificates(chain_text, chain_length, NULL, &der_capacity, NULL, NULL, &count);
        if (r != -2 || count == 0)
            fail("measuring the chain", r);
        uint8_t *der = malloc(der_capacity);
        const uint8_t **certificates = calloc(count, sizeof *certificates);
        size_t *lengths = calloc(count, sizeof *lengths);
        if (der == NULL || certificates == NULL || lengths == NULL)
            fail("allocating the chain", -ENOMEM);
        r = httpasm_pem_certificates(chain_text, chain_length, der, &der_capacity, certificates, lengths, &count);
        if (r != 0)
            fail("httpasm_pem_certificates", r);
        tls.key = &key;
        tls.random = httpasm_tls_random;
        tls.time = httpasm_tls_time;
        static const uint8_t alpn[] = "\x02h2\x08http/1.1";
        tls.alpn = alpn;
        tls.alpn_length = sizeof alpn - 1;
        r = httpasm_tls13_server_config_init(&tls, certificates, lengths, count, NULL, 0);
        if (r != -3)
            fail("measuring the Certificate message", r);
        uint8_t *message = malloc(tls.certificate_length);
        if (message == NULL)
            fail("allocating the Certificate message", -ENOMEM);
        r = httpasm_tls13_server_config_init(&tls, certificates, lengths, count, message, tls.certificate_length);
        if (r != 0)
            fail("httpasm_tls13_server_config_init", r);
    }

    /* SIGINT and SIGTERM blocked before any thread starts: only main's sigwait takes them. */
    sigset_t stop_signals;
    sigemptyset(&stop_signals);
    sigaddset(&stop_signals, SIGINT);
    sigaddset(&stop_signals, SIGTERM);
    pthread_sigmask(SIG_BLOCK, &stop_signals, NULL);

    httpasm_server_options options;
    memset(&options, 0, sizeof options);
    options.handler = handler;
    options.port = (uint16_t)atoi(argv[1]);
    options.tls = with_tls ? &tls : NULL;
    /* UPPROBE_URING=1: every worker on its own io_uring (the other backend; epoll where refused). */
    const char *uring = getenv("UPPROBE_URING");
    if (uring != NULL && strcmp(uring, "1") == 0)
        options.flags = HTTPASM_SERVER_URING;
    /* UPPROBE_PROXY=1: the proxy module as the handler, one default route to the upstream (the proxy takes its own
     * reference to it; ours is released at the end, after the proxy's). */
    httpasm_proxy *proxy = NULL;
    const char *proxy_mode = getenv("UPPROBE_PROXY");
    if (proxy_mode != NULL && strcmp(proxy_mode, "1") == 0) {
        httpasm_proxy_route route = { NULL, 0, 0, g_upstream, 0 };
        httpasm_proxy_options proxy_options;
        memset(&proxy_options, 0, sizeof proxy_options);
        proxy_options.routes = &route;
        proxy_options.route_count = 1;
        proxy = httpasm_proxy_create(&proxy_options, &error);
        if (proxy == NULL)
            fail("httpasm_proxy_create", error);
        options.handler = httpasm_proxy_handler;
        options.context = proxy;
    }
    httpasm_server *server = httpasm_server_create(&options, &error);
    if (server == NULL)
        fail("httpasm_server_create", error);
    int r = httpasm_server_start(server);
    if (r != 0)
        fail("httpasm_server_start", r);
    fprintf(stderr, "upprobe: port %u, %s, io %u, %u member(s), %s\n", httpasm_server_port(server),
            with_tls ? "TLS 1.3" : "cleartext", httpasm_server_io(server), member_count,
            proxy != NULL ? "the proxy module" : "the probe's handler");

    int signal_number = 0;
    sigwait(&stop_signals, &signal_number);
    httpasm_server_stop(server);            /* closes upstream connections; requests on their way end */
    httpasm_server_destroy(server);
    httpasm_proxy_destroy(proxy);           /* (NULL: nothing) its reference to the upstream goes */
    httpasm_upstream_destroy(g_upstream);
    free(list);
    memset(&key, 0, sizeof key);
    return 0;
}
