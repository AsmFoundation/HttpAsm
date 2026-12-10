/*
 * h3get.c - httpasm-h3get (M4 step 9d): HttpAsm's HTTP/3 client - httpasm_client_connect_quic, with
 * httpasm_client_send or httpasm_client_send_many over it - as a program: what interop with HTTP/3 servers written
 * apart from ours drives (tests/interop/run.sh's peers "h3server-ossl", OpenSSL 3.5.9's QUIC server with nghttp3 1.19.0
 * in OpenSSL's own demo server, and "h3server-aioquic", aioquic's HTTP/3 server in tests/interop/h3serve.py). Its
 * counterpart for the server side is h3ossl.c (nghttp3 and OpenSSL's QUIC client against our server).
 *
 * One connection: the handshake (or, with a session whose ticket allows early data, 0-RTT: the connect returns once
 * its first flight went), then the requests in their order - each its own httpasm_client_send, or every one at once in
 * one httpasm_client_send_many (--many) - then the session saved (--session-out) and the connection closed. What
 * happened goes to standard output as lines of KEY=VALUE pairs, for a script to check:
 *
 *   connect=0|-errno                                     the connect's answer (0: a client)
 *   request=N method=M path=P result=R status=S length=L pattern=ok|no|- text=T trailers=K
 *                                                        one per request, in order: R the request's answer (0, or
 *                                                        what httpasm_client_send answers); pattern= whether the
 *                                                        body is the pattern below from its first octet ("-" for an
 *                                                        empty body); text= the body's first 40 octets when they
 *                                                        are printable, spaces as '_' (else "-"); K the trailer
 *                                                        section's fields
 *   answered=A of=M patterns=P                           the requests answered 0, of all; the bodies the pattern
 *   resumed=0|1|2                                        after the requests: httpasm_tls13_resumed on the client's
 *                                                        TLS state (2: resumed, the session carrying the server's
 *                                                        leaf)
 *   session=N                                            the octets of the newest session (0: none came yet - a
 *                                                        server's ticket follows its handshake, possibly after the
 *                                                        last answer), saved by --session-out
 *
 * The pattern: octet i of a body is (i x 31 + 7) mod 256 - tests/interop/h3ossl.c's, so a client checks every octet
 * of a body whatever its size. --make FILE N writes N octets of it to FILE and exits (the files OpenSSL's demo server
 * serves); --post PATH:N sends N octets of it as the body (an echo comes back as the same pattern).
 *
 * Options (each a word and its value, any order; --get and --post repeat, up to 256 requests in all):
 *   --host A.B.C.D|IPV6    the server's address (default 127.0.0.1); (M4 step 11c) an IPv6 one with its scope after
 *                          a % (fe80::1%eth0), as a link-local one needs
 *   --port N               its UDP port (required)
 *   --server-name NAME     TLS's server_name and every request's :authority (default "localhost")
 *   --trust FILE           a PEM bundle of trust anchors: the server's chain is validated against them and held to
 *                          the server name (without it the server's certificate is not judged)
 *   --get PATH             a GET of PATH
 *   --head PATH            a HEAD of PATH
 *   --post PATH:N          a POST of PATH with N octets of the pattern (not with --many: its call has no bodies)
 *   --repeat N             the requests given, N times over in order (default 1)
 *   --many on              every request in one httpasm_client_send_many
 *   --session-in FILE      a session (httpasm_client_session's octets) to resume - 0-RTT when its ticket allows
 *   --session-out FILE     the newest session the server's tickets gave, saved after the requests
 *   --timeout-ms N         the connect's timeout_ms (default 5000)
 *   --total-ms N           httpasm_client_limit's total_ms for each call (default 20000)
 *
 * Exit status: 0 when the connect gave a client and every request's answer was 0; 1 otherwise; 2 for a usage error.
 * Never in production: the trust is whatever --trust names, and the session file is a secret written in the clear.
 */
#include <arpa/inet.h>
#include <net/if.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "httpasm.h"

/* The most requests a run makes (after --repeat). */
enum { MAX_REQUESTS = 256 };

/* One request as given: its method, path, and (a POST) its body's length. */
struct request {
    const char *method;
    char path[256];
    size_t body_length;
};

/* The options as parsed (main's). */
static struct {
    const char *host;
    unsigned port;
    const char *server_name;
    const char *trust;
    struct request requests[MAX_REQUESTS];
    unsigned count;
    unsigned repeat;
    int many;
    const char *session_in, *session_out;
    uint32_t timeout_ms, total_ms;
} opt = { .host = "127.0.0.1", .server_name = "localhost", .repeat = 1, .timeout_ms = 5000, .total_ms = 20000 };

/* usage: the bad option's message and exit 2.
 *   what  what was wrong. */
static void usage(const char *what)
{
    fprintf(stderr, "httpasm-h3get: %s\n", what);
    exit(2);
}

/* pattern_octet: octet i of the pattern every check reads.
 *   i  the octet's offset in its body. */
static uint8_t pattern_octet(size_t i)
{
    return (uint8_t)(i * 31u + 7u);
}

/* pattern_fill: n octets of the pattern from offset 0 into a new buffer (malloc'd; freed by the caller). Exits on no
 * memory: a run that cannot make its body proves nothing.
 *   n  the octets. */
static uint8_t *pattern_fill(size_t n)
{
    uint8_t *out = malloc(n > 0 ? n : 1);
    if (out == NULL)
        usage("out of memory");
    for (size_t i = 0; i < n; i++)
        out[i] = pattern_octet(i);
    return out;
}

/* pattern_check: "ok" when body[0..n) is the pattern from offset 0, "no" when it is not (a text answer, or a body
 * damaged), "-" when it is empty. */
static const char *pattern_check(const uint8_t *body, size_t n)
{
    if (n == 0)
        return "-";
    for (size_t i = 0; i < n; i++)
        if (body[i] != pattern_octet(i))
            return "no";
    return "ok";
}

/* text_of: the body's first 40 octets when every one is printable ASCII (a space-free form: spaces become '_'), else
 * "-" - what a script matches a short text answer by.
 *   body, n  the body; out  room for 41 octets. */
static const char *text_of(const uint8_t *body, size_t n, char *out)
{
    size_t k = n < 40 ? n : 40;
    if (k == 0)
        return "-";
    for (size_t i = 0; i < k; i++) {
        if (body[i] < 0x20 || body[i] > 0x7e)
            return "-";
        out[i] = body[i] == ' ' ? '_' : (char)body[i];
    }
    out[k] = '\0';
    return out;
}

/* add_request: one request appended to the options' list.
 *   method  "GET", "HEAD" or "POST"; value  the option's value: PATH, or (POST) PATH:N. */
static void add_request(const char *method, const char *value)
{
    if (opt.count == MAX_REQUESTS)
        usage("too many requests");
    struct request *r = &opt.requests[opt.count++];
    r->method = method;
    const char *colon = strcmp(method, "POST") == 0 ? strrchr(value, ':') : NULL;
    size_t length = colon != NULL ? (size_t)(colon - value) : strlen(value);
    if (strcmp(method, "POST") == 0 && colon == NULL)
        usage("--post takes PATH:N");
    if (length == 0 || length >= sizeof r->path || value[0] != '/')
        usage("a path starts with / and is shorter than 256 octets");
    memcpy(r->path, value, length);
    r->path[length] = '\0';
    r->body_length = colon != NULL ? (size_t)strtoull(colon + 1, NULL, 10) : 0;
}

/* read_file: the whole of a file into a new buffer (malloc'd), its length in *length; exits when it cannot be read. */
static uint8_t *read_file(const char *path, size_t *length)
{
    FILE *f = fopen(path, "rb");
    if (f == NULL)
        usage("a file named cannot be opened");
    uint8_t *data = malloc(1 << 16);
    if (data == NULL)
        usage("out of memory");
    *length = fread(data, 1, 1 << 16, f);
    fclose(f);
    return data;
}

/* The tally the summary line prints: requests answered 0, and the bodies among them that are the pattern. */
static unsigned answered, patterns;

/* print_response: one request's line (see the header), counted into the tally.
 *   index  the request's number from 0; r  the request; answer  its result; response  what came (status, body and
 *   trailers meaningful when answer is 0). */
static void print_response(unsigned index, const struct request *r, int answer, const httpasm_client_response *response)
{
    char text[41];
    if (answer == 0) {
        const char *pattern = pattern_check(response->body, response->body_length);
        answered++;
        patterns += strcmp(pattern, "ok") == 0;
        printf("request=%u method=%s path=%s result=0 status=%u length=%zu pattern=%s text=%s trailers=%u\n", index,
               r->method, r->path, (unsigned)response->head.status, response->body_length, pattern,
               text_of(response->body, response->body_length, text), response->trailer_count);
    } else {
        printf("request=%u method=%s path=%s result=%d status=0 length=0 pattern=- text=- trailers=0\n", index,
               r->method, r->path, answer);
    }
}

int main(int argc, char **argv)
{
    if (argc == 4 && strcmp(argv[1], "--make") == 0) {
        /* --make FILE N: the pattern's file, for a server that serves files (OpenSSL's demo server). */
        size_t n = (size_t)strtoull(argv[3], NULL, 10);
        uint8_t *data = pattern_fill(n);
        FILE *f = fopen(argv[2], "wb");
        int ok = f != NULL && fwrite(data, 1, n, f) == n;
        if (f != NULL && fclose(f) != 0)
            ok = 0;
        free(data);
        return ok ? 0 : 1;
    }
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
            opt.server_name = value;
        else if (strcmp(name, "--trust") == 0)
            opt.trust = value;
        else if (strcmp(name, "--get") == 0)
            add_request("GET", value);
        else if (strcmp(name, "--head") == 0)
            add_request("HEAD", value);
        else if (strcmp(name, "--post") == 0)
            add_request("POST", value);
        else if (strcmp(name, "--repeat") == 0)
            opt.repeat = (unsigned)strtoul(value, NULL, 10);
        else if (strcmp(name, "--many") == 0)
            opt.many = strcmp(value, "on") == 0;
        else if (strcmp(name, "--session-in") == 0)
            opt.session_in = value;
        else if (strcmp(name, "--session-out") == 0)
            opt.session_out = value;
        else if (strcmp(name, "--timeout-ms") == 0)
            opt.timeout_ms = (uint32_t)strtoul(value, NULL, 10);
        else if (strcmp(name, "--total-ms") == 0)
            opt.total_ms = (uint32_t)strtoul(value, NULL, 10);
        else
            usage("an unknown option");
    }
    if (opt.port == 0 || opt.port > 65535)
        usage("--port is required");
    if (opt.count == 0 || opt.repeat == 0 || (size_t)opt.count * opt.repeat > MAX_REQUESTS)
        usage("between 1 and 256 requests in all");
    /* --repeat: the list given, again and again in order, in place (the slots past it were left zero). */
    unsigned given = opt.count;
    for (unsigned k = 1; k < opt.repeat; k++)
        for (unsigned j = 0; j < given; j++)
            opt.requests[opt.count++] = opt.requests[j];
    for (unsigned j = 0; j < opt.count; j++)
        if (opt.many && opt.requests[j].body_length > 0)
            usage("--many sends no bodies: a POST of N octets is httpasm_client_send's");

    /* The address: IPv4 when it parses as one, else IPv6 - (M4 step 11c) with its scope after a '%' (fe80::1%eth0:
     * the interface by name or index), which a link-local address needs to say which link it is on. */
    httpasm_quic_address address;
    memset(&address, 0, sizeof address);
    address.port = (uint16_t)opt.port;
    char host[INET6_ADDRSTRLEN + IF_NAMESIZE + 2];
    snprintf(host, sizeof host, "%s", opt.host);
    char *scope = strchr(host, '%');
    if (scope != NULL)
        *scope++ = '\0';
    if (scope == NULL && inet_pton(AF_INET, host, address.address) == 1) {
        address.family = AF_INET;
    } else if (inet_pton(AF_INET6, host, address.address) == 1) {
        address.family = AF_INET6;
        if (scope != NULL) {
            char *end;
            address.scope_id = if_nametoindex(scope);
            if (address.scope_id == 0)
                address.scope_id = (uint32_t)strtoul(scope, &end, 10);
            if (address.scope_id == 0)
                usage("--host's scope (after the %) names no interface");
        }
    } else {
        usage("--host is no IPv4 or IPv6 address (an IPv6 one with %SCOPE when link-local)");
    }

    /* TLS's configuration in QUIC's mode offering "h3"; the anchors (the library's own loader) when --trust names
     * them, so the server's chain is validated and held to the server name. */
    static const uint8_t alpn[] = { 2, 'h', '3' };
    static httpasm_tls13_client_config config;
    static uint8_t certificate[8];
    config.random = httpasm_tls_random;
    config.time = httpasm_tls_time;
    config.flags = HTTPASM_TLS_QUIC;
    config.alpn = alpn;
    config.alpn_length = sizeof alpn;
    httpasm_trust_store *store = NULL;
    if (opt.trust != NULL) {
        const char *paths[1] = { opt.trust };
        int error = 0;
        store = httpasm_trust_store_load(paths, 1, &error);
        if (store == NULL)
            usage("--trust names no PEM bundle of anchors");
        config.trust = store;
    }
    if (httpasm_tls13_client_config_init(&config, NULL, NULL, 0, certificate, sizeof certificate) != 0)
        usage("the TLS configuration was refused");

    uint8_t *session = NULL;
    size_t session_length = 0;
    if (opt.session_in != NULL)
        session = read_file(opt.session_in, &session_length);
    int error = 0;
    httpasm_client *client = httpasm_client_connect_quic(&address, opt.timeout_ms, &config, opt.server_name, session,
                                                         session_length, &error);
    /* The connect copied the session: ours is wiped now (it holds a resumption secret). */
    if (session != NULL) {
        memset(session, 0, 1 << 16);
        free(session);
    }
    printf("connect=%d\n", client != NULL ? 0 : error);
    if (client == NULL) {
        httpasm_trust_store_free(store);
        return 1;
    }
    httpasm_client_limit(client, 0, opt.total_ms);

    /* The requests: their fields (none: the client writes the pseudo-fields and the content-length), their bodies. */
    int failed = 0;
    static httpasm_request requests[MAX_REQUESTS];
    static httpasm_client_response responses[MAX_REQUESTS];
    memset(requests, 0, sizeof requests);
    for (unsigned j = 0; j < opt.count; j++) {
        requests[j].method = (const uint8_t *)opt.requests[j].method;
        requests[j].method_length = (uint32_t)strlen(opt.requests[j].method);
        requests[j].target = (const uint8_t *)opt.requests[j].path;
        requests[j].target_length = (uint32_t)strlen(opt.requests[j].path);
    }
    if (opt.many) {
        /* One call: every request at once, each answer its own (responses[j].result). */
        (void)httpasm_client_send_many(client, requests, opt.count, responses);
        for (unsigned j = 0; j < opt.count; j++) {
            print_response(j, &opt.requests[j], responses[j].result, &responses[j]);
            failed |= responses[j].result != 0;
        }
    } else {
        /* One call each. A response's buffers last until the next call: printed before it. */
        for (unsigned j = 0; j < opt.count; j++) {
            uint8_t *body = opt.requests[j].body_length > 0 ? pattern_fill(opt.requests[j].body_length) : NULL;
            int answer = httpasm_client_send(client, &requests[j], body, opt.requests[j].body_length, &responses[j]);
            print_response(j, &opt.requests[j], answer, &responses[j]);
            failed |= answer != 0;
            free(body);
        }
    }

    printf("answered=%u of=%u patterns=%u\n", answered, opt.count, patterns);

    /* The resumption's outcome (the handshake is complete once a request was answered), then the newest session. */
    const httpasm_tls13_connection *tls = httpasm_client_tls(client);
    int resumed = tls != NULL ? httpasm_tls13_resumed(tls, NULL) : -1;
    static uint8_t saved[1 << 16];
    int64_t saved_length = httpasm_client_session(client, saved, sizeof saved);
    if (opt.session_out != NULL && saved_length > 0) {
        FILE *f = fopen(opt.session_out, "wb");
        if (f == NULL || fwrite(saved, 1, (size_t)saved_length, f) != (size_t)saved_length) {
            fprintf(stderr, "httpasm-h3get: the session could not be written\n");
            failed = 1;
        }
        if (f != NULL)
            fclose(f);
    }
    memset(saved, 0, sizeof saved);
    printf("resumed=%d\nsession=%lld\n", resumed, (long long)(saved_length > 0 ? saved_length : 0));
    httpasm_client_close(client);
    httpasm_trust_store_free(store);
    return failed ? 1 : 0;
}
