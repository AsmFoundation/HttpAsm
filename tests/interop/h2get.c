/*
 * h2get.c - httpasm-h2get (M5's client, C3d step 2): HttpAsm's HTTP/2 upstream client - a server that never listens
 * (HTTPASM_SERVER_NO_LISTEN), whose workers carry the requests, and one upstream of one member: HTTPASM_UPSTREAM_MEMBER_H2C
 * by prior knowledge in the clear, or (--tls on) TLS with H2C, its configuration offering "h2" alone - as a program:
 * what interop with HTTP/2 servers written apart from ours drives (tests/interop/run.sh's h2 peers: nghttpd, h2o,
 * nginx and httpasm-serve, each in the clear and over TLS). Its HTTP/3 sibling is h3get.c.
 *
 * The requests go in their order - each posted and waited for, or every one posted at once (--many: streams of one
 * connection) - then the upstream is destroyed and the server stopped. What happened goes to standard output as lines
 * of KEY=VALUE pairs, for a script to check:
 *
 *   create=0|-errno                                      the upstream's create (0: made; then the server's start)
 *   request=N method=M path=P result=R status=S version=V length=L pattern=ok|no|- text=T sent=K
 *                                                        one per request, in order: R its done()'s error (0, or
 *                                                        -errno / -HTTPASM_ERROR_*; -ETIMEDOUT when --total-ms
 *                                                        passed first), V the answer's version (20: HTTP/2), L its
 *                                                        body's octets, pattern= whether the body is the pattern
 *                                                        below from its first octet ("-" when empty), text= its
 *                                                        first 40 octets when printable (spaces as '_', else "-"),
 *                                                        K the upload's pieces given back with 0 (0 for others)
 *   answered=A of=M patterns=P                           the requests answered with 0, of all; the bodies the pattern
 *
 * The pattern: octet i of a body is (i x 31 + 7) mod 256 - h3get.c's, so a body of any size is checked octet by
 * octet. --make FILE N writes N octets of it to FILE and exits (the files a server serves); --post PATH:N sends N
 * octets of it as a whole body (httpasm_upstream_post), --upload PATH:N as an upload in three pieces
 * (httpasm_upstream_post_upload: DATA frames as each piece is lent); an echo comes back as the same pattern.
 *
 * Options (each a word and its value, any order; --get, --head, --post and --upload repeat, up to 256 requests):
 *   --host A.B.C.D|IPV6    the server's address (default 127.0.0.1)
 *   --port N               its TCP port (required)
 *   --tls on               TLS offering h2 alone (TLS with H2C): a server choosing anything else fails the requests
 *   --server-name NAME     every request's :authority and, over TLS, the server_name (default "localhost")
 *   --trust FILE           over TLS, a PEM bundle of trust anchors: the server's chain validated and held to the name
 *                          (without it the server's certificate is not judged)
 *   --get PATH, --head PATH, --post PATH:N, --upload PATH:N
 *   --repeat N             the requests given, N times over in order (default 1)
 *   --many on              every request posted at once, then each waited for
 *   --workers N            the server's workers (default 1: one HTTP/2 connection carries every request)
 *   --total-ms N           how long all the answers may take together (default 20000)
 *
 * Exit status: 0 when the upstream was made and every request's answer was 0; 1 otherwise; 2 for a usage error.
 * Without --trust the server's certificate is not judged (the engine proves the server holds its key, nothing more):
 * this is a test program, nothing here may carry a secret.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <net/if.h>
#include <netinet/in.h>
#include <pthread.h>
#include <semaphore.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "httpasm.h"

/* The most requests a run makes (after --repeat). */
enum { MAX_REQUESTS = 256 };

/* An upload's pieces: three, the last carrying HTTPASM_UPSTREAM_PIECE_LAST (an empty body sends one empty last piece). */
enum { PIECES = 3 };

/* One request as given and what became of it. Its fields past the options' are written by the worker's callbacks and
 * read by main after the semaphore: sem_post and sem_timedwait order them. */
struct request {
    const char *method;
    char path[256];
    size_t body_length;
    int upload;                         /* --upload: httpasm_upstream_post_upload in pieces */
    /* the outcome */
    sem_t done;                         /* posted once the answer (or its failure) is whole and, for an upload, every
                                           lent piece came back */
    int result;
    unsigned status, version;
    uint8_t *body;                      /* the answer's body, copied (malloc'd) */
    size_t length, capacity;
    /* an upload's state */
    uint8_t *octets;                    /* its body, lent piece by piece (freed after done) */
    httpasm_upstream_piece pieces[PIECES];
    unsigned lent, returned, returned_ok;
    int finished;                       /* the final status came: no piece may be sent after it */
    httpasm_upstream_stream *stream;
    pthread_mutex_t lock;               /* serializes our sends with the worker's final status (httpasm.h's footgun:
                                           no send may follow it - the upload's record is gone) */
};

/* The options as parsed (main's). */
static struct {
    const char *host;
    unsigned port;
    int tls;
    const char *server_name;
    const char *trust;
    struct request requests[MAX_REQUESTS];
    unsigned count;
    unsigned repeat;
    int many;
    unsigned workers;
    uint32_t total_ms;
} opt = { .host = "127.0.0.1", .server_name = "localhost", .repeat = 1, .workers = 1, .total_ms = 20000 };

/* usage: the bad option's message and exit 2.
 *   what  what was wrong. */
static void usage(const char *what)
{
    fprintf(stderr, "httpasm-h2get: %s\n", what);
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

/* pattern_check: "ok" when body[0..n) is the pattern from offset 0, "no" when it is not, "-" when it is empty. */
static const char *pattern_check(const uint8_t *body, size_t n)
{
    if (n == 0)
        return "-";
    for (size_t i = 0; i < n; i++)
        if (body[i] != pattern_octet(i))
            return "no";
    return "ok";
}

/* text_of: the body's first 40 octets when every one is printable ASCII (spaces as '_'), else "-".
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
 *   method  "GET", "HEAD" or "POST"; value  PATH, or (POST) PATH:N; upload  1 for --upload (a POST in pieces). */
static void add_request(const char *method, const char *value, int upload)
{
    if (opt.count == MAX_REQUESTS)
        usage("too many requests");
    struct request *r = &opt.requests[opt.count++];
    r->method = method;
    r->upload = upload;
    const char *colon = strcmp(method, "POST") == 0 ? strrchr(value, ':') : NULL;
    size_t length = colon != NULL ? (size_t)(colon - value) : strlen(value);
    if (strcmp(method, "POST") == 0 && colon == NULL)
        usage("--post and --upload take PATH:N");
    if (length == 0 || length >= sizeof r->path || value[0] != '/')
        usage("a path starts with / and is shorter than 256 octets");
    memcpy(r->path, value, length);
    r->path[length] = '\0';
    r->body_length = colon != NULL ? (size_t)strtoull(colon + 1, NULL, 10) : 0;
}

/* keep: octets appended to a request's body copy (the answer's octets live only inside the callback). Exits on no
 * memory, as pattern_fill.
 *   r  the request; octets, n  what came. */
static void keep(struct request *r, const uint8_t *octets, size_t n)
{
    if (n == 0)
        return;
    if (r->length + n > r->capacity) {
        size_t capacity = r->capacity > 0 ? r->capacity : 65536;
        while (capacity < r->length + n)
            capacity *= 2;
        uint8_t *grown = realloc(r->body, capacity);
        if (grown == NULL)
            usage("out of memory");
        r->body = grown;
        r->capacity = capacity;
    }
    memcpy(r->body + r->length, octets, n);
    r->length += n;
}

/* finish: an upload's final status taken under its lock (so no send of main's follows it), and done posted once every
 * lent piece came back too; a whole post's done posted at once.
 *   r  the request; result  its outcome (0, or the error). */
static void finish(struct request *r, int result)
{
    if (!r->upload) {
        r->result = result;
        sem_post(&r->done);
        return;
    }
    pthread_mutex_lock(&r->lock);
    r->result = result;
    r->finished = 1;
    int all_back = r->returned == r->lent;
    pthread_mutex_unlock(&r->lock);
    if (all_back)
        sem_post(&r->done);
}

/* on_done: a whole post's answer, on the worker (httpasm_upstream_done): status, version and body copied - its
 * pointers are valid only during the call. */
static void on_done(void *context, httpasm_exchange *exchange, const httpasm_client_response *response, int error)
{
    (void)exchange;
    struct request *r = context;
    if (response != NULL && error == 0) {
        r->status = response->head.status;
        r->version = response->head.version;
        keep(r, response->body, response->body_length);
    }
    finish(r, error);
}

/* on_head: an upload's answer's head, on the worker (httpasm_upstream_head): with no stream the answer came whole
 * (its body in it) or failed - the final status; with one, its body follows to on_body. */
static void on_head(void *context, httpasm_upstream_stream *stream, const httpasm_client_response *response, int error)
{
    struct request *r = context;
    if (response != NULL && error == 0) {
        r->status = response->head.status;
        r->version = response->head.version;
        if (stream == NULL)
            keep(r, response->body, response->body_length);
    }
    if (stream == NULL)
        finish(r, error);
}

/* on_body: an upload's answer's body, pushed (httpasm_upstream_body): its octets kept; status 1 its end, < 0 its
 * failure - the final status either way. Returns 0: never a pause. */
static int on_body(void *context, const uint8_t *octets, size_t length, int status)
{
    struct request *r = context;
    keep(r, octets, length);
    if (status != 0)
        finish(r, status < 0 ? status : 0);
    return 0;
}

/* on_sent: a lent piece given back (httpasm_upstream_sent): counted; once the final status came and every piece is
 * back, done is posted. piece NULL (an expectation's go-ahead) is never asked for here. */
static void on_sent(void *context, httpasm_upstream_piece *piece, int status)
{
    struct request *r = context;
    if (piece == NULL)
        return;
    pthread_mutex_lock(&r->lock);
    r->returned++;
    r->returned_ok += status == 0;
    int post = r->finished && r->returned == r->lent;
    pthread_mutex_unlock(&r->lock);
    if (post)
        sem_post(&r->done);
}

/* The server, the upstream, every request's head (built once), and the deadline all the answers share. */
static httpasm_server *server;
static httpasm_upstream *upstream;
static httpasm_request heads[MAX_REQUESTS];
static struct timespec deadline;

/* post: one request posted - a whole body (httpasm_upstream_post), or an upload: post_upload, then its pieces lent in
 * order under the request's lock (a final status that came first stops them). Returns 0, or the post's refusal.
 *   j  the request's number. */
static int post(unsigned j)
{
    struct request *r = &opt.requests[j];
    if (!r->upload) {
        uint8_t *body = r->body_length > 0 ? pattern_fill(r->body_length) : NULL;
        int answer = httpasm_upstream_post(server, upstream, &heads[j], body, r->body_length, on_done, r);
        free(body);                     /* (copied by the post) */
        return answer;
    }
    r->octets = pattern_fill(r->body_length);
    int answer = httpasm_upstream_post_upload(server, upstream, &heads[j], r->body_length, 0, on_head, on_body, on_sent,
                                              r, &r->stream);
    if (answer != 0)
        return answer;
    /* Three pieces (the first two a third of the body each, the last the rest and the end); an empty body is one
     * empty last piece. */
    size_t third = r->body_length / 3, at = 0;
    unsigned count = r->body_length == 0 ? 1 : PIECES;
    for (unsigned k = 0; k < count; k++) {
        httpasm_upstream_piece *piece = &r->pieces[k];
        memset(piece, 0, sizeof *piece);
        piece->octets = r->octets + at;
        piece->length = k + 1 == count ? r->body_length - at : third;
        piece->flags = k + 1 == count ? HTTPASM_UPSTREAM_PIECE_LAST : 0;
        at += piece->length;
        pthread_mutex_lock(&r->lock);
        int sent = r->finished ? -ECANCELED : httpasm_upstream_send(server, r->stream, piece);
        r->lent += sent == 0;
        pthread_mutex_unlock(&r->lock);
        if (sent != 0)
            break;                      /* the answer came first, or a refusal: the rest are never lent */
    }
    return 0;
}

/* await: request j's answer, until the shared deadline; -ETIMEDOUT when it passed first (its result then stays the
 * library's to give - the program exits without freeing what a late callback may still touch). */
static int await(unsigned j)
{
    struct request *r = &opt.requests[j];
    while (sem_timedwait(&r->done, &deadline) != 0) {
        if (errno == ETIMEDOUT)
            return -ETIMEDOUT;
    }
    return r->result;
}

/* The tally the summary line prints. */
static unsigned answered, patterns;

/* print_response: one request's line (see the header), counted into the tally.
 *   j  the request's number; answer  its outcome. */
static void print_response(unsigned j, int answer)
{
    struct request *r = &opt.requests[j];
    char text[41];
    if (answer == 0) {
        const char *pattern = pattern_check(r->body, r->length);
        answered++;
        patterns += strcmp(pattern, "ok") == 0;
        printf("request=%u method=%s path=%s result=0 status=%u version=%u length=%zu pattern=%s text=%s sent=%u\n", j,
               r->method, r->path, r->status, r->version, r->length, pattern, text_of(r->body, r->length, text),
               r->returned_ok);
    } else {
        printf("request=%u method=%s path=%s result=%d status=0 version=0 length=0 pattern=- text=- sent=%u\n", j,
               r->method, r->path, answer, r->returned_ok);
    }
}

int main(int argc, char **argv)
{
    if (argc == 4 && strcmp(argv[1], "--make") == 0) {
        /* --make FILE N: the pattern's file, for a server that serves files. */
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
        else if (strcmp(name, "--tls") == 0)
            opt.tls = strcmp(value, "on") == 0;
        else if (strcmp(name, "--server-name") == 0)
            opt.server_name = value;
        else if (strcmp(name, "--trust") == 0)
            opt.trust = value;
        else if (strcmp(name, "--get") == 0)
            add_request("GET", value, 0);
        else if (strcmp(name, "--head") == 0)
            add_request("HEAD", value, 0);
        else if (strcmp(name, "--post") == 0)
            add_request("POST", value, 0);
        else if (strcmp(name, "--upload") == 0)
            add_request("POST", value, 1);
        else if (strcmp(name, "--repeat") == 0)
            opt.repeat = (unsigned)strtoul(value, NULL, 10);
        else if (strcmp(name, "--many") == 0)
            opt.many = strcmp(value, "on") == 0;
        else if (strcmp(name, "--workers") == 0)
            opt.workers = (unsigned)strtoul(value, NULL, 10);
        else if (strcmp(name, "--total-ms") == 0)
            opt.total_ms = (uint32_t)strtoul(value, NULL, 10);
        else
            usage("an unknown option");
    }
    if (opt.port == 0 || opt.port > 65535)
        usage("--port is required");
    if (opt.count == 0 || opt.repeat == 0 || (size_t)opt.count * opt.repeat > MAX_REQUESTS)
        usage("between 1 and 256 requests in all");
    if (opt.workers == 0 || opt.workers > 64)
        usage("--workers takes 1 to 64");
    unsigned given = opt.count;
    for (unsigned k = 1; k < opt.repeat; k++)
        for (unsigned j = 0; j < given; j++)
            opt.requests[opt.count++] = opt.requests[j];

    /* The address: IPv4 when it parses as one, else IPv6. */
    httpasm_upstream_member member;
    memset(&member, 0, sizeof member);
    member.address.port = (uint16_t)opt.port;
    if (inet_pton(AF_INET, opt.host, member.address.address) == 1)
        member.address.family = AF_INET;
    else if (inet_pton(AF_INET6, opt.host, member.address.address) == 1)
        member.address.family = AF_INET6;
    else
        usage("--host is no IPv4 or IPv6 address");
    member.flags = HTTPASM_UPSTREAM_MEMBER_H2C | (opt.tls ? HTTPASM_UPSTREAM_MEMBER_TLS : 0);

    /* Over TLS: a configuration offering "h2" alone (the library's random source and clock), the anchors when --trust
     * names them, and the server name every connection sends (and its chain is held to, with anchors). */
    static const uint8_t alpn[] = { 2, 'h', '2' };
    static httpasm_tls13_client_config config;
    static uint8_t certificate[8];
    static httpasm_tls13_client_options tls_options;
    httpasm_trust_store *store = NULL;
    httpasm_upstream_options options;
    memset(&options, 0, sizeof options);
    options.members = &member;
    options.member_count = 1;
    options.flags = HTTPASM_UPSTREAM_FAIL_FAST;          /* a dial that fails fails its request: nothing rests */
    options.response_timeout_ms = opt.total_ms;
    if (opt.tls) {
        config.random = httpasm_tls_random;
        config.time = httpasm_tls_time;
        config.alpn = alpn;
        config.alpn_length = sizeof alpn;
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
        tls_options.server_name = opt.server_name;
        tls_options.server_name_length = strlen(opt.server_name);
        options.tls = &config;
        options.tls_options = &tls_options;
    }
    int error = 0;
    upstream = httpasm_upstream_create(&options, &error);
    printf("create=%d\n", upstream != NULL ? 0 : error);
    if (upstream == NULL) {
        httpasm_trust_store_free(store);
        return 1;
    }

    httpasm_server_options server_options;
    memset(&server_options, 0, sizeof server_options);
    server_options.flags = HTTPASM_SERVER_NO_LISTEN;
    server_options.workers = opt.workers;
    server = httpasm_server_create(&server_options, &error);
    if (server == NULL || httpasm_server_start(server) != 0) {
        fprintf(stderr, "httpasm-h2get: the server did not start (%d)\n", error);
        return 1;
    }

    /* The heads: method, path and the authority (the client writes the pseudo-fields - :scheme from the member's
     * transport - and content-length from a known length). */
    for (unsigned j = 0; j < opt.count; j++) {
        struct request *r = &opt.requests[j];
        sem_init(&r->done, 0, 0);
        pthread_mutex_init(&r->lock, NULL);
        heads[j].method = (const uint8_t *)r->method;
        heads[j].method_length = (uint32_t)strlen(r->method);
        heads[j].target = (const uint8_t *)r->path;
        heads[j].target_length = (uint32_t)strlen(r->path);
        heads[j].authority = (const uint8_t *)opt.server_name;
        heads[j].authority_length = (uint32_t)strlen(opt.server_name);
    }
    clock_gettime(CLOCK_REALTIME, &deadline);           /* sem_timedwait's clock */
    deadline.tv_sec += opt.total_ms / 1000;
    deadline.tv_nsec += (long)(opt.total_ms % 1000) * 1000000L;
    if (deadline.tv_nsec >= 1000000000L) {
        deadline.tv_sec++;
        deadline.tv_nsec -= 1000000000L;
    }

    int failed = 0, late = 0;
    if (opt.many) {
        int refused[MAX_REQUESTS];
        for (unsigned j = 0; j < opt.count; j++)
            refused[j] = post(j);
        for (unsigned j = 0; j < opt.count; j++) {
            int answer = refused[j] != 0 ? refused[j] : await(j);
            late |= answer == -ETIMEDOUT && refused[j] == 0;
            print_response(j, answer);
            failed |= answer != 0;
        }
    } else {
        for (unsigned j = 0; j < opt.count && !late; j++) {
            int answer = post(j);
            if (answer == 0)
                answer = await(j);
            late |= answer == -ETIMEDOUT;
            print_response(j, answer);
            failed |= answer != 0;
        }
    }
    printf("answered=%u of=%u patterns=%u\n", answered, opt.count, patterns);
    fflush(stdout);
    if (late)
        _exit(1);                       /* a callback may still come: nothing is freed under it */

    httpasm_server_stop(server);
    httpasm_server_destroy(server);
    httpasm_upstream_destroy(upstream);
    for (unsigned j = 0; j < opt.count; j++) {
        free(opt.requests[j].body);
        free(opt.requests[j].octets);
        sem_destroy(&opt.requests[j].done);
        pthread_mutex_destroy(&opt.requests[j].lock);
    }
    httpasm_trust_store_free(store);
    return failed ? 1 : 0;
}
