/*
 * upget.c - httpasm-upget (M5's client: C3d step 2, as h2get.c, for HTTP/2 alone; C4f): HttpAsm's asynchronous upstream
 * client - a server that never listens (HTTPASM_SERVER_NO_LISTEN), whose workers carry the requests, and one upstream
 * of one member - as a program: what interop with servers written apart from ours drives (tests/interop/run.sh's peers
 * "up_h2", nghttpd, h2o, nginx and httpasm-serve, and "up_h3", aioquic's HTTP/3 server and OpenSSL 3.5.9's). The member
 * is --http's: HTTPASM_UPSTREAM_MEMBER_H2C by prior knowledge in the clear or (--tls on) TLS with H2C, its configuration
 * offering "h2" alone; HTTPASM_UPSTREAM_MEMBER_H3, "h3" over QUIC; or the two raced; (C5) or HTTP/1.1. The blocking client's sibling is
 * h3get.c.
 *
 * (C5) And its way through a proxy (--proxy: httpasm_upstream_options.proxy), which tests/interop/run.sh's peer "up_proxy" takes through squid,
 * tinyproxy, microsocks and OpenSSH's ssh -D. The member is the proxy then, on 127.0.0.1, and --host and --port name the origin as the proxy is told it.
 *
 * The requests go in their order - each posted and waited for, or every one posted at once (--many: streams of one
 * connection) - as often as --rounds says, each round on a connection of its own, which over HTTP/3 may resume what
 * the round before was given; then the upstream is destroyed and the server stopped. What happened goes to standard
 * output as lines of KEY=VALUE pairs, for a script to check:
 *
 *   create=0|-errno                                      the upstream's create (0: made; then the server's start)
 *   asked=N refusals=S,S opened=S                        (C5) with --proxy-asks, last: how often on_tunnel was asked, and the statuses that
 *                                                        refused a CONNECT, in order
 *   request=N method=M path=P result=R status=S version=V length=L pattern=ok|no|- text=T sent=K trailers=F
 *                                                        one per request, in order, numbered on through the rounds: R
 *                                                        its done()'s error (0, or -errno / -HTTPASM_ERROR_*;
 *                                                        -ETIMEDOUT when --total-ms passed first), V the answer's
 *                                                        version (20: HTTP/2, 30: HTTP/3), L its
 *                                                        body's octets, pattern= whether the body is the pattern
 *                                                        below from its first octet ("-" when empty), text= its
 *                                                        first 40 octets when printable (spaces as '_', else "-"),
 *                                                        K the upload's pieces given back with 0 (0 for others),
 *                                                        F the trailer section's fields (0 for an upload, whose
 *                                                        streamed answer's trailers this program does not read)
 *   answered=A of=M patterns=P                           the requests answered with 0, of all; the bodies the pattern
 *
 * The pattern: octet i of a body is (i x 31 + 7) mod 256 - h3get.c's, so a body of any size is checked octet by
 * octet. --make FILE N writes N octets of it to FILE and exits (the files a server serves); --post PATH:N sends N
 * octets of it as a whole body (httpasm_upstream_post), --upload PATH:N as an upload in three pieces
 * (httpasm_upstream_post_upload: DATA frames as each piece is lent); an echo comes back as the same pattern.
 *
 * Options (each a word and its value, any order; --get, --head, --post and --upload repeat, up to 256 requests):
 *   --http 1|2|3|race      the member's protocol (default 2): (C5) HTTP/1.1; HTTP/2; HTTP/3, over QUIC and nothing else; or HTTP/3
 *                          raced against HTTP/2 over TLS, which each request may go over
 *   --host A.B.C.D|IPV6    the server's address (default 127.0.0.1); (C5) with --proxy also a name, or an IPv6 address in brackets
 *   --port N               its port (required): TCP's for HTTP/2, UDP's for HTTP/3, both for the race
 *   --tls on               with --http 2, TLS offering h2 alone (TLS with H2C): a server choosing anything else fails the
 *                          requests. HTTP/3 and the race are encrypted without it
 *   --server-name NAME     every request's :authority and, where encrypted, the server_name (default "localhost")
 *   --trust FILE           over TLS, a PEM bundle of trust anchors: the server's chain validated and held to the name
 *                          (without it the server's certificate is not judged)
 *   --get PATH, --head PATH, --post PATH:N, --upload PATH:N
 *   --repeat N             the requests given, N times over in order (default 1)
 *   --rounds N             all of that N times, each time on a new connection (default 1): the pool lets go of a
 *                          connection idle for IDLE_MS, and the rounds are PAUSE_MS apart
 *   --resume off           HTTPASM_UPSTREAM_NO_RESUMPTION: a new HTTP/3 connection names no earlier one
 *   --early on             HTTPASM_UPSTREAM_EARLY_DATA: a resuming HTTP/3 connection carries its first GETs in 0-RTT
 *   --quic-version 1|2     the QUIC version HTTP/3's dials begin in (default 1; both are offered)
 *   --many on              every request of a round posted at once, then each waited for
 *   --workers N            the server's workers (default 1: one connection carries every request of a round)
 *   --total-ms N           how long all the answers of a round may take together (default 20000)
 *   --proxy KIND           (C5) through a proxy on 127.0.0.1: forward (an HTTP proxy that reads the requests), connect (a tunnel through one),
 *                          socks4, socks4a or socks5
 *   --proxy-port N         its port (required with --proxy)
 *   --proxy-user U:P       a user and a password: SOCKS 5's, or a Basic Proxy-Authorization; for SOCKS 4 and 4a the user id alone (U:)
 *   --proxy-asks on        connect: the credentials are given only when on_tunnel is asked after a refusal, not with the first CONNECT
 *   --proxy-tls on         TLS to the proxy itself, the server name "localhost", or --proxy-name's
 *   --proxy-name NAME      that name
 *   --proxy-trust FILE     the anchors its chain is judged by (without it, it is not)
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

/* The most requests a run makes (after --repeat and --rounds). */
enum { MAX_REQUESTS = 256 };

/* --rounds: the pool closes a connection idle for IDLE_MS, and the next round begins PAUSE_MS after the last one's
 * answers. Ten times the idle time, so that a busy machine's worker has closed it too: a round on the connection before
 * would prove nothing about resumption (a server that tells the two apart, h3serve.py's /handshake, would show it). */
enum { IDLE_MS = 100, PAUSE_MS = 1000 };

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
    unsigned status, version, trailers;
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
    int h2, h3;                         /* --http: which of the two the member speaks (both: the race; neither: HTTP/1.1) */
    httpasm_upstream_proxy_kind proxy;  /* (C5) --proxy, or 0 */
    unsigned proxy_port;
    char *proxy_user;                   /* "user", its password behind the NUL that its colon became */
    const char *proxy_password;
    int proxy_asks, proxy_tls;
    const char *proxy_name;
    const char *proxy_trust;
    const char *host;
    unsigned port;
    int tls;
    const char *server_name;
    const char *trust;
    struct request requests[MAX_REQUESTS];
    unsigned count;
    unsigned repeat, rounds;
    int resume, early;
    uint32_t quic_version;
    int many;
    unsigned workers;
    uint32_t total_ms;
} opt = { .h2 = 1, .host = "127.0.0.1", .server_name = "localhost", .repeat = 1, .rounds = 1, .resume = 1,
          .quic_version = HTTPASM_QUIC_V1, .workers = 1, .total_ms = 20000, .proxy_name = "localhost" };

/* usage: the bad option's message and exit 2.
 *   what  what was wrong. */
static void usage(const char *what)
{
    fprintf(stderr, "httpasm-upget: %s\n", what);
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

/* on_done: a whole post's answer, on the worker (httpasm_upstream_done): status, version, trailers' count and body
 * copied - its pointers are valid only during the call. */
static void on_done(void *context, httpasm_exchange *exchange, const httpasm_client_response *response, int error)
{
    (void)exchange;
    struct request *r = context;
    if (response != NULL && error == 0) {
        r->status = response->head.status;
        r->version = response->head.version;
        r->trailers = response->trailer_count;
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

/* The server, the upstream, every request's head (built once), and the deadline all the answers of a round share. */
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

/* set_deadline: a round begins - its answers have --total-ms from now, by sem_timedwait's clock. */
static void set_deadline(void)
{
    clock_gettime(CLOCK_REALTIME, &deadline);
    deadline.tv_sec += opt.total_ms / 1000;
    deadline.tv_nsec += (long)(opt.total_ms % 1000) * 1000000L;
    if (deadline.tv_nsec >= 1000000000L) {
        deadline.tv_sec++;
        deadline.tv_nsec -= 1000000000L;
    }
}

/* client_config: one of the two TLS client configurations, made with the library's random source and clock; exits when
 * it is refused.
 *   config       filled and initialized
 *   certificate  its certificate message's room (no certificate is sent)
 *   alpn         the one protocol offered, as ALPN writes it: its length, then its octets
 *   length       those octets together
 *   flags        0, or HTTPASM_TLS_QUIC for the configuration QUIC runs under
 *   store        the anchors the server's chain is judged by, or NULL (then it is not judged) */
static void client_config(httpasm_tls13_client_config *config, uint8_t certificate[8], const uint8_t *alpn, size_t length,
                          uint32_t flags, httpasm_trust_store *store)
{
    config->random = httpasm_tls_random;
    config->time = httpasm_tls_time;
    config->flags = flags;
    config->alpn = alpn;
    config->alpn_length = length;
    config->trust = store;
    if (httpasm_tls13_client_config_init(config, NULL, NULL, 0, certificate, 8) != 0)
        usage("the TLS configuration was refused");
}

/* (C5) Basic's credentials (RFC 7617 2) of --proxy-user, as Proxy-Authorization's value: "Basic " and the base64 of "user:password". */
static char basic[1024];

/* make_basic: basic written. */
static void make_basic(void)
{
    static const char digits[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    uint8_t plain[600];
    size_t n = (size_t)snprintf((char *)plain, sizeof plain, "%s:%s", opt.proxy_user, opt.proxy_password), at = 6;
    if (n >= sizeof plain)
        usage("--proxy-user is too long");
    memcpy(basic, "Basic ", 6);
    for (size_t i = 0; i < n; i += 3) {
        uint32_t v = (uint32_t)plain[i] << 16 | (i + 1 < n ? (uint32_t)plain[i + 1] << 8 : 0) | (i + 2 < n ? plain[i + 2] : 0u);
        basic[at++] = digits[v >> 18];
        basic[at++] = digits[v >> 12 & 63];
        basic[at++] = i + 1 < n ? digits[v >> 6 & 63] : '=';
        basic[at++] = i + 2 < n ? digits[v & 63] : '=';
    }
    basic[at] = '\0';
}

/* (C5) on_tunnel's questions, what refused a CONNECT before each, and the status that opened the last tunnel: the worker's to write, main's to read once the
 * server stopped. */
static unsigned asked;
static char refusals[128];
static unsigned opened;

/* on_tunnel: --proxy-asks: a dial's first CONNECT goes without credentials (0); a 407 is answered with them, once: one that comes again stands.
 *   tunnel   the question's number, or 0: the dial's way is over.
 *   answer   what the proxy said to the CONNECT before, or NULL. */
static int on_tunnel(void *context, httpasm_upstream *through, uint64_t tunnel, const httpasm_client_response *answer)
{
    (void)context;
    (void)through;
    if (tunnel == 0) {
        opened = answer->head.status;
        return 0;
    }
    asked++;
    if (answer == NULL)
        return 0;
    size_t at = strlen(refusals);
    snprintf(refusals + at, sizeof refusals - at, "%s%u", at > 0 ? "," : "", answer->head.status);
    return at == 0 && answer->head.status == 407 && basic[0] != '\0'
           && httpasm_upstream_tunnel_authorize(server, tunnel, (const uint8_t *)basic, strlen(basic)) == 0;
}

/* proxy_kind: --proxy's word as the ABI has it. */
static httpasm_upstream_proxy_kind proxy_kind(const char *word)
{
    static const struct { const char *word; httpasm_upstream_proxy_kind kind; } kinds[] = {
        { "forward", HTTPASM_UPSTREAM_PROXY_FORWARD }, { "connect", HTTPASM_UPSTREAM_PROXY_CONNECT }, { "socks4", HTTPASM_UPSTREAM_PROXY_SOCKS4 },
        { "socks4a", HTTPASM_UPSTREAM_PROXY_SOCKS4A }, { "socks5", HTTPASM_UPSTREAM_PROXY_SOCKS5 },
    };
    for (size_t i = 0; i < sizeof kinds / sizeof kinds[0]; i++)
        if (strcmp(word, kinds[i].word) == 0)
            return kinds[i].kind;
    usage("--proxy takes forward, connect, socks4, socks4a or socks5");
    return 0;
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
        printf("request=%u method=%s path=%s result=0 status=%u version=%u length=%zu pattern=%s text=%s sent=%u "
               "trailers=%u\n", j, r->method, r->path, r->status, r->version, r->length, pattern,
               text_of(r->body, r->length, text), r->returned_ok, r->trailers);
    } else {
        printf("request=%u method=%s path=%s result=%d status=0 version=0 length=0 pattern=- text=- sent=%u "
               "trailers=0\n", j, r->method, r->path, answer, r->returned_ok);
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
        if (strcmp(name, "--http") == 0) {
            opt.h2 = strcmp(value, "3") != 0 && strcmp(value, "1") != 0;
            opt.h3 = strcmp(value, "2") != 0 && strcmp(value, "1") != 0;
            if (strcmp(value, "1") != 0 && strcmp(value, "2") != 0 && strcmp(value, "3") != 0 && strcmp(value, "race") != 0)
                usage("--http takes 1, 2, 3 or race");
        } else if (strcmp(name, "--proxy") == 0)
            opt.proxy = proxy_kind(value);
        else if (strcmp(name, "--proxy-port") == 0)
            opt.proxy_port = (unsigned)strtoul(value, NULL, 10);
        else if (strcmp(name, "--proxy-user") == 0) {
            char *colon = strchr(argv[i], ':');
            if (colon == NULL)
                usage("--proxy-user takes USER:PASSWORD");
            *colon = '\0';
            opt.proxy_user = argv[i];
            opt.proxy_password = colon + 1;
        } else if (strcmp(name, "--proxy-asks") == 0)
            opt.proxy_asks = strcmp(value, "on") == 0;
        else if (strcmp(name, "--proxy-tls") == 0)
            opt.proxy_tls = strcmp(value, "on") == 0;
        else if (strcmp(name, "--proxy-name") == 0)
            opt.proxy_name = value;
        else if (strcmp(name, "--proxy-trust") == 0)
            opt.proxy_trust = value;
        else if (strcmp(name, "--host") == 0)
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
        else if (strcmp(name, "--rounds") == 0)
            opt.rounds = (unsigned)strtoul(value, NULL, 10);
        else if (strcmp(name, "--resume") == 0)
            opt.resume = strcmp(value, "off") != 0;
        else if (strcmp(name, "--early") == 0)
            opt.early = strcmp(value, "on") == 0;
        else if (strcmp(name, "--quic-version") == 0)
            opt.quic_version = strcmp(value, "2") == 0 ? HTTPASM_QUIC_V2 : HTTPASM_QUIC_V1;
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
    if (opt.count == 0 || opt.repeat == 0 || opt.repeat > MAX_REQUESTS || opt.rounds == 0 || opt.rounds > MAX_REQUESTS
        || (size_t)opt.count * opt.repeat * opt.rounds > MAX_REQUESTS)
        usage("between 1 and 256 requests in all");
    if (opt.workers == 0 || opt.workers > 64)
        usage("--workers takes 1 to 64");
    /* The list given, --repeat times over, is a round; the rounds follow one another in the same list. */
    unsigned given = opt.count, round_size = given * opt.repeat;
    for (unsigned k = 1; k < opt.repeat * opt.rounds; k++)
        for (unsigned j = 0; j < given; j++)
            opt.requests[opt.count++] = opt.requests[j];

    /* The address: IPv4 when it parses as one, else IPv6. */
    httpasm_upstream_member member;
    memset(&member, 0, sizeof member);
    member.address.port = (uint16_t)opt.port;
    if (opt.proxy != 0) {               /* (C5) the proxy is dialled; --host is its to resolve, and may be any name */
        if (opt.proxy_port == 0 || opt.proxy_port > 65535)
            usage("--proxy needs --proxy-port");
        member.address.port = (uint16_t)opt.proxy_port;
        member.address.family = AF_INET;
        member.address.address[0] = 127;
        member.address.address[3] = 1;
    } else if (inet_pton(AF_INET, opt.host, member.address.address) == 1)
        member.address.family = AF_INET;
    else if (inet_pton(AF_INET6, opt.host, member.address.address) == 1)
        member.address.family = AF_INET6;
    else
        usage("--host is no IPv4 or IPv6 address");
    if (opt.h3)
        opt.tls = opt.h2;               /* the race's TCP side is TLS; HTTP/3 alone has none */
    member.flags = (opt.h2 ? HTTPASM_UPSTREAM_MEMBER_H2C : 0) | (opt.tls ? HTTPASM_UPSTREAM_MEMBER_TLS : 0)
        | (opt.h3 ? HTTPASM_UPSTREAM_MEMBER_H3 : 0);

    /* Encrypted: a configuration offering "h2" alone, one in QUIC's mode offering "h3" with the library's own choices
     * for an HTTP/3 client over it, the anchors when --trust names them, and the server name every connection sends (and
     * its chain is held to, with anchors). */
    static const uint8_t alpn_h2[] = { 2, 'h', '2' }, alpn_h3[] = { 2, 'h', '3' }, alpn_h1[] = { 8, 'h', 't', 't', 'p', '/', '1', '.', '1' };
    static httpasm_tls13_client_config tls, tls_quic;
    static httpasm_quic_config quic;
    static uint8_t certificate[8], certificate_quic[8];
    static httpasm_tls13_client_options tls_options;
    httpasm_trust_store *store = NULL;
    httpasm_upstream_options options;
    memset(&options, 0, sizeof options);
    options.members = &member;
    options.member_count = 1;
    options.flags = HTTPASM_UPSTREAM_FAIL_FAST          /* a dial that fails fails its request: nothing rests */
        | (opt.resume ? 0 : HTTPASM_UPSTREAM_NO_RESUMPTION) | (opt.early ? HTTPASM_UPSTREAM_EARLY_DATA : 0);
    options.response_timeout_ms = opt.total_ms;
    if (opt.rounds > 1)
        options.keepalive_ms = IDLE_MS;
    if (opt.tls || opt.h3) {
        if (opt.trust != NULL) {
            const char *paths[1] = { opt.trust };
            int error = 0;
            store = httpasm_trust_store_load(paths, 1, &error);
            if (store == NULL)
                usage("--trust names no PEM bundle of anchors");
        }
        tls_options.server_name = opt.server_name;
        tls_options.server_name_length = strlen(opt.server_name);
        options.tls_options = &tls_options;
    }
    if (opt.tls) {
        client_config(&tls, certificate, opt.h2 ? alpn_h2 : alpn_h1, opt.h2 ? sizeof alpn_h2 : sizeof alpn_h1, 0, store);
        options.tls = &tls;
    }
    /* (C5) How the proxy leads to the origin: named by --host and --port but for one that reads the requests, which hears it in each. */
    static httpasm_upstream_proxy proxy;
    static httpasm_tls13_client_config tls_proxy;
    static httpasm_tls13_client_options tls_proxy_options;
    static uint8_t certificate_proxy[8];
    httpasm_trust_store *proxy_store = NULL;
    char authority[300];
    if (opt.proxy != 0) {
        const int http = opt.proxy == HTTPASM_UPSTREAM_PROXY_FORWARD || opt.proxy == HTTPASM_UPSTREAM_PROXY_CONNECT;
        proxy.kind = opt.proxy;
        if (opt.proxy != HTTPASM_UPSTREAM_PROXY_FORWARD) {
            proxy.host = (const uint8_t *)opt.host;
            proxy.host_length = (uint32_t)strlen(opt.host);
            proxy.port = opt.port;
        }
        if (opt.proxy_user != NULL && http) {
            make_basic();
            if (!opt.proxy_asks) {
                proxy.authorization = (const uint8_t *)basic;
                proxy.authorization_length = (uint32_t)strlen(basic);
            }
        } else if (opt.proxy_user != NULL) {
            proxy.user = (const uint8_t *)opt.proxy_user;
            proxy.user_length = (uint32_t)strlen(opt.proxy_user);
            proxy.password = (const uint8_t *)opt.proxy_password;
            proxy.password_length = (uint32_t)strlen(opt.proxy_password);
        }
        if (opt.proxy_asks)
            proxy.on_tunnel = on_tunnel;
        if (opt.proxy_tls) {
            if (opt.proxy_trust != NULL) {
                const char *paths[1] = { opt.proxy_trust };
                int error = 0;
                proxy_store = httpasm_trust_store_load(paths, 1, &error);
                if (proxy_store == NULL)
                    usage("--proxy-trust names no PEM bundle of anchors");
            }
            client_config(&tls_proxy, certificate_proxy, alpn_h1, sizeof alpn_h1, 0, proxy_store);
            tls_proxy_options.server_name = opt.proxy_name;
            tls_proxy_options.server_name_length = strlen(opt.proxy_name);
            proxy.tls = &tls_proxy;
            proxy.tls_options = &tls_proxy_options;
        }
        options.proxy = &proxy;
    }
    if (opt.h3) {
        client_config(&tls_quic, certificate_quic, alpn_h3, sizeof alpn_h3, HTTPASM_TLS_QUIC, store);
        if (httpasm_quic_config_h3_client(&quic, &tls_quic) != 0)
            usage("the QUIC configuration was refused");
        quic.version = opt.quic_version;
        if (httpasm_quic_config_init(&quic) != 0)
            usage("the QUIC version was refused");
        options.quic = &quic;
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
        fprintf(stderr, "httpasm-upget: the server did not start (%d)\n", error);
        return 1;
    }

    /* (C5) A proxy that reads the requests hears where they go in each request's own words: the origin's host and port. */
    snprintf(authority, sizeof authority, "%s:%u", opt.host, opt.port);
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
        const char *whose = opt.proxy == HTTPASM_UPSTREAM_PROXY_FORWARD ? authority : opt.server_name;
        heads[j].authority = (const uint8_t *)whose;
        heads[j].authority_length = (uint32_t)strlen(whose);
    }
    int failed = 0, late = 0;
    for (unsigned from = 0; from < opt.count && !late; from += round_size) {
        if (from > 0)
            usleep(PAUSE_MS * 1000);    /* the connection before goes idle and closes: this round dials */
        set_deadline();
        unsigned to = from + round_size;
        if (opt.many) {
            int refused[MAX_REQUESTS];
            for (unsigned j = from; j < to; j++)
                refused[j] = post(j);
            for (unsigned j = from; j < to; j++) {
                int answer = refused[j] != 0 ? refused[j] : await(j);
                late |= answer == -ETIMEDOUT && refused[j] == 0;
                print_response(j, answer);
                failed |= answer != 0;
            }
        } else {
            for (unsigned j = from; j < to && !late; j++) {
                int answer = post(j);
                if (answer == 0)
                    answer = await(j);
                late |= answer == -ETIMEDOUT;
                print_response(j, answer);
                failed |= answer != 0;
            }
        }
    }
    printf("answered=%u of=%u patterns=%u\n", answered, opt.count, patterns);
    fflush(stdout);
    if (late)
        _exit(1);                       /* a callback may still come: nothing is freed under it */

    httpasm_server_stop(server);
    if (opt.proxy_asks)
        printf("asked=%u refusals=%s opened=%u\n", asked, refusals, opened);
    httpasm_server_destroy(server);
    httpasm_upstream_destroy(upstream);
    httpasm_trust_store_free(proxy_store);
    for (unsigned j = 0; j < opt.count; j++) {
        free(opt.requests[j].body);
        free(opt.requests[j].octets);
        sem_destroy(&opt.requests[j].done);
        pthread_mutex_destroy(&opt.requests[j].lock);
    }
    httpasm_trust_store_free(store);
    return failed ? 1 : 0;
}
