/*
 * tests/interop/h3ossl.c - interop (M4 step 7c): HttpAsm's server speaking HTTP/3 (h3.asm: RFC 9114, QPACK's streams of
 * RFC 9204) against nghttp3 1.19.0 - an HTTP/3 and QPACK implementation written apart from ours - over OpenSSL 3.5.9's
 * own QUIC client, over real UDP sockets on loopback. The server runs in this process (its workers are threads of it),
 * created through the public API as any caller creates one; each case's client is a connection of its own, pumped from
 * the main thread by this program's glue (below: non-blocking throughout, where OpenSSL's demo binding of nghttp3,
 * demos/http3/ossl-nghttp3.c, which it follows, waits on a stream with nothing to read).
 *
 * nghttp3 meets every part of our HTTP/3 that a client sees: our control stream's SETTINGS (QPACK's table 4,096 - the
 * one capacity nghttp3 1.19.0's encoder handles past 0, 7a's finding - and the field section's limit), our QPACK decoder
 * stream's acknowledgments and increments for the insertions its encoder makes, our answers' HEADERS (QPACK's static
 * table, Huffman where shorter) and DATA, our GOAWAY and the close after it; and ours meets its control stream, its
 * encoder's dynamic table (the requests below repeat fields so it inserts and references them), its request streams.
 *
 * The server's handler answers by the request's target: "/size/N" N octets of a pattern (octet i = i x 31 + 7, so a
 * client checks every octet); "/echo" the request's body; "/token" the value of its x-token field; "/headers" an answer
 * whose fields test the client's QPACK decoder (x-one: 1, x-long: 200 octets, x-mixed: a value Huffman cannot shorten);
 * "/status/N" status N, no body; "/defer/N" deferred, then answered "deferred" from another thread N milliseconds later;
 * anything else "hello <target>". A request of any version but HTTP/3 (30) gets 500.
 *
 * The cases (one line each):
 *   - "h3 get": a connection, one request, the status and body checked;
 *   - "h3 large": 16 MiB on one stream, every octet checked (the rate printed as a record, not judged);
 *   - "h3 streams": 64 requests at once on one connection, each its own size, each body checked;
 *   - "h3 post": 3,000,000 octets uploaded - past the server's 1 MiB stream window, so sent only as the server returns
 *     credit - and echoed whole;
 *   - "h3 qpack": 40 requests on one connection repeating an 80-octet x-token and a user-agent - nghttp3's encoder
 *     inserts them into the 4,096 octets our SETTINGS allow and references them - each answered with the token as
 *     our decoder read it;
 *   - "h3 headers": an answer's fields as nghttp3's QPACK decoder read them;
 *   - "h3 status": a 404 and a 204 (no body), each a whole answer;
 *   - "h3 deferred": requests answered from another thread after their handlers returned;
 *   - "h3 stop": a connection idle when the server stops gets its GOAWAY and its close (H3_NO_ERROR, 0x100), and the
 *     stop returns at once (nghttp3's QUIC acknowledges the GOAWAY).
 *
 * Usage: h3ossl    (prints one line a case: "case <name> ok" or "case <name> fail <why>"; exits 1 when any case failed,
 *                   2 when the setup failed)
 * Built by tests/interop/run.sh (the peer "h3ossl") against the Release libhttpasm.so, tests/interop/openssl/build.sh's
 * static OpenSSL 3.5.9 and nghttp3 1.19.0 (tests/tools.sh's pinned release).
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
#include <time.h>
#include <unistd.h>
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/quic.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <nghttp3/nghttp3.h>
#include <httpasm.h>


/* The protocol the server speaks. */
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

/* pattern: the octet at offset i of a "/size/N" body (and of the upload "h3 post" makes). */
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

/* field: a request field's value by its (lower-case) name, or NULL; its length in *length. */
static const uint8_t *field(const httpasm_request *r, const char *name, size_t *length)
{
    size_t n = strlen(name);
    for (uint32_t i = 0; i < r->field_count; i++) {
        if (r->fields[i].name_length == n && memcmp(r->fields[i].name, name, n) == 0) {
            *length = r->fields[i].value_length;
            return r->fields[i].value;
        }
    }
    return NULL;
}

/* handle: the server's handler (this file's header). Every answer is copied by the library before it returns: the
 * buffers here may go at once. */
static void handle(void *context, httpasm_exchange *exchange)
{
    (void)context;
    const httpasm_request *r = httpasm_exchange_request(exchange);
    char target[256];
    size_t n = r->target_length < sizeof target - 1 ? r->target_length : sizeof target - 1;
    memcpy(target, r->target, n);
    target[n] = 0;
    if (r->version != 30) {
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
        httpasm_exchange_respond(exchange, 200, NULL, 0, body, size);
        free(body);
    } else if (strcmp(target, "/echo") == 0) {
        size_t length = 0;
        const uint8_t *body = httpasm_exchange_body(exchange, &length);
        httpasm_exchange_respond(exchange, 200, NULL, 0, body, length);
    } else if (strcmp(target, "/token") == 0) {
        size_t length = 0;
        const uint8_t *token = field(r, "x-token", &length);
        if (token == NULL)
            httpasm_exchange_respond(exchange, 400, NULL, 0, NULL, 0);
        else
            httpasm_exchange_respond(exchange, 200, NULL, 0, token, length);
    } else if (strcmp(target, "/headers") == 0) {
        static char longer[201], mixed[] = "{\"a\":[1,2,3],\"z\":\"~|^\"}";
        memset(longer, 'q', 200);
        httpasm_field fields[3];
        memset(fields, 0, sizeof fields);
        fields[0].name = (const uint8_t *)"x-one";
        fields[0].name_length = 5;
        fields[0].value = (const uint8_t *)"1";
        fields[0].value_length = 1;
        fields[1].name = (const uint8_t *)"x-long";
        fields[1].name_length = 6;
        fields[1].value = (const uint8_t *)longer;
        fields[1].value_length = 200;
        fields[2].name = (const uint8_t *)"x-mixed";
        fields[2].name_length = 7;
        fields[2].value = (const uint8_t *)mixed;
        fields[2].value_length = (uint32_t)strlen(mixed);
        httpasm_exchange_respond(exchange, 200, fields, 3, (const uint8_t *)"fields", 6);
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

/* start_server: a server of `workers` workers answering over QUIC (and TCP) on 127.0.0.1 and ::1 - "localhost", the
 * name the clients connect to, resolves to either. Returns it (its port in *port), or NULL. */
static httpasm_server *start_server(uint32_t workers, uint16_t *port)
{
    httpasm_server_options o;
    memset(&o, 0, sizeof o);
    o.handler = handle;
    o.workers = workers;
    o.address4 = htonl(INADDR_LOOPBACK);
    o.address6[15] = 1;                             /* ::1 */
    o.flags = HTTPASM_SERVER_IPV4 | HTTPASM_SERVER_IPV6;
    o.max_body = 8u << 20;                          /* "h3 post"'s 3,000,000 octets (the default would be 1 MiB) */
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


/* ---- nghttp3's client over OpenSSL's QUIC: the glue ----
 *
 * OpenSSL's demo binding (demos/http3/ossl-nghttp3.c) was this program's glue first, and cannot carry these cases: its
 * QUIC objects block by default, so its read of a stream with nothing to read - the server's QPACK decoder stream after
 * its type octet - waits for octets that may never come; made non-blocking, it takes the read's WANT_READ for a failure;
 * and a stream it blocks for a full send buffer is never resumed. This glue does what the binding does - nghttp3's
 * output written to OpenSSL's streams (each write copied by OpenSSL, so acknowledged to nghttp3 at once), OpenSSL's
 * streams read into nghttp3 - non-blocking throughout: a read with nothing yet waits for the next round, a stream whose
 * send buffer is full is offered again each round. */

/* One request a case makes: what it sends, and what came back (the callbacks below fill it). */
struct request {
    char path[64];
    nghttp3_nv nv[8];
    size_t nnv;
    const uint8_t *upload;              /* a body to send (NULL: none), its length, and how far the reader gave it */
    size_t upload_length, upload_at;
    int status;                         /* :status, 0 until it came */
    uint8_t *body;                      /* the answer's body, grown as DATA comes */
    size_t length, capacity;
    char x_one[8], x_long[256], x_mixed[64];   /* "/headers"' fields as nghttp3 decoded them (cut at the room) */
    int done;                           /* the answer's stream ended (its FIN, or its reset) */
    int reset;                          /* the server reset it (its code in reset_code) */
    uint64_t reset_code;
};

/* One QUIC stream of the connection, as the glue keeps it. */
enum { STREAMS = 160, STREAM_BUFFER = 16384 };
struct qstream {
    int64_t id;
    SSL *s;                             /* the stream's object (NULL: nghttp3 abandoned its reading) */
    int read_done;                      /* its FIN or reset given to nghttp3: nothing more to read */
    int blocked;                        /* nghttp3 told to hold its output: the send buffer was full */
    int type;                           /* a stream's first octet as read (a unidirectional stream's type); -1 before */
    uint64_t written, read;             /* octets written to it, read from it: what a case proves went each way */
    size_t cur, total;                  /* buf[cur..total): read, not yet taken by nghttp3 */
    uint8_t buf[STREAM_BUFFER];
};

/* A client connection: OpenSSL's QUIC connection, nghttp3's state, and the streams (ours and the server's). */
struct h3c {
    SSL *conn;
    nghttp3_conn *h3;
    int64_t encoder;                    /* our QPACK encoder stream's ID ("h3 qpack" reads what went on it) */
    uint8_t decoder[4096];              /* the server's QPACK decoder stream's octets as read ("h3 qpack" parses them) */
    size_t decoder_length;
    int count;
    size_t consumed;                    /* application octets nghttp3 took during the read call in progress */
    struct qstream streams[STREAMS];
};

/* find_stream: the glue's record of a stream ID, or NULL. */
static struct qstream *find_stream(struct h3c *c, int64_t id)
{
    for (int i = 0; i < c->count; i++)
        if (c->streams[i].id == id)
            return &c->streams[i];
    return NULL;
}

/* add_stream: a stream object recorded (partial writes on: a non-blocking write takes what fits and says how much).
 * Returns its record, or NULL when the table is full (the caller frees the object). */
static struct qstream *add_stream(struct h3c *c, SSL *s)
{
    if (c->count == STREAMS)
        return NULL;
    struct qstream *st = &c->streams[c->count++];
    memset(st, 0, sizeof *st - STREAM_BUFFER);
    st->id = (int64_t)SSL_get_stream_id(s);
    st->s = s;
    st->type = -1;
    SSL_set_mode(s, SSL_MODE_ENABLE_PARTIAL_WRITE);
    return st;
}

/* nv: one nghttp3 header of literal strings (kept by the caller for the request's life). */
static void nv(struct request *q, const char *name, const char *value)
{
    nghttp3_nv *v = &q->nv[q->nnv++];
    v->name = (uint8_t *)name;
    v->value = (uint8_t *)value;
    v->namelen = strlen(name);
    v->valuelen = strlen(value);
    v->flags = NGHTTP3_NV_FLAG_NONE;
}

/* make_request: a request of the method for the path, its pseudo-fields set ("localhost" the authority). */
static void make_request(struct request *q, const char *method, const char *path)
{
    memset(q, 0, sizeof *q);
    snprintf(q->path, sizeof q->path, "%s", path);
    nv(q, ":method", method);
    nv(q, ":scheme", "https");
    nv(q, ":authority", "localhost");
    nv(q, ":path", q->path);
}

/* copy_value: a header's value into a fixed room, cut at it and terminated. */
static void copy_value(char *room, size_t capacity, nghttp3_vec value)
{
    size_t n = value.len < capacity - 1 ? value.len : capacity - 1;
    memcpy(room, value.base, n);
    room[n] = 0;
}

/* on_header: :status read, and "/headers"' fields kept (the server's own streams have no request: nothing kept). */
static int on_header(nghttp3_conn *conn, int64_t stream_id, int32_t token, nghttp3_rcbuf *name, nghttp3_rcbuf *value,
                     uint8_t flags, void *conn_user_data, void *stream_user_data)
{
    (void)conn;
    (void)stream_id;
    (void)token;
    (void)flags;
    (void)conn_user_data;
    struct request *q = stream_user_data;
    nghttp3_vec n = nghttp3_rcbuf_get_buf(name), v = nghttp3_rcbuf_get_buf(value);
    if (q == NULL)
        return 0;
    if (n.len == 7 && memcmp(n.base, ":status", 7) == 0) {
        char digits[8];
        copy_value(digits, sizeof digits, v);
        q->status = atoi(digits);
    } else if (n.len == 5 && memcmp(n.base, "x-one", 5) == 0) {
        copy_value(q->x_one, sizeof q->x_one, v);
    } else if (n.len == 6 && memcmp(n.base, "x-long", 6) == 0) {
        copy_value(q->x_long, sizeof q->x_long, v);
    } else if (n.len == 7 && memcmp(n.base, "x-mixed", 7) == 0) {
        copy_value(q->x_mixed, sizeof q->x_mixed, v);
    }
    return 0;
}

/* on_data: the body's octets appended (the room doubled as it fills), and counted as taken (nghttp3 reports a DATA
 * payload's octets here rather than in read_stream's answer: the glue adds both to know how far it read). */
static int on_data(nghttp3_conn *conn, int64_t stream_id, const uint8_t *data, size_t length, void *conn_user_data,
                   void *stream_user_data)
{
    (void)conn;
    (void)stream_id;
    struct h3c *c = conn_user_data;
    struct request *q = stream_user_data;
    c->consumed += length;
    if (q == NULL)
        return 0;
    if (q->length + length > q->capacity) {
        size_t capacity = q->capacity ? q->capacity : 4096;
        while (capacity < q->length + length)
            capacity *= 2;
        uint8_t *grown = realloc(q->body, capacity);
        if (grown == NULL)
            return NGHTTP3_ERR_CALLBACK_FAILURE;
        q->body = grown;
        q->capacity = capacity;
    }
    memcpy(q->body + q->length, data, length);
    q->length += length;
    return 0;
}

/* on_deferred: octets nghttp3 took late (a section it waited on) counted as taken, as on_data's. */
static int on_deferred(nghttp3_conn *conn, int64_t stream_id, size_t consumed, void *conn_user_data,
                       void *stream_user_data)
{
    (void)conn;
    (void)stream_id;
    (void)stream_user_data;
    ((struct h3c *)conn_user_data)->consumed += consumed;
    return 0;
}

/* on_end: the answer's stream ended. */
static int on_end(nghttp3_conn *conn, int64_t stream_id, void *conn_user_data, void *stream_user_data)
{
    (void)conn;
    (void)stream_id;
    (void)conn_user_data;
    struct request *q = stream_user_data;
    if (q != NULL)
        q->done = 1;
    return 0;
}

/* on_reset: the server reset the answer's stream (nghttp3 passes it on). */
static int on_reset(nghttp3_conn *conn, int64_t stream_id, uint64_t code, void *conn_user_data, void *stream_user_data)
{
    (void)conn;
    (void)stream_id;
    (void)conn_user_data;
    struct request *q = stream_user_data;
    if (q != NULL) {
        q->reset = 1;
        q->reset_code = code;
        q->done = 1;
    }
    return 0;
}

/* on_stop: nghttp3 wants no more of a stream's octets (a stream it abandoned): the glue stops reading it. */
static int on_stop(nghttp3_conn *conn, int64_t stream_id, uint64_t code, void *conn_user_data, void *stream_user_data)
{
    (void)conn;
    (void)code;
    (void)stream_user_data;
    struct qstream *st = find_stream(conn_user_data, stream_id);
    if (st != NULL)
        st->read_done = 1;
    return 0;
}

/* read_upload: a request's body, all of it in one vector with the end (nghttp3 holds the pointer until the write is
 * acknowledged, which the glue does as OpenSSL copies it: the case keeps the buffer for the request's life). */
static nghttp3_ssize read_upload(nghttp3_conn *conn, int64_t stream_id, nghttp3_vec *vec, size_t count, uint32_t *flags,
                                 void *conn_user_data, void *stream_user_data)
{
    (void)conn;
    (void)stream_id;
    (void)conn_user_data;
    struct request *q = stream_user_data;
    if (q == NULL || count == 0)
        return NGHTTP3_ERR_CALLBACK_FAILURE;
    vec[0].base = (uint8_t *)q->upload + q->upload_at;
    vec[0].len = q->upload_length - q->upload_at;
    q->upload_at = q->upload_length;
    *flags |= NGHTTP3_DATA_FLAG_EOF;
    return 1;
}

static const nghttp3_data_reader upload_reader = { read_upload };

/* h3_free: the connection closed (SSL_shutdown, bounded) and everything freed. */
static void h3_free(struct h3c *c)
{
    if (c == NULL)
        return;
    for (int i = 0; i < c->count; i++)
        SSL_free(c->streams[i].s);
    for (int i = 0; i < 100 && c->conn != NULL && SSL_shutdown(c->conn) == 0; i++)
        (void)SSL_handle_events(c->conn);
    SSL_free(c->conn);
    nghttp3_conn_del(c->h3);
    free(c);
}

/* h3_connect: an HTTP/3 connection to 127.0.0.1 at port - OpenSSL's QUIC client, non-blocking, handshaken within 5 s -
 * with nghttp3 on it: its control stream and QPACK streams opened and bound. Returns it, or NULL (OpenSSL's errors
 * printed). */
static struct h3c *h3_connect(SSL_CTX *ctx, uint16_t port)
{
    struct h3c *c = calloc(1, sizeof *c);
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    BIO *bio = BIO_new(BIO_s_datagram());
    BIO_ADDR *peer = BIO_ADDR_new();
    struct in_addr four = { htonl(INADDR_LOOPBACK) };
    if (c == NULL || fd < 0 || bio == NULL || peer == NULL || !BIO_socket_nbio(fd, 1)
        || BIO_ADDR_rawmake(peer, AF_INET, &four, sizeof four, htons(port)) != 1 || (c->conn = SSL_new(ctx)) == NULL) {
        if (fd >= 0)
            close(fd);
        BIO_free(bio);
        BIO_ADDR_free(peer);
        free(c);
        return NULL;
    }
    BIO_set_fd(bio, fd, BIO_CLOSE);
    SSL_set_bio(c->conn, bio, bio);
    int ok = SSL_set1_initial_peer_addr(c->conn, peer) == 1 && SSL_set_alpn_protos(c->conn, h3, sizeof h3) == 0
             && SSL_set_tlsext_host_name(c->conn, "localhost") == 1
             && SSL_set_default_stream_mode(c->conn, SSL_DEFAULT_STREAM_MODE_NONE) == 1
             && SSL_set_incoming_stream_policy(c->conn, SSL_INCOMING_STREAM_POLICY_ACCEPT, 0) == 1
             && SSL_set_blocking_mode(c->conn, 0) == 1;
    BIO_ADDR_free(peer);
    for (uint64_t end = now_ms() + 5000; ok;) {
        int r = SSL_connect(c->conn);
        if (r == 1)
            break;
        int e = SSL_get_error(c->conn, r);
        if ((e != SSL_ERROR_WANT_READ && e != SSL_ERROR_WANT_WRITE) || now_ms() > end) {
            ok = 0;
            break;
        }
        (void)SSL_handle_events(c->conn);
        struct timespec pause = { 0, 200000L };
        nanosleep(&pause, NULL);
    }
    nghttp3_callbacks callbacks;
    memset(&callbacks, 0, sizeof callbacks);
    callbacks.recv_header = on_header;
    callbacks.recv_data = on_data;
    callbacks.deferred_consume = on_deferred;
    callbacks.end_stream = on_end;
    callbacks.reset_stream = on_reset;
    callbacks.stop_sending = on_stop;
    nghttp3_settings settings;
    nghttp3_settings_default(&settings);
    SSL *control = NULL, *encoder = NULL, *decoder = NULL;
    ok = ok && nghttp3_conn_client_new(&c->h3, &callbacks, &settings, NULL, c) == 0
         && (control = SSL_new_stream(c->conn, SSL_STREAM_FLAG_UNI | SSL_STREAM_FLAG_ADVANCE)) != NULL
         && add_stream(c, control) != NULL
         && (encoder = SSL_new_stream(c->conn, SSL_STREAM_FLAG_UNI | SSL_STREAM_FLAG_ADVANCE)) != NULL
         && add_stream(c, encoder) != NULL
         && (decoder = SSL_new_stream(c->conn, SSL_STREAM_FLAG_UNI | SSL_STREAM_FLAG_ADVANCE)) != NULL
         && add_stream(c, decoder) != NULL
         && nghttp3_conn_bind_control_stream(c->h3, (int64_t)SSL_get_stream_id(control)) == 0
         && nghttp3_conn_bind_qpack_streams(c->h3, (int64_t)SSL_get_stream_id(encoder),
                                            (int64_t)SSL_get_stream_id(decoder)) == 0;
    if (ok)
        c->encoder = (int64_t)SSL_get_stream_id(encoder);
    if (!ok) {
        ERR_print_errors_fp(stderr);
        h3_free(c);
        return NULL;
    }
    return c;
}

/* h3_submit: a request on a new bidirectional stream. Returns 1, or 0 when it could not be made. */
static int h3_submit(struct h3c *c, struct request *q)
{
    SSL *s = SSL_new_stream(c->conn, SSL_STREAM_FLAG_ADVANCE);
    struct qstream *st = s != NULL ? add_stream(c, s) : NULL;
    if (st == NULL) {
        SSL_free(s);
        return 0;
    }
    return nghttp3_conn_submit_request(c->h3, st->id, q->nv, q->nnv, q->upload != NULL ? &upload_reader : NULL, q) == 0;
}

/* h3_write: nghttp3's output, as much as OpenSSL takes now: each vector written to its stream (OpenSSL copies it, so
 * nghttp3 may forget it: written and acknowledged at once), a stream's end concluded once all of it went; a stream
 * whose send buffer is full held (nghttp3_conn_block_stream) until the next round offers it again. Returns 1, or 0 on
 * a failure that is no full buffer. */
static int h3_write(struct h3c *c)
{
    for (;;) {
        int64_t id = -1;
        int fin = 0;
        nghttp3_vec vec[16];
        nghttp3_ssize n = nghttp3_conn_writev_stream(c->h3, &id, &fin, vec, 16);
        if (n < 0)
            return 0;
        if (id < 0)
            return 1;                               /* nothing more to write */
        struct qstream *st = find_stream(c, id);
        if (st == NULL)
            return 0;
        size_t total = nghttp3_vec_len(vec, (size_t)n), sent = 0;
        int full = 0;
        for (nghttp3_ssize i = 0; i < n && !full; i++) {
            size_t written = 0;
            if (vec[i].len == 0)
                continue;
            if (SSL_write_ex(st->s, vec[i].base, vec[i].len, &written) != 1) {
                if (SSL_get_error(st->s, 0) != SSL_ERROR_WANT_WRITE)
                    return 0;
                written = 0;
            }
            if (written > 0 && (nghttp3_conn_add_write_offset(c->h3, id, written) != 0
                                || nghttp3_conn_add_ack_offset(c->h3, id, written) != 0))
                return 0;
            sent += written;
            st->written += written;
            full = written < vec[i].len;
        }
        if (full) {
            nghttp3_conn_block_stream(c->h3, id);
            st->blocked = 1;
            continue;
        }
        if (fin) {
            if (total == 0 && nghttp3_conn_add_write_offset(c->h3, id, 0) != 0)
                return 0;                           /* (an empty write with the end: nghttp3 must be told it went) */
            if (SSL_stream_conclude(st->s, 0) != 1)
                return 0;
        }
        (void)sent;
    }
}

/* h3_read: every stream's octets that came, into nghttp3 - read, then taken (read_stream's answer and the application
 * octets the callbacks counted); a stream with nothing now is left for the next round; its FIN or reset given once.
 * Returns 1, or 0 when OpenSSL or nghttp3 failed (the connection closed, say). */
static int h3_read(struct h3c *c)
{
    for (int i = 0; i < c->count; i++) {
        struct qstream *st = &c->streams[i];
        if (st->s == NULL || st->read_done || SSL_get_stream_read_state(st->s) == SSL_STREAM_STATE_WRONG_DIR)
            continue;
        for (;;) {
            if (st->cur == st->total) {
                size_t got = 0;
                if (SSL_read_ex(st->s, st->buf, sizeof st->buf, &got) != 1) {
                    int e = SSL_get_error(st->s, 0);
                    if (e == SSL_ERROR_ZERO_RETURN) {
                        if (nghttp3_conn_read_stream(c->h3, st->id, NULL, 0, 1) < 0)
                            return 0;
                        st->read_done = 1;
                    } else if (SSL_get_stream_read_state(st->s) == SSL_STREAM_STATE_RESET_REMOTE) {
                        uint64_t code = 0;
                        (void)SSL_get_stream_read_error_code(st->s, &code);
                        if (nghttp3_conn_close_stream(c->h3, st->id, code) < 0)
                            return 0;
                        st->read_done = 1;
                    } else if (e != SSL_ERROR_WANT_READ) {
                        return 0;
                    }
                    break;                          /* (nothing now, or nothing ever again) */
                }
                st->cur = 0;
                st->total = got;
                if (st->read == 0 && got > 0)
                    st->type = st->buf[0];          /* (a unidirectional stream's type: every type here is one octet) */
                st->read += got;
                if (st->type == 0x03 && (st->id & 3) == 3) {
                    /* the server's QPACK decoder stream, kept as it came (its octets past the room dropped) */
                    size_t room = sizeof c->decoder - c->decoder_length, n = got < room ? got : room;
                    memcpy(c->decoder + c->decoder_length, st->buf, n);
                    c->decoder_length += n;
                }
            }
            c->consumed = 0;
            nghttp3_ssize taken = nghttp3_conn_read_stream(c->h3, st->id, st->buf + st->cur, st->total - st->cur, 0);
            if (taken < 0)
                return 0;
            st->cur += (size_t)taken + c->consumed;
            if (st->cur > st->total)
                return 0;                           /* (more taken than given: the accounting broke) */
        }
    }
    return 1;
}

/* h3_round: one round of the connection - the server's new streams accepted, held streams offered again, nghttp3's
 * output written, every stream read. Returns 1, or 0 when the connection failed. */
static int h3_round(struct h3c *c)
{
    (void)SSL_handle_events(c->conn);
    for (SSL *in; (in = SSL_accept_stream(c->conn, SSL_ACCEPT_STREAM_NO_BLOCK)) != NULL;) {
        if (add_stream(c, in) == NULL) {
            SSL_free(in);
            return 0;
        }
    }
    for (int i = 0; i < c->count; i++) {
        if (c->streams[i].blocked) {
            c->streams[i].blocked = 0;
            if (nghttp3_conn_unblock_stream(c->h3, c->streams[i].id) != 0)
                return 0;
        }
    }
    return h3_write(c) && h3_read(c);
}

/* h3_pump: rounds until every one of the n requests is done, or timeout_ms passes, or the connection failed. Returns 1
 * when all are done. Between rounds a short pause: nothing here blocks. */
static int h3_pump(struct h3c *c, struct request *requests, int n, int timeout_ms)
{
    uint64_t end = now_ms() + (uint64_t)timeout_ms;
    for (;;) {
        int all = 1;
        for (int i = 0; i < n; i++)
            all &= requests[i].done;
        if (all)
            return 1;
        if (now_ms() >= end || !h3_round(c))
            return 0;
        struct timespec pause = { 0, 100000L };
        nanosleep(&pause, NULL);
    }
}

/* section_acknowledgments: how many Section Acknowledgments (RFC 9204 4.4.1: '1' and a 7-bit prefixed stream ID) a
 * QPACK decoder stream's octets hold, after its type octet; Insert Count Increments ('00', 6 bits) and Stream
 * Cancellations ('01', 6 bits) are passed over, each prefixed integer's continuation octets with it (RFC 7541 5.1).
 * An instruction cut at the end counts if its first octet came. */
static int section_acknowledgments(const uint8_t *octets, size_t length)
{
    int acknowledgments = 0;
    for (size_t at = 1; at < length;) {             /* (octet 0: the stream's type) */
        uint8_t first = octets[at++];
        unsigned bits = (first & 0x80) ? 7 : 6;
        if ((first & ((1u << bits) - 1)) == (1u << bits) - 1)
            while (at < length && (octets[at++] & 0x80) != 0)
                ;                                   /* the integer's continuation octets */
        if (first & 0x80)
            acknowledgments++;
    }
    return acknowledgments;
}

/* check_size: whether a "/size/N" answer is whole: 200, n octets, every octet the pattern's. */
static const char *check_size(const struct request *q, size_t n)
{
    if (!q->done)
        return "no answer in time";
    if (q->reset)
        return "the stream was reset";
    if (q->status != 200)
        return "not 200";
    if (q->length != n)
        return "a short or long body";
    for (size_t i = 0; i < n; i++)
        if (q->body[i] != pattern(i))
            return "an octet differs from the pattern";
    return NULL;
}

/* ---- the cases ---- */

static void case_get(SSL_CTX *ctx, uint16_t port)
{
    struct request q;
    make_request(&q, "GET", "/hello");
    struct h3c *c = h3_connect(ctx, port);
    const char *why = NULL;
    if (c == NULL || !h3_submit(c, &q))
        why = "no connection or request";
    else if (!h3_pump(c, &q, 1, 5000))
        why = "no answer in time";
    else if (q.status != 200 || q.length != 12 || memcmp(q.body, "hello /hello", 12) != 0)
        why = "not the answer expected";
    report("h3 get", why);
    h3_free(c);
    free(q.body);
}

static void case_large(SSL_CTX *ctx, uint16_t port)
{
    enum { SIZE = 16 << 20 };
    struct request q;
    char path[64];
    snprintf(path, sizeof path, "/size/%d", SIZE);
    make_request(&q, "GET", path);
    struct h3c *c = h3_connect(ctx, port);
    const char *why = NULL;
    uint64_t start = now_ms();
    if (c == NULL || !h3_submit(c, &q))
        why = "no connection or request";
    else if (!h3_pump(c, &q, 1, 60000))
        why = "no whole answer in time";
    else
        why = check_size(&q, SIZE);
    uint64_t took = now_ms() - start;
    if (why == NULL)
        printf("record h3 large: %d octets in %llu ms (%.1f MB/s)\n", SIZE, (unsigned long long)took,
               took ? (double)SIZE / 1000.0 / (double)took : 0.0);
    report("h3 large", why);
    h3_free(c);
    free(q.body);
}

static void case_streams(SSL_CTX *ctx, uint16_t port)
{
    enum { COUNT = 64 };
    static struct request q[COUNT];
    memset(q, 0, sizeof q);
    struct h3c *c = h3_connect(ctx, port);
    const char *why = c == NULL ? "no connection" : NULL;
    for (int i = 0; i < COUNT && why == NULL; i++) {
        char path[32];
        snprintf(path, sizeof path, "/size/%d", i * 1031);
        make_request(&q[i], "GET", path);
        if (!h3_submit(c, &q[i]))
            why = "a request was refused";
    }
    if (why == NULL && !h3_pump(c, q, COUNT, 15000))
        why = "not every answer came in time";
    for (int i = 0; i < COUNT && why == NULL; i++)
        why = check_size(&q[i], (size_t)i * 1031);
    report("h3 streams", why);
    h3_free(c);
    for (int i = 0; i < COUNT; i++)
        free(q[i].body);
}

/* case_post: an upload past the server's stream window (1 MiB, start_server's parameters) - nghttp3 can send it only
 * as the server returns credit, which the engine does by consuming every octet it takes (mutation testing's E1 of M4
 * step 7c consumed nothing: the upload stalled at the window) - echoed whole, every octet checked. */
static void case_post(SSL_CTX *ctx, uint16_t port)
{
    enum { SIZE = 3000000 };
    static uint8_t upload[SIZE];
    for (size_t i = 0; i < SIZE; i++)
        upload[i] = pattern(i);
    struct request q;
    make_request(&q, "POST", "/echo");
    q.upload = upload;
    q.upload_length = SIZE;
    struct h3c *c = h3_connect(ctx, port);
    const char *why = NULL;
    if (c == NULL || !h3_submit(c, &q))
        why = "no connection or request";
    else if (!h3_pump(c, &q, 1, 15000))
        why = "no answer in time";
    else
        why = check_size(&q, SIZE);
    report("h3 post", why);
    h3_free(c);
    free(q.body);
}

static void case_qpack(SSL_CTX *ctx, uint16_t port)
{
    enum { COUNT = 40 };
    static const char token[] = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ-_.0123456789abcdefgh";
    static struct request q[COUNT];
    memset(q, 0, sizeof q);
    struct h3c *c = h3_connect(ctx, port);
    const char *why = c == NULL ? "no connection" : NULL;
    for (int i = 0; i < COUNT && why == NULL; i++) {
        make_request(&q[i], "GET", "/token");
        nv(&q[i], "x-token", token);
        nv(&q[i], "user-agent", "h3ossl/1 (nghttp3 1.19.0; OpenSSL 3.5.9)");
        if (!h3_submit(c, &q[i]))
            why = "a request was refused";
        /* a few at a time, each group answered - and the connection run a while more, so our decoder's acknowledgments
         * of the insertions reach nghttp3 - before the next: nghttp3 references an entry only once our decoder
         * acknowledged it (our SETTINGS allow no blocked stream), so the later groups' sections reference what the
         * earlier ones' insertions put in the table */
        if (why == NULL && i % 8 == 7 && !h3_pump(c, q, i + 1, 5000))
            why = "not every answer came in time";
        for (uint64_t settle = now_ms() + 20; why == NULL && i % 8 == 7 && now_ms() < settle;) {
            if (!h3_round(c))
                why = "the connection failed";
            struct timespec pause = { 0, 200000L };
            nanosleep(&pause, NULL);
        }
    }
    for (int i = 0; i < COUNT && why == NULL; i++)
        if (q[i].status != 200 || q[i].length != strlen(token) || memcmp(q[i].body, token, strlen(token)) != 0)
            why = "a token came back otherwise";
    /* The dynamic table was used, both ways: nghttp3's encoder stream carried insertions, and our decoder stream carried
     * Section Acknowledgments - one for each section that referenced the table (RFC 9204 4.4.1: a section that
     * referenced nothing dynamic gets none) - so some section referenced an entry nghttp3 inserted, and its token, as
     * our decoder read it, came back whole above. How many sections reference the table is nghttp3's choice (and its
     * timing's: an entry is referenced only once acknowledged), so the count is printed for the record, not judged. */
    uint64_t encoded = 0;
    int acknowledgments = c != NULL ? section_acknowledgments(c->decoder, c->decoder_length) : 0;
    for (int i = 0; c != NULL && i < c->count; i++)
        if (c->streams[i].id == c->encoder)
            encoded = c->streams[i].written;
    if (why == NULL && encoded == 0)
        why = "nghttp3 inserted nothing (its encoder stream stayed empty)";
    else if (why == NULL && acknowledgments == 0)
        why = "no section referenced the dynamic table (our decoder acknowledged none)";
    if (why == NULL)
        printf("record h3 qpack: nghttp3's encoder stream %llu octets; our decoder acknowledged %d of %d sections\n",
               (unsigned long long)encoded, acknowledgments, COUNT);
    report("h3 qpack", why);
    h3_free(c);
    for (int i = 0; i < COUNT; i++)
        free(q[i].body);
}

static void case_headers(SSL_CTX *ctx, uint16_t port)
{
    struct request q;
    make_request(&q, "GET", "/headers");
    struct h3c *c = h3_connect(ctx, port);
    const char *why = NULL;
    char longer[201];
    memset(longer, 'q', 200);
    longer[200] = 0;
    if (c == NULL || !h3_submit(c, &q))
        why = "no connection or request";
    else if (!h3_pump(c, &q, 1, 5000))
        why = "no answer in time";
    else if (q.status != 200 || q.length != 6 || memcmp(q.body, "fields", 6) != 0)
        why = "not the answer expected";
    else if (strcmp(q.x_one, "1") != 0 || strcmp(q.x_long, longer) != 0
             || strcmp(q.x_mixed, "{\"a\":[1,2,3],\"z\":\"~|^\"}") != 0)
        why = "a field came otherwise";
    report("h3 headers", why);
    h3_free(c);
    free(q.body);
}

static void case_status(SSL_CTX *ctx, uint16_t port)
{
    struct request q[2];
    make_request(&q[0], "GET", "/status/404");
    make_request(&q[1], "GET", "/status/204");
    struct h3c *c = h3_connect(ctx, port);
    const char *why = NULL;
    if (c == NULL || !h3_submit(c, &q[0]) || !h3_submit(c, &q[1]))
        why = "no connection or request";
    else if (!h3_pump(c, q, 2, 5000))
        why = "no answers in time";
    else if (q[0].reset || q[1].reset || q[0].status != 404 || q[1].status != 204 || q[1].length != 0)
        why = "not 404 and an empty 204";
    report("h3 status", why);
    h3_free(c);
    free(q[0].body);
    free(q[1].body);
}

static void case_deferred(SSL_CTX *ctx, uint16_t port)
{
    enum { COUNT = 8 };
    struct request q[COUNT];
    memset(q, 0, sizeof q);                         /* (those a failure leaves unmade are freed below all the same) */
    struct h3c *c = h3_connect(ctx, port);
    const char *why = c == NULL ? "no connection" : NULL;
    for (int i = 0; i < COUNT && why == NULL; i++) {
        char path[32];
        snprintf(path, sizeof path, "/defer/%d", 5 + i * 7);
        make_request(&q[i], "GET", path);
        if (!h3_submit(c, &q[i]))
            why = "a request was refused";
    }
    if (why == NULL && !h3_pump(c, q, COUNT, 5000))
        why = "not every answer came in time";
    for (int i = 0; i < COUNT && why == NULL; i++)
        if (q[i].status != 200 || q[i].length != 8 || memcmp(q[i].body, "deferred", 8) != 0)
            why = "not the deferred answer";
    report("h3 deferred", why);
    h3_free(c);
    for (int i = 0; i < COUNT; i++)
        free(q[i].body);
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
    httpasm_server *server = start_server(1, &port);
    if (server == NULL) {
        report("h3 stop", "the server did not start");
        return;
    }
    struct request q;
    make_request(&q, "GET", "/before-stop");
    struct h3c *c = h3_connect(ctx, port);
    const char *why = NULL;
    if (c == NULL || !h3_submit(c, &q) || !h3_pump(c, &q, 1, 5000) || q.status != 200)
        why = "no answer before the stop";
    pthread_t stopper;
    uint64_t start = now_ms();
    pthread_create(&stopper, NULL, stop_server, server);
    SSL_CONN_CLOSE_INFO info;
    memset(&info, 0, sizeof info);
    int closed = 0;
    while (why == NULL && now_ms() - start < 4000) {
        (void)h3_round(c);                          /* (fails once the connection closed: the close info says how) */
        if ((closed = SSL_get_conn_close_info(c->conn, &info, sizeof info)) != 0)
            break;
        struct timespec pause = { 0, 1000000L };
        nanosleep(&pause, NULL);
    }
    pthread_join(stopper, NULL);
    uint64_t took = now_ms() - start;
    if (why == NULL && !closed)
        why = "the client saw no close";
    else if (why == NULL && ((info.flags & SSL_CONN_CLOSE_FLAG_LOCAL) != 0 || (info.flags & SSL_CONN_CLOSE_FLAG_TRANSPORT) != 0
                             || info.error_code != 0x100))
        why = "the close was not the server's H3_NO_ERROR";
    else if (why == NULL && took > 2500)
        why = "the stop waited for an idle connection";
    report("h3 stop", why);
    h3_free(c);
    free(q.body);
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

/* configure: the server's TLS 1.3 configuration (QUIC's, offering h3) and its QUIC configuration (a server's, with a
 * reset key and a token key, transport parameters a real endpoint sends - three unidirectional streams for the client's
 * control and QPACK streams, as create requires of an h3 server). Returns 0 or -1. */
static int configure(void)
{
    const uint8_t *chain[1] = { server_der };
    size_t lengths[1] = { server_der_length };
    tls_server.key = &our_key;
    tls_server.random = httpasm_tls_random;
    tls_server.time = httpasm_tls_time;
    tls_server.flags = HTTPASM_TLS_QUIC;
    tls_server.alpn = h3;
    tls_server.alpn_length = sizeof h3;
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
        fprintf(stderr, "h3ossl: the setup failed\n");
        return 2;
    }
    SSL_CTX *ctx = SSL_CTX_new(OSSL_QUIC_client_method());
    if (ctx == NULL) {
        ERR_print_errors_fp(stderr);
        return 2;
    }
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);     /* the server's certificate is self-signed: not this test's subject */
    uint16_t port = 0;
    httpasm_server *server = start_server(2, &port);
    if (server == NULL)
        return 2;
    case_get(ctx, port);
    case_large(ctx, port);
    case_streams(ctx, port);
    case_post(ctx, port);
    case_qpack(ctx, port);
    case_headers(ctx, port);
    case_status(ctx, port);
    case_deferred(ctx, port);
    httpasm_server_destroy(server);
    case_stop(ctx);
    SSL_CTX_free(ctx);
    OPENSSL_cleanse(&our_key, sizeof our_key);          /* the key's octets are the secret */
    return failures ? 1 : 0;
}
