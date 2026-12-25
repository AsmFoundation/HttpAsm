/*
 * h3_client.c - (M5's client, C4f) fuzzes the asynchronous upstream client over HTTP/3 (uh3.asm over uh2.asm's engine, sessions.asm)
 * end to end against a hostile server (h3_hostile.h): a server of one worker that never listens (HTTPASM_SERVER_NO_LISTEN), and
 * for each input an upstream of one HTTP/3 member whose requests are posted whole, streamed - pushed or pulled - and as uploads in
 * pieces, some given up on their way. quic_client.c's work for the blocking client; this one dials again as it likes - after a GOAWAY, a
 * refused stream, a connection broken or past its time - and its later connections resume the sessions the earlier ones gave, with early
 * data: so an input has several connections, and the server's script goes on from one to the next. A client that hangs, crashes,
 * leaks, calls back twice or never, takes for an answer what is none, or sends again what may not go twice is one a server can attack.
 *
 * The input. Its first octet:
 *   bits 0-1  the requests of a round, 1 to 4, posted at once;
 *   bits 2-3  each connection's control stream at its handshake's end (CONTROL_*, h3_hostile.h);
 *   bit 4     HTTPASM_UPSTREAM_MULTIPLE_HTTP3_CONNECTIONS: past the server's stream limit, 3 here, another connection;
 *   bit 5     the server accepts early data (else it honours the tickets, and the data under them not);
 *   bit 6     HTTPASM_UPSTREAM_NO_RESUMPTION;
 *   bit 7     a second round once the first is over.
 * Its second octet:
 *   bit 0     an idle connection closes after 10 ms, and the rounds are 30 ms apart: the second dials, with a session to resume;
 *   bit 1     a connection past 1 ms takes no further request (lifetime_ms);
 *   bit 2     an answer held whole may have 1,000 octets (max_response);
 *   bit 3     a PING after 20 ms of silence (ping_delay_ms), its answer due within 50;
 *   the others are not read.
 * Then an octet for each request, both rounds':
 *   bits 0-2  its method (METHODS; one with POST, PUT and PATCH, and any upload, has BODY octets of content);
 *   bits 3-4  how it is posted: whole, streamed and pushed, streamed and pulled, an upload in PIECES pieces;
 *   bit 5     given up: cancelled 2 ms after its post, or - a streamed answer - drained once its head came;
 *   bit 6     whole, its content is lent; pushed, the reader pauses at the body's first octets; pulled, each read asks to be filled;
 *             an upload's length is not told;
 *   bit 7     the field X-Fuzz: 1, and Expect: 100-continue.
 * The rest is the server's script, h_script's operations 0 to 13: on the first connection from its handshake's end, or from its first
 * request in early data; 13 (leave), and a connection that closed, pass what is left of it to the client's next. When it is used up,
 * and on every connection it left, each request it wrote nothing for is answered well, and any other's stream ended where it stands.
 *
 * For every input it requires:
 *   - every request a post took ends, once, within CALL_MS: done(), or head() and the body's final call, with 0 or an error
 *     httpasm.h names - -ECANCELED only for one given up -; no callback after that; every piece lent comes back once;
 *   - an answer taken (0) is one the server wrote on a stream that carried that request, read again apart from the client (h_oracle):
 *     the same status, body and trailers (a streamed one's as on_body's last call may ask for them), the stream's FIN sent;
 *   - every request the server saw is one the harness asked for (h_check_request), its fields as asked; one that came in early data
 *     is a GET, HEAD, OPTIONS or TRACE without content; a POST or a PATCH is seen a second time only where the server said that it
 *     did not process the first (H3_REQUEST_REJECTED, or past its GOAWAY), and one that ended with -EAGAIN is none that a server may
 *     have processed;
 *   - on each connection one unidirectional stream of the client's at most, its control stream (h_check_client_streams);
 *   - (LeakSanitizer) nothing the client allocated is lost.
 *
 * Nondeterministic as quic_client.c is (threads, loopback timing): the corpus steers, the invariants judge.
 */
#define FUZZ_CONNECTIONS 6          /* a client that dials more is not heard: its request's time runs out */
#include "h3_hostile.h"
#include "streamed.h"

#include <pthread.h>
#include <semaphore.h>

enum {
    ROUND_MAX = 4,                  /* a round's requests */
    CALLS_MAX = 2 * ROUND_MAX,
    BODY = 100,                     /* a body's octets */
    PIECES = 3,                     /* an upload's pieces */
    CALL_MS = 4000,                 /* a request's end comes within this: its connect and response windows are far shorter */
    READ_ROOM = 777,                /* a pulled read's buffer */
};

/* The methods a request may have (bits 0-2 of its octet). */
static const char *const METHODS[8] = { "GET", "HEAD", "POST", "OPTIONS", "PUT", "DELETE", "TRACE", "PATCH" };

/* How a request is posted (bits 3-4). */
enum { WHOLE = 0, PUSHED = 1, PULLED = 2, UPLOAD = 3 };

/* A request: as asked, and what its callbacks said - on the worker, under .lock -, read by the harness's thread under it too, or once it
 * is over. */
struct call {
    pthread_mutex_t lock;                                   /* these two made once, for every input */
    sem_t wake;                                             /* posted for whatever the harness's thread has to see to, and at the end */
    httpasm_request request;
    httpasm_field fields[1];
    char path[8];
    int kind, gives_up, twist, extra;                       /* its octet's bits */
    size_t body;
    int posted;                                             /* a post took it (else no callback ever comes) */
    int heads, finals;                                      /* callbacks: one of each at most */
    int over;                                               /* the final one came, and every piece is back */
    int error;                                              /* the final one's: 0, or why */
    unsigned status, version;
    uint32_t trailers;
    int trailers_told;                                      /* (not to one that gave its body up) */
    uint8_t *copy;                                          /* the body as answered (malloc'd) */
    size_t length, capacity;
    httpasm_upstream_stream *stream;                        /* the answer's body on its way, or the upload; NULL past the final call */
    int reads, pauses, drains;                              /* what the harness's thread owes it: a read, a resume, a drain */
    int drained;
    uint8_t room[READ_ROOM];
    httpasm_upstream_piece pieces[PIECES];
    int lent, back, returned[PIECES];
};
static struct call calls[CALLS_MAX];
static struct expected asked[CALLS_MAX];
static unsigned call_count;
static uint8_t body_octets[BODY];

/* The engine, once for the whole run, and the client's QUIC configuration. */
static httpasm_server *engine;
static httpasm_quic_config quic_client;
static httpasm_tls13_client_options tls_client;

/* The hand-over between an input (the main thread) and the server thread, as quic_client.c's. */
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t ready = PTHREAD_COND_INITIALIZER, done = PTHREAD_COND_INITIALIZER;
static int pending, served;
static volatile int over;                                   /* the input's requests all ended: the server need not wait on */
static uint8_t script[FUZZ_MAX];
static size_t script_length;

/* ---- The server's side. */

/* finish: a connection the script is done with: each request nothing was written for answered well, any other's stream ended. */
static void finish(struct hostile *s)
{
    for (unsigned k = 0; k < REQUESTS_MAX; k++) {
        struct sreq *r = &s->requests[k];
        if (!r->open || r->answered || s->closed)
            continue;
        r->answered = 1;
        if (r->t.length == 0 && !r->t.fin)
            h_answer(s, k, 0);
        else
            (void)h_write(s, &r->t, (int64_t)k * 4, NULL, 0, 1);
    }
}

/* serve: one input, on the server thread: the client's connections as they come, the script from one to the next, each finished, until
 * the input's requests are over (or INPUT_MS); then every connection closed and wiped. */
static void serve(void)
{
    uint64_t start = qp_now(), end = start + INPUT_MS * 1000u, script_end = start + SCRIPT_MS * 1000u;
    size_t at = 0;
    int on = 0;                                             /* the connection the script is on: every one before it is finished with */
    while (!over && qp_now() < end) {
        h_step(5);
        while (at < script_length && on < hostile.count) {
            struct hostile *s = &hostile.connections[on];
            int speaks = s->connected || s->closed;
            for (unsigned k = 0; k < REQUESTS_MAX; k++)
                speaks |= s->requests[k].open;
            if (!speaks)
                break;                                      /* its handshake runs, and it said nothing yet */
            if (!s->closed)
                at += h_script(s, script + at, script_length - at, 14, script_end);
            if (qp_now() >= script_end)
                at = script_length;
            on++;
        }
        for (int i = 0; i < hostile.count; i++)
            if (at >= script_length || i < on)
                finish(&hostile.connections[i]);
    }
    for (int i = 0; i < hostile.count; i++)
        h_end(&hostile.connections[i]);
}

/* server_main: the server thread - one input at a time, handed over by LLVMFuzzerTestOneInput. */
static void *server_main(void *unused)
{
    (void)unused;
    for (;;) {
        pthread_mutex_lock(&lock);
        while (!pending)
            pthread_cond_wait(&ready, &lock);
        pending = 0;
        pthread_mutex_unlock(&lock);
        serve();
        pthread_mutex_lock(&lock);
        served = 1;
        pthread_cond_signal(&done);
        pthread_mutex_unlock(&lock);
    }
    return NULL;
}

/* ---- The callbacks, on the worker. */

/* keep: octets of an answer's body, copied behind the ones before (they live during the callback alone). */
static void keep(struct call *c, const uint8_t *octets, size_t n)
{
    FUZZ_CHECK(octets != NULL || n == 0, "request %s: %zu octets of its body at NULL", c->path, n);
    if (n == 0)
        return;
    if (c->length + n > c->capacity) {
        c->capacity = (c->length + n) * 2;
        c->copy = realloc(c->copy, c->capacity);
        FUZZ_CHECK(c->copy != NULL, "no memory for a copy");
    }
    memcpy(c->copy + c->length, octets, n);
    c->length += n;
}

/* take_head: an answer's head, its version HTTP/3's. */
static void take_head(struct call *c, const httpasm_client_response *response)
{
    c->status = response->head.status;
    c->version = response->head.version;
    FUZZ_CHECK(c->version == 30, "request %s: an answer of version %u", c->path, c->version);
}

/* end: the final callback of a request, once; it is over when every piece it was lent is back too. Under .lock. */
static void end(struct call *c, int error)
{
    FUZZ_CHECK(++c->finals == 1, "request %s ended %d times", c->path, c->finals);
    c->error = error;
    c->stream = NULL;                                       /* no call may name it any more */
    c->over = c->back == c->lent;
    sem_post(&c->wake);
}

/* on_done: a whole post's end (httpasm_upstream_done). */
static void on_done(void *context, httpasm_exchange *exchange, const httpasm_client_response *response, int error)
{
    struct call *c = context;
    FUZZ_CHECK(exchange == NULL, "request %s: a post's done() names an exchange", c->path);
    FUZZ_CHECK((response != NULL) == (error == 0), "request %s: done() with %s answer and error %d", c->path, response ? "an" : "no", error);
    pthread_mutex_lock(&c->lock);
    if (error == 0) {
        take_head(c, response);
        keep(c, response->body, response->body_length);
        c->trailers = response->trailer_count;
        c->trailers_told = 1;
    }
    end(c, error);
    pthread_mutex_unlock(&c->lock);
}

/* on_head: a streamed answer's head (httpasm_upstream_head): with no stream the answer came whole, or failed. */
static void on_head(void *context, httpasm_upstream_stream *stream, const httpasm_client_response *response, int error)
{
    struct call *c = context;
    pthread_mutex_lock(&c->lock);
    FUZZ_CHECK(++c->heads == 1 && c->finals == 0, "request %s: head() called %d times", c->path, c->heads);
    FUZZ_CHECK((response != NULL) == (error == 0), "request %s: head() with %s answer and error %d", c->path, response ? "an" : "no", error);
    if (error == 0)
        take_head(c, response);
    if (stream == NULL) {
        if (error == 0) {
            keep(c, response->body, response->body_length);
            c->trailers = response->trailer_count;
            c->trailers_told = 1;
        }
        end(c, error);
    } else {
        FUZZ_CHECK(error == 0 && response->body == NULL && response->body_length == 0, "request %s: a body on its way, and here", c->path);
        c->stream = stream;
        c->drains = c->gives_up && c->kind != UPLOAD;
        c->reads = c->kind == PULLED && !c->drains;
        if (c->drains || c->reads)
            sem_post(&c->wake);
    }
    pthread_mutex_unlock(&c->lock);
}

/* on_body: a streamed answer's octets or its end (httpasm_upstream_body). Returns 1 to pause: once, at the first octets of a pushed body
 * whose octet asks for it. */
static int on_body(void *context, const uint8_t *octets, size_t length, int status)
{
    struct call *c = context;
    int pause = 0;
    pthread_mutex_lock(&c->lock);
    FUZZ_CHECK(c->heads == 1 && c->finals == 0, "request %s: its body's call after its end, or before its head", c->path);
    FUZZ_CHECK(status <= 1, "request %s: a body's status of %d", c->path, status);
    keep(c, octets, length);
    c->trailers = take_trailers(c->stream, status, NULL);
    c->trailers_told = status == 1 && !c->drained;
    if (status != 0) {
        end(c, status < 0 ? status : 0);
    } else if (c->kind == PULLED) {
        FUZZ_CHECK(length > 0, "request %s: a read answered with nothing", c->path);
        c->reads = !c->drained;
        sem_post(&c->wake);
    } else if (c->kind == PUSHED && c->twist && c->pauses == 0 && !c->gives_up) {
        c->pauses = 1;
        pause = 1;
        sem_post(&c->wake);
    }
    pthread_mutex_unlock(&c->lock);
    return pause;
}

/* on_sent: a piece back, once each (httpasm_upstream_sent); or, with none, the server's leave to send the body. */
static void on_sent(void *context, httpasm_upstream_piece *piece, int status)
{
    struct call *c = context;
    if (piece == NULL)
        return;
    pthread_mutex_lock(&c->lock);
    ptrdiff_t i = piece - c->pieces;
    FUZZ_CHECK(i >= 0 && i < PIECES && ++c->returned[i] == 1, "request %s: piece %td came back twice, or was never lent", c->path, i);
    FUZZ_CHECK(status <= 0, "request %s: a piece's status of %d", c->path, status);
    c->back++;
    if (c->finals == 1 && c->back == c->lent) {
        c->over = 1;
        sem_post(&c->wake);
    }
    pthread_mutex_unlock(&c->lock);
}

/* ---- The harness's thread. */

/* shape: request j as its octet asks it, and what the server must see of it. */
static void shape(unsigned j, uint8_t octet)
{
    struct call *c = &calls[j];
    memset((uint8_t *)c + offsetof(struct call, request), 0, sizeof *c - offsetof(struct call, request));
    while (sem_trywait(&c->wake) == 0)
        ;                                                   /* (what the last input's request left unread) */
    const char *method = METHODS[octet & 7];
    c->kind = (octet >> 3) & 3;
    c->gives_up = (octet >> 5) & 1;
    c->twist = (octet >> 6) & 1;
    c->extra = octet >> 7;
    c->body = c->kind == UPLOAD || strcmp(method, "POST") == 0 || strcmp(method, "PUT") == 0 || strcmp(method, "PATCH") == 0 ? BODY : 0;
    snprintf(c->path, sizeof c->path, "/r%u", j);
    c->request.method = (const uint8_t *)method;
    c->request.method_length = (uint32_t)strlen(method);
    c->request.target = (const uint8_t *)c->path;
    c->request.target_length = (uint32_t)strlen(c->path);
    c->request.authority = (const uint8_t *)"fuzz";
    c->request.authority_length = 4;
    if (c->extra) {
        c->fields[0].name = (const uint8_t *)"X-Fuzz";
        c->fields[0].name_length = 6;
        c->fields[0].value = (const uint8_t *)"1";
        c->fields[0].value_length = 1;
        c->request.fields = c->fields;
        c->request.field_count = 1;
        c->request.flags = HTTPASM_REQUEST_EXPECT_CONTINUE;
    }
    asked[j] = (struct expected){ .path = c->path, .method = method, .scheme = "https", .authority = "fuzz", .body = c->body,
                                  .length = c->body == 0 || (c->kind == UPLOAD && c->twist) ? -1 : (int64_t)c->body };
}

/* post: request j posted as its kind says; an upload's pieces lent at once behind it, none after its end. */
static void post(httpasm_upstream *upstream, struct call *c)
{
    const uint8_t *body = c->body > 0 ? body_octets : NULL;
    int answer;
    if (c->kind == WHOLE) {
        answer = (c->twist ? httpasm_upstream_post_borrowed : httpasm_upstream_post)(engine, upstream, &c->request, body, c->body, on_done, c);
    } else if (c->kind != UPLOAD) {
        answer = httpasm_upstream_post_streamed(engine, upstream, &c->request, body, c->body,
                                                c->kind == PULLED ? HTTPASM_UPSTREAM_STREAM_PULL : 0, on_head, on_body, c);
    } else {
        httpasm_upstream_stream *stream = NULL;
        pthread_mutex_lock(&c->lock);                       /* (its end waits for the pieces' sends below) */
        answer = httpasm_upstream_post_upload(engine, upstream, &c->request, c->twist ? HTTPASM_UPSTREAM_LENGTH_UNKNOWN : c->body, 0,
                                              on_head, on_body, on_sent, c, &stream);
        FUZZ_CHECK((stream != NULL) == (answer == 0), "request %s: an upload's handle and %d", c->path, answer);
        size_t at = 0;
        for (int i = 0; i < PIECES && answer == 0; i++) {
            httpasm_upstream_piece *piece = &c->pieces[i];
            piece->octets = body_octets + at;
            piece->length = i + 1 == PIECES ? c->body - at : c->body / PIECES;
            piece->flags = i + 1 == PIECES ? HTTPASM_UPSTREAM_PIECE_LAST : 0;
            at += piece->length;
            FUZZ_CHECK(httpasm_upstream_send(engine, stream, piece) == 0, "request %s: piece %d was refused", c->path, i);
            c->lent++;
        }
        pthread_mutex_unlock(&c->lock);
    }
    FUZZ_CHECK(answer == 0 || (answer < -HTTPASM_ERROR_RULE && answer > -(HTTPASM_ERROR_RULE + 0x1000)), "request %s: its post answered %d",
               c->path, answer);
    c->posted = answer == 0;
}

/* attend: a request seen to its end: its reads lent, its pause ended, its body drained, as its callbacks ask. */
static void attend(struct call *c)
{
    struct timespec deadline;
    clock_gettime(CLOCK_REALTIME, &deadline);
    deadline.tv_sec += CALL_MS / 1000;
    while (c->posted) {
        int waited;
        while ((waited = sem_timedwait(&c->wake, &deadline)) != 0 && errno == EINTR)
            ;
        FUZZ_CHECK(waited == 0, "request %s did not end within %d ms (heads %d, finals %d, pieces %d of %d back)", c->path, CALL_MS, c->heads,
                   c->finals, c->back, c->lent);
        /* Every call on a stream is made under the lock its final callback takes: none can follow that. */
        pthread_mutex_lock(&c->lock);
        int ended = c->over, answer = 0;
        if (c->stream != NULL && c->drains) {
            c->drains = c->reads = c->pauses = 0;
            c->drained = 1;
            answer = httpasm_upstream_drain(engine, c->stream, 65536, 100);
        } else if (c->stream != NULL && c->reads) {
            c->reads = 0;
            answer = httpasm_upstream_read(engine, c->stream, c->room, sizeof c->room, c->twist ? HTTPASM_UPSTREAM_READ_FILL : 0);
        } else if (c->stream != NULL && c->pauses == 1) {
            c->pauses = 2;
            answer = httpasm_upstream_resume(engine, c->stream);
        }
        FUZZ_CHECK(answer == 0, "request %s: a call on its stream answered %d", c->path, answer);
        pthread_mutex_unlock(&c->lock);
        if (ended)
            return;
    }
}

/* documented: whether a request's end is one httpasm.h names for it. A failed dial's errno comes with HTTPASM_ERROR_CONNECT, and
 * ECONNREFUSED is a dial's alone; -EAGAIN is a request's that every server it went to disowned (judge_requests holds it to that). An
 * error code that ended it is the server's, any number at all, or the client's own, and that is one of the RFCs' (9114 8.1, 9204 6). */
static int documented(const struct call *c)
{
    int error = c->error;
    if (error == -ECANCELED)
        return c->gives_up;
    if (error <= -HTTPASM_ERROR_STREAM_RESET) {
        int whose = -error & ~HTTPASM_ERROR_CODE_OTHER, code = -error & HTTPASM_ERROR_CODE_OTHER;
        return whose == HTTPASM_ERROR_STREAM_RESET || whose == HTTPASM_ERROR_CONNECTION_ENDED
            || (whose == HTTPASM_ERROR_PROTOCOL && ((code >= 0x101 && code <= 0x10a) || (code >= 0x200 && code <= 0x202)));
    }
    if (error < -HTTPASM_ERROR_CONNECT && error > -(HTTPASM_ERROR_CONNECT + 4096)) {
        error += HTTPASM_ERROR_CONNECT;
        return error == -ECONNREFUSED || error == -ECONNRESET || error == -EPROTO || error == -ETIMEDOUT || error == -ENOMEM;
    }
    if (error == 0 || error == -EAGAIN || error == -ECONNRESET || error == -EPROTO || error == -ETIMEDOUT || error == -EMSGSIZE
        || error == -ENOMEM)
        return 1;
    return (error < -HTTPASM_ERROR_RULE && error > -(HTTPASM_ERROR_RULE + 0x1000))
        || (error <= -HTTPASM_ERROR_TLS_ALERT && error > -(HTTPASM_ERROR_TLS_ALERT + 0x200));
}

/* show_request: every stream that carried request j, for a check that fails on it - and those whose request never came whole. */
static void show_request(unsigned j)
{
    for (int i = 0; i < hostile.count; i++)
        for (unsigned k = 0; k < REQUESTS_MAX; k++) {
            const struct sreq *r = &hostile.connections[i].requests[k];
            if (r->open && (r->harness == (int)j || r->harness < 0))
                h_show(&hostile.connections[i], k);
        }
}

/* judge_answer: request j's answer against what the server wrote on the streams that carried it: one of them must hold it whole. */
static void judge_answer(unsigned j)
{
    const struct call *c = &calls[j];
    int seen = 0;
    for (int i = 0; i < hostile.count; i++)
        for (unsigned k = 0; k < REQUESTS_MAX; k++) {
            struct sreq *r = &hostile.connections[i].requests[k];
            if (r->harness != (int)j)
                continue;
            seen++;
            if (!r->t.fin)
                continue;
            struct verdict v = h_oracle(r->t.out, r->t.length, strcmp(asked[j].method, "HEAD") == 0);
            if (v.valid && v.status == c->status && v.body_length == c->length && (!c->trailers_told || v.trailers == c->trailers)
                && (c->length == 0 || memcmp(oracle_body, c->copy, c->length) == 0))
                return;
        }
    show_request(j);
    FUZZ_CHECK(0, "request %s answered 0 (status %u, %zu octets, %u trailers): none of the %d streams that carried it holds that", c->path,
               c->status, c->length, c->trailers, seen);
}

/* judge_requests: every request the server saw, on every connection: as asked, early where that is allowed, and again where it is. */
static void judge_requests(void)
{
    int processed[CALLS_MAX] = { 0 };                       /* the times a request came that the server did not disown */
    for (int i = 0; i < hostile.count; i++) {
        struct hostile *s = &hostile.connections[i];
        uint64_t goaway = h_goaway(s);
        int answered = 0;
        for (unsigned k = 0; k < REQUESTS_MAX; k++) {
            struct sreq *r = &s->requests[k];
            if (!r->open)
                continue;
            int64_t count = h_check_request(s, k, asked, call_count);
            if (count < 0)
                continue;
            const struct call *c = &calls[r->harness];
            int expects = c->extra && c->body > 0;          /* (without content there is nothing to hold back: the flag is dropped) */
            H_CHECK(s, k, h_field_is(count, "x-fuzz", "1") == c->extra && h_field_is(count, "expect", "100-continue") == expects,
                    "request %s: X-Fuzz or Expect is not as asked", c->path);
            const char *method = asked[r->harness].method;
            int safe = strcmp(method, "GET") == 0 || strcmp(method, "HEAD") == 0 || strcmp(method, "OPTIONS") == 0
                || strcmp(method, "TRACE") == 0;
            H_CHECK(s, k, !r->early || (safe && c->body == 0), "request %s, a %s with %zu octets of content, came in early data", c->path,
                    method, c->body);
            if (!r->refused && k * 4 < goaway)
                processed[r->harness]++;
            answered |= c->error == 0 && r->t.fin;
        }
        h_check_client_streams(s, answered);
    }
    for (unsigned j = 0; j < call_count; j++) {
        if (calls[j].error == -EAGAIN && processed[j] != 0) {
            show_request(j);
            FUZZ_CHECK(0, "request %s ended with -EAGAIN, processed by nobody, and a server may have processed it", calls[j].path);
        }
        if (processed[j] <= 1 || (strcmp(asked[j].method, "POST") != 0 && strcmp(asked[j].method, "PATCH") != 0))
            continue;
        show_request(j);
        FUZZ_CHECK(0, "request %s, a %s, was sent %d times to a server that may have processed each", calls[j].path, asked[j].method, processed[j]);
    }
}

/* three_streams: the server's stream limit: 3 at once, so a round of four meets it. */
static void three_streams(httpasm_quic_params *params)
{
    params->initial_max_streams_bidi = 3;
}

/* LLVMFuzzerInitialize: the server's configurations, socket and thread, the client's engine and configuration, once for the whole run.
 * Aborts if one cannot be made. */
int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc;
    (void)argv;
    h_setup(three_streams);
    hostile.answers = 6;
    memset(body_octets, 'b', sizeof body_octets);
    for (int j = 0; j < CALLS_MAX; j++)
        FUZZ_CHECK(pthread_mutex_init(&calls[j].lock, NULL) == 0 && sem_init(&calls[j].wake, 0, 0) == 0, "a request's lock");
    FUZZ_CHECK(httpasm_quic_config_h3_client(&quic_client, &qp_tls_client_h3) == 0, "the client's QUIC configuration was refused");
    tls_client.server_name = "fuzz";
    tls_client.server_name_length = 4;
    httpasm_server_options options;
    memset(&options, 0, sizeof options);
    options.flags = HTTPASM_SERVER_NO_LISTEN;
    options.workers = 1;
    int error = 0;
    engine = httpasm_server_create(&options, &error);
    FUZZ_CHECK(engine != NULL && httpasm_server_start(engine) == 0, "the client's engine did not start: %d", error);
    pthread_t thread;
    FUZZ_CHECK(pthread_create(&thread, NULL, server_main, NULL) == 0, "the server thread did not start");
    return 0;
}

/* LLVMFuzzerTestOneInput: one input (this file's header): the server handed its script, an upstream made, the rounds posted and seen to
 * their ends, the upstream released; then, once the server is done with it, the checks. */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 2 || size > FUZZ_MAX)
        return 0;
    uint8_t h0 = data[0], h1 = data[1];
    unsigned round = (h0 & 3) + 1, rounds = (h0 & 0x80) != 0 ? 2 : 1;
    call_count = round * rounds;
    if (size < 2 + call_count)
        return 0;
    for (unsigned j = 0; j < call_count; j++)
        shape(j, data[2 + j]);

    /* The server's part, handed over. */
    pthread_mutex_lock(&lock);
    script_length = size - 2 - call_count;
    memcpy(script, data + 2 + call_count, script_length);
    hostile.config = (h0 & 0x20) != 0 ? &quic_early : &quic_late;
    hostile.control = (h0 >> 2) & 3;
    hostile.first = round;
    h_socket();                                             /* (the last input's dials may still run) */
    hostile.count = 0;
    hostile.room = FUZZ_CONNECTIONS;
    over = served = 0;
    pending = 1;
    pthread_cond_signal(&ready);
    pthread_mutex_unlock(&lock);

    /* The client's part. */
    httpasm_upstream_member member;
    memset(&member, 0, sizeof member);
    member.address.family = AF_INET;
    member.address.port = hostile.port;
    memcpy(member.address.address, &(uint32_t){ htonl(INADDR_LOOPBACK) }, 4);
    member.flags = HTTPASM_UPSTREAM_MEMBER_H3;
    httpasm_upstream_options options;
    memset(&options, 0, sizeof options);
    options.members = &member;
    options.member_count = 1;
    options.quic = &quic_client;
    options.tls_options = &tls_client;
    options.flags = HTTPASM_UPSTREAM_FAIL_FAST | HTTPASM_UPSTREAM_EARLY_DATA
        | ((h0 & 0x10) != 0 ? HTTPASM_UPSTREAM_MULTIPLE_HTTP3_CONNECTIONS : 0) | ((h0 & 0x40) != 0 ? HTTPASM_UPSTREAM_NO_RESUMPTION : 0);
    options.connect_timeout_ms = 500;
    options.response_timeout_ms = 300;
    options.expect_timeout_ms = 30;
    options.try_duration_ms = 50;
    options.max_connections = 2;
    options.keepalive_ms = (h1 & 1) != 0 ? 10 : 0;
    options.lifetime_ms = (h1 & 2) != 0 ? 1 : 0;
    options.max_response = (h1 & 4) != 0 ? 1000 : 0;
    options.ping_delay_ms = (h1 & 8) != 0 ? 20 : 0;
    options.ping_timeout_ms = 50;
    int error = 0;
    httpasm_upstream *upstream = httpasm_upstream_create(&options, &error);
    FUZZ_CHECK(upstream != NULL, "the upstream was refused: %d", error);
    for (unsigned from = 0; from < call_count; from += round) {
        if (from > 0 && (h1 & 1) != 0)
            usleep(30 * 1000);
        int gives_up = 0;
        for (unsigned j = from; j < from + round; j++) {
            post(upstream, &calls[j]);
            gives_up |= calls[j].gives_up && calls[j].posted;
        }
        if (gives_up) {
            usleep(2 * 1000);
            for (unsigned j = from; j < from + round; j++)
                if (calls[j].posted && calls[j].gives_up && (calls[j].kind == WHOLE || calls[j].kind == UPLOAD))
                    FUZZ_CHECK(httpasm_upstream_cancel(engine, &calls[j]) == 0, "request %s: its cancel was refused", calls[j].path);
        }
        for (unsigned j = from; j < from + round; j++)
            attend(&calls[j]);
    }
    httpasm_upstream_destroy(upstream);

    /* The server done with it: its records are final. */
    pthread_mutex_lock(&lock);
    over = 1;
    while (!served)
        pthread_cond_wait(&done, &lock);
    pthread_mutex_unlock(&lock);

    judge_requests();
    for (unsigned j = 0; j < call_count; j++) {
        struct call *c = &calls[j];
        if (c->posted) {
            FUZZ_CHECK(documented(c), "request %s ended with %d", c->path, c->error);
            if (c->error == 0 && !c->drained)
                judge_answer(j);
        }
        free(c->copy);
        c->copy = NULL;
    }
    return 0;
}
