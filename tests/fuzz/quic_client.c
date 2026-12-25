/*
 * quic_client.c - (M4 step 9d) fuzzes the HTTP/3 client (client_quic.asm: httpasm_client_connect_quic, _send,
 * _send_many, _session) end to end against a hostile server: a server thread in this process - the library's own QUIC
 * connection in the server's role (httpasm_quic_accept) on a UDP socket on loopback - completes the handshake with the
 * real client, then does what the input says: well-formed answers, any octets on any request stream, unidirectional
 * streams of its own of any type with any octets (a control stream's SETTINGS and GOAWAY, QPACK's instructions, push
 * streams the client never allowed, reserved types), resets, stops, pauses, a close. The parser fuzzers prove the codecs
 * alone (h3_frame, qpack, quic_conn); this one proves what a server reaches through the client's socket. A client that
 * hangs, crashes, leaks, answers outside its documented set, sends what it was not asked to, or accepts a response that
 * is not one is a client a server can attack.
 *
 * The input: its first octet -
 *   bits 0-2  the first call's requests, 1 to 8: one is httpasm_client_send's (with a 100-octet body when its method is
 *             POST, PUT or PATCH), more are httpasm_client_send_many's (no bodies: its signature has none);
 *   bit 3     the methods: GET for every request, or each request's own from METHODS (its shape octet's bits 0-2, below;
 *             the request's index without shapes);
 *   bits 4-5  the server's control stream at the handshake's end (CONTROL_*): an empty SETTINGS; none (the script may
 *             open one); SETTINGS_MAX_FIELD_SECTION_SIZE 200 and a reserved setting; QPACK's table 4,096 with 16 blocked
 *             streams and a 64 KiB field section limit;
 *   bit 6     a second call after the first - a GET of /s - on the same connection, which the server answers well;
 *   bit 7     the connect offers the session the last connection saved (resumption, with 0-RTT where its ticket allows:
 *             the first call's safe requests then go before the server's handshake is read).
 * Its second octet - bit 0: the server accepts early data (its configuration's max_early_data; else it refuses the 0-RTT
 * while the resumption stands, and the client sends every request over in 1-RTT - and, after a full handshake, sends
 * eight tickets rather than two); bits 1-2: httpasm_client_limit's
 * max_response (none, 64, 1,000, 100,000 octets); bit 3: total_ms 300 rather than 1,000; bit 4: one shape octet per
 * request follows (bits 0-2 the method; bit 3 a :scheme of "https" given, bit 4 an empty one given - the client's
 * default then; bit 5 an :authority of "fuzz:443" given, bit 6 an empty one given; bit 7 the field X-Fuzz: 1 - a name
 * the client lower-cases - and Expect: 100-continue).
 * The rest is the server's script, [operation][argument] pairs run once the handshake completed (h3_hostile.h's h_script, its
 * operations 0 to 12, within SCRIPT_MS); then the server answers well every request past the first call's, and closes the connection once the
 * client closed or fell quiet (QUIET_MS: it waits for nothing the server will send).
 *
 * For every input it requires:
 *   - every call returns (libFuzzer's -timeout catches a hang) - the connect with a client or a documented error, each
 *     request's answer 0, -(HTTPASM_ERROR_RULE + a rule) or a documented -errno, send_many's own answer the first
 *     failure's;
 *   - an answer 0 agrees with what the server wrote on that request's stream: the octets, read by the library's own
 *     HTTP/3 reader, QPACK decoder and response rules in RFC 9114's order (oracle(): interim heads dropped, the final
 *     head, DATA within its content-length - none for HEAD, 204, 304 -, trailers, nothing after them), give the same
 *     status, body and trailer count - and the server sent the stream's FIN;
 *   - every request the server saw is one the harness asked for, once (method, :path, :scheme, :authority as asked or
 *     the client's defaults), valid by HTTP/3's request rules (httpasm_h3_request), and - when it came whole - its body,
 *     content-length, X-Fuzz and Expect as asked; the client opens one unidirectional stream at most, its control
 *     stream, which the library's reader takes (SETTINGS first);
 *   - (LeakSanitizer, per input) nothing the client allocated outlives httpasm_client_close.
 *
 * Nondeterministic as quic_server.c is (a thread, loopback timing, the session one input leaves to the next): the corpus
 * steers, the invariants judge.
 */
#define FUZZ_CONNECTIONS 1          /* the blocking client has one, and never makes another */
#include "h3_hostile.h"

#include <pthread.h>

enum { BODY = 100 };                /* a body's octets: httpasm_client_send's POST, PUT and PATCH */

/* The methods a request may have (a shape's bits 0-2, or the request's index). */
static const char *const METHODS[8] = { "GET", "HEAD", "POST", "OPTIONS", "PUT", "DELETE", "TRACE", "PATCH" };

/* The hand-over between an input (the main thread) and the server thread. script is the harness's own copy of the
 * input's script: libFuzzer frees an input when its call returns, and the server reads the script until it served. */
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t ready = PTHREAD_COND_INITIALIZER, done = PTHREAD_COND_INITIALIZER;
static int pending, served;
static uint8_t script[FUZZ_MAX];
static size_t script_length;
static int s_control, s_early;                              /* this input's control stream mode, early data allowed */
static unsigned s_first;                                    /* the first call's requests: the script's targets */

/* The client's side: a request as given and answered; asked (h3_hostile.h), what the server must see of it. */
struct hreq {
    httpasm_request request;
    httpasm_field fields[1];
    char path[8];
    int extra;                                              /* X-Fuzz and Expect asked */
    int result;
    unsigned status;
    uint8_t *copy;                                          /* the body as answered (malloc'd), or NULL */
    size_t copy_length;
    uint32_t trailers;
};
static struct hreq hreqs[REQUESTS_MAX];
static struct expected asked[REQUESTS_MAX];
static unsigned hcount;
static int answered_any;                                    /* (9d part 2) this input answered a request (record(): 0) */
static uint8_t body_octets[BODY];
static uint8_t session[1 << 16];
static size_t session_length;

/* serve: one input's connection, on the server thread: the client's first datagram accepted (anything else - an
 * earlier input's late datagrams - dropped), the handshake, the script, then the end: every request past the first
 * call's answered well (the second call's), until the client closes, falls quiet or INPUT_MS passes; then our close and
 * the wipe. */
static void serve(void)
{
    uint64_t end = qp_now() + INPUT_MS * 1000u;
    hostile.config = s_early ? &quic_early : &quic_late;
    hostile.control = s_control;
    hostile.first = s_first;
    hostile.count = 0;
    hostile.room = 1;
    while (hostile.count == 0) {
        if (qp_now() >= end)
            return;
        h_step(20);
    }
    struct hostile *s = &hostile.connections[0];
    while (!s->connected && !s->closed && qp_now() < end)
        h_step(10);
    if (s->connected && !s->closed)
        (void)h_script(s, script, script_length, 13, qp_now() + SCRIPT_MS * 1000u);
    while (!s->closed && qp_now() < end) {
        for (unsigned k = s_first; k < REQUESTS_MAX; k++)
            if (s->requests[k].open && !s->requests[k].answered) {
                s->requests[k].answered = 1;
                h_answer(s, k, 0);
            }
        h_step(10);
        if (qp_now() - s->last > QUIET_MS * 1000u)
            break;
    }
    h_end(s);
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

/* ---- The checks. */

/* check_request: request stream k as the server saw it (h_check_request), seen once - this client sends nothing again -, its X-Fuzz and
 * Expect as asked. */
static void check_request(unsigned k)
{
    int64_t count = h_check_request(&hostile.connections[0], k, asked, hcount);
    if (count < 0)
        return;
    int j = hostile.connections[0].requests[k].harness;
    FUZZ_CHECK(asked[j].seen == 1, "request %s was sent twice (stream %u the second)", asked[j].path, k);
    int extra = hreqs[j].extra;
    FUZZ_CHECK(h_field_is(count, "x-fuzz", "1") == extra && h_field_is(count, "expect", "100-continue") == extra,
               "request %s: X-Fuzz and Expect %s asked", asked[j].path, extra ? "were" : "were not");
}

/* coded: whether an error is one by which a code ended a request or a connection: the server's, any number at all, or the client's own, and
 * that is one of the RFCs' (9114 8.1, 9204 6). */
static int coded(int error)
{
    int whose = -error & ~HTTPASM_ERROR_CODE_OTHER, code = -error & HTTPASM_ERROR_CODE_OTHER;
    return whose == HTTPASM_ERROR_STREAM_RESET || whose == HTTPASM_ERROR_CONNECTION_ENDED
        || (whose == HTTPASM_ERROR_PROTOCOL && ((code >= 0x101 && code <= 0x10a) || (code >= 0x200 && code <= 0x202)));
}

/* documented: whether a request's answer is one httpasm.h names for it. */
static int documented(int answer)
{
    if (coded(answer))
        return 1;
    if (answer == 0 || answer == -EAGAIN || answer == -ECONNRESET || answer == -EPROTO || answer == -ETIMEDOUT
        || answer == -EMSGSIZE || answer == -ENOTCONN || answer == -ENOMEM)
        return 1;
    return answer < -HTTPASM_ERROR_RULE && answer > -(HTTPASM_ERROR_RULE + 0x1000);
}

/* record: request j's answer kept past the client's next call (whose buffers replace this one's): its result, status,
 * body (copied) and trailers. */
static void record(unsigned j, int answer, const httpasm_client_response *response)
{
    struct hreq *h = &hreqs[j];
    FUZZ_CHECK(documented(answer), "request %s answered %d", h->path, answer);
    h->result = answer;
    answered_any |= answer == 0;
    if (answer != 0)
        return;
    h->status = response->head.status;
    h->copy_length = response->body_length;
    h->trailers = response->trailer_count;
    FUZZ_CHECK(response->body != NULL || response->body_length == 0, "request %s: a body of %zu octets at NULL",
               h->path, response->body_length);
    h->copy = malloc(response->body_length > 0 ? response->body_length : 1);
    FUZZ_CHECK(h->copy != NULL, "no memory for a copy");
    if (response->body_length > 0)
        memcpy(h->copy, response->body, response->body_length);
}

/* shape: request j as the harness asks it (the input's header, this file's header), into hreqs[j], and what the server must see of it -
 * the client's defaults where it gives none: https, the connect's server name -, into asked[j]. */
static void shape(unsigned j, int methods, const uint8_t *shapes, size_t body)
{
    struct hreq *h = &hreqs[j];
    memset(h, 0, sizeof *h);
    uint8_t s = shapes != NULL ? shapes[j] : 0;
    snprintf(h->path, sizeof h->path, "/r%u", j);
    h->result = -ENOTCONN;                      /* until it is answered: a connect that fails leaves it so */
    const char *method = !methods ? "GET" : METHODS[(shapes != NULL ? s : j) & 7];
    const char *scheme = (s & 0x08) ? "https" : (s & 0x10) ? "" : NULL;
    const char *authority = (s & 0x20) ? "fuzz:443" : (s & 0x40) ? "" : NULL;
    h->extra = (s & 0x80) != 0;
    int bodied = strcmp(method, "POST") == 0 || strcmp(method, "PUT") == 0 || strcmp(method, "PATCH") == 0;
    asked[j] = (struct expected){ .path = h->path, .method = method, .scheme = "https",
                                  .authority = authority != NULL && authority[0] != '\0' ? authority : "fuzz",
                                  .body = bodied ? body : 0, .length = bodied ? (int64_t)body : -1 };
    httpasm_request *q = &h->request;
    q->method = (const uint8_t *)method;
    q->method_length = (uint32_t)strlen(method);
    q->target = (const uint8_t *)h->path;
    q->target_length = (uint32_t)strlen(h->path);
    if (scheme != NULL) {
        q->scheme = (const uint8_t *)scheme;
        q->scheme_length = (uint32_t)strlen(scheme);
    }
    if (authority != NULL) {
        q->authority = (const uint8_t *)authority;
        q->authority_length = (uint32_t)strlen(authority);
    }
    if (h->extra) {
        h->fields[0] = (httpasm_field){ 0 };
        h->fields[0].name = (const uint8_t *)"X-Fuzz";
        h->fields[0].name_length = 6;
        h->fields[0].value = (const uint8_t *)"1";
        h->fields[0].value_length = 1;
        q->fields = h->fields;
        q->field_count = 1;
        q->flags = HTTPASM_REQUEST_EXPECT_CONTINUE;
    }
}

/* LLVMFuzzerInitialize: the configurations, the server's socket and thread, once for the whole run. Aborts if one
 * cannot be made. */
int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc;
    (void)argv;
    h_setup(NULL);
    memset(body_octets, 'b', sizeof body_octets);
    pthread_t thread;
    FUZZ_CHECK(pthread_create(&thread, NULL, server_main, NULL) == 0, "the server thread did not start");
    return 0;
}

/* LLVMFuzzerTestOneInput: one input (this file's header): the server handed its script, the client's connect and
 * calls, the session kept for the next input, the close; then, once the server is done with it, the checks. */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 2 || size > FUZZ_MAX)
        return 0;
    uint8_t h0 = data[0], h1 = data[1];
    unsigned count = (h0 & 7) + 1;
    int shaped = (h1 & 0x10) != 0;
    size_t head = 2 + (shaped ? count : 0);
    if (size < head)
        return 0;
    const uint8_t *shapes = shaped ? data + 2 : NULL;

    /* The requests: the first call's, and the second call's GET of /s. */
    hcount = 0;
    answered_any = 0;
    for (unsigned j = 0; j < count; j++)
        shape(hcount++, (h0 & 8) != 0, shapes, count == 1 ? BODY : 0);
    int second = (h0 & 0x40) != 0;
    if (second) {
        shape(hcount, 0, NULL, 0);
        snprintf(hreqs[hcount].path, sizeof hreqs[hcount].path, "/s");
        hreqs[hcount].request.target_length = 2;
        hcount++;
    }

    /* The server's part, handed over. */
    pthread_mutex_lock(&lock);
    memcpy(script, data + head, size - head);
    script_length = size - head;
    s_control = (h0 >> 4) & 3;
    s_early = h1 & 1;
    s_first = count;
    served = 0;
    pending = 1;
    pthread_cond_signal(&ready);
    pthread_mutex_unlock(&lock);

    /* The client's part. */
    static const size_t limits[4] = { 0, 64, 1000, 100000 };
    httpasm_address address;
    memset(&address, 0, sizeof address);
    address.family = AF_INET;
    address.port = hostile.port;
    uint32_t loopback = htonl(INADDR_LOOPBACK);
    memcpy(address.address, &loopback, 4);
    int resume = (h0 & 0x80) != 0 && session_length > 0, error = 0;
    httpasm_client *client = httpasm_client_connect_quic(&address, 1500, &qp_tls_client_h3, "fuzz",
                                                         resume ? session : NULL, resume ? session_length : 0, &error);
    if (client == NULL) {
        FUZZ_CHECK(error == -ETIMEDOUT || error == -ECONNREFUSED || error == -ECONNRESET || error == -EPROTO
                   || error == -ENOMEM || coded(error) || (error <= -HTTPASM_ERROR_TLS_ALERT && error > -(HTTPASM_ERROR_TLS_ALERT + 0x200)),
                   "the connect failed with %d", error);
    } else {
        httpasm_client_limit(client, limits[(h1 >> 1) & 3], (h1 & 8) ? 300 : 1000);
        static httpasm_client_response responses[REQUESTS_MAX];
        memset(responses, 0, sizeof responses);
        if (count == 1) {
            struct hreq *h = &hreqs[0];
            int answer = httpasm_client_send(client, &h->request, asked[0].body > 0 ? body_octets : NULL, asked[0].body,
                                             &responses[0]);
            record(0, answer, &responses[0]);
        } else {
            static httpasm_request requests[REQUESTS_MAX];
            for (unsigned j = 0; j < count; j++)
                requests[j] = hreqs[j].request;
            int answer = httpasm_client_send_many(client, requests, count, responses);
            int first = 0;
            for (unsigned j = 0; j < count; j++) {
                record(j, responses[j].result, &responses[j]);
                if (first == 0)
                    first = responses[j].result;
            }
            FUZZ_CHECK(answer == first, "httpasm_client_send_many answered %d, its first failure %d", answer, first);
        }
        if (second) {
            struct hreq *h = &hreqs[count];
            int answer = httpasm_client_send(client, &h->request, NULL, 0, &responses[count]);
            record(count, answer, &responses[count]);
        }
        int64_t n = httpasm_client_session(client, session, sizeof session);
        if (n > 0)
            session_length = (size_t)n;
        httpasm_client_close(client);
    }

    /* The server done with it: its records are final. */
    pthread_mutex_lock(&lock);
    while (!served)
        pthread_cond_wait(&done, &lock);
    pthread_mutex_unlock(&lock);

    for (unsigned k = 0; k < REQUESTS_MAX && hostile.count > 0; k++)
        if (hostile.connections[0].requests[k].open)
            check_request(k);
    if (hostile.count > 0)
        h_check_client_streams(&hostile.connections[0], answered_any);
    for (unsigned j = 0; j < hcount; j++) {
        struct hreq *h = &hreqs[j];
        if (h->result != 0)
            continue;
        int k = -1;
        for (unsigned i = 0; i < REQUESTS_MAX; i++)
            if (hostile.count > 0 && hostile.connections[0].requests[i].harness == (int)j)
                k = (int)i;
        FUZZ_CHECK(k >= 0, "request %s answered 0, never seen by the server", h->path);
        struct sreq *r = &hostile.connections[0].requests[k];
        FUZZ_CHECK(r->t.fin, "request %s answered 0 without the server's FIN", h->path);
        struct verdict v = h_oracle(r->t.out, r->t.length, strcmp(asked[j].method, "HEAD") == 0);
        FUZZ_CHECK(v.valid, "request %s answered 0 (status %u, %zu octets): the server's %zu octets are no response",
                   h->path, h->status, h->copy_length, r->t.length);
        FUZZ_CHECK(v.status == h->status && v.body_length == h->copy_length && v.trailers == h->trailers
                       && (v.body_length == 0 || memcmp(oracle_body, h->copy, v.body_length) == 0),
                   "request %s: the client read status %u, %zu octets, %u trailers; the server wrote %u, %zu, %u",
                   h->path, h->status, h->copy_length, h->trailers, v.status, v.body_length, v.trailers);
    }
    for (unsigned j = 0; j < hcount; j++)
        free(hreqs[j].copy);
    return 0;
}
