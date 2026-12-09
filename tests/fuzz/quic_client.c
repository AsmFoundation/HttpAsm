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
 * The rest is the server's script, [operation][argument] pairs run once the handshake completed (script() below, within
 * SCRIPT_MS); then the server answers well every request past the first call's, and closes the connection once the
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
#include "fuzz.h"
#include "../native/quic_peer.h"

#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

enum {
    REQUESTS_MAX = 16,              /* request streams the server follows (stream 4 k is request stream k) */
    UNIS_MAX = 8,                   /* unidirectional streams the server opens (the client allows eight) */
    CLIENT_UNIS_MAX = 4,            /* the client's unidirectional streams the server records */
    TRANSCRIPT = FUZZ_MAX + 1024,   /* one stream's octets the server wrote: the input's at most, and an answer */
    REQUEST_ROOM = 8192,            /* a request's octets as they came: its head and a 100-octet body */
    EVENTS = 64,                    /* the server's events per call */
    SCRIPT_MS = 400,                /* the script's time at most */
    WAIT_MS = 40,                   /* an operation's wait for its request's stream to open */
    QUIET_MS = 60,                  /* after the script: the client's silence that ends the connection */
    INPUT_MS = 4000,                /* one input's connection at most (the server's side) */
    BODY = 100,                     /* a body's octets: httpasm_client_send's POST, PUT and PATCH */
    FIELDS_MAX = 4096,              /* the oracle's records: more than the client's, so it refuses nothing the client
                                       takes for want of room */
    SPACE = 1 << 20,                /* the oracle's string room, as large for the same reason */
};

/* The control stream the server opens at the handshake's end (the first octet's bits 4-5). */
enum { CONTROL_EMPTY = 0, CONTROL_NONE = 1, CONTROL_SMALL = 2, CONTROL_QPACK = 3 };

/* The methods a request may have (a shape's bits 0-2, or the request's index). */
static const char *const METHODS[8] = { "GET", "HEAD", "POST", "OPTIONS", "PUT", "DELETE", "TRACE", "PATCH" };

/* The application error codes the script's resets, stops and close use (H3_NO_ERROR, the request ones, the general
 * ones, and 0 - no HTTP/3 code at all). */
static const uint64_t CODES[8] = { HTTPASM_H3_NO_ERROR, HTTPASM_H3_GENERAL_PROTOCOL_ERROR, HTTPASM_H3_INTERNAL_ERROR,
                                   HTTPASM_H3_REQUEST_REJECTED, HTTPASM_H3_REQUEST_CANCELLED,
                                   HTTPASM_H3_REQUEST_INCOMPLETE, HTTPASM_H3_MESSAGE_ERROR, 0 };

/* The unidirectional stream types the script opens (operation 5): control, push, QPACK's encoder and decoder, a
 * reserved one (0x1f x 1 + 0x21) and an unknown one. */
static const uint64_t UNI_TYPES[6] = { 0x00, 0x01, 0x02, 0x03, 0x40, 0x54 };

/* The well-formed answers (operation 7's argument mod 4, and the end's answers: the first), each HEADERS - QPACK's
 * static table by hand: the prefix 00 00 (no dynamic table), an indexed line 0xC0 | index (:status 200 is static index
 * 25, 103 is 24, 204 is 64: 0xFF 0x01), a literal with a static name reference 0x50 | index and its value (content-length
 * is index 4, etag 7) - then DATA, then the FIN the caller adds:
 *   0  200 with content-length 2 and "ok";
 *   1  103 (interim, dropped by the client), then 0's answer;
 *   2  204, no body;
 *   3  200 without content-length, "ok", and a trailer section (etag: x). */
static const uint8_t ANSWER_OK[] = { 0x01, 0x06, 0x00, 0x00, 0xD9, 0x54, 0x01, '2', 0x00, 0x02, 'o', 'k' };
static const uint8_t ANSWER_INTERIM[] = { 0x01, 0x03, 0x00, 0x00, 0xD8,
                                          0x01, 0x06, 0x00, 0x00, 0xD9, 0x54, 0x01, '2', 0x00, 0x02, 'o', 'k' };
static const uint8_t ANSWER_204[] = { 0x01, 0x04, 0x00, 0x00, 0xFF, 0x01 };
static const uint8_t ANSWER_TRAILERS[] = { 0x01, 0x03, 0x00, 0x00, 0xD9, 0x00, 0x02, 'o', 'k',
                                           0x01, 0x05, 0x00, 0x00, 0x57, 0x01, 'x' };

/* What the server wrote on one stream: its octets in order (each write's octets stay here, unmoved, until the input
 * ends: the core reads them until they are acknowledged), and whether its FIN went. */
struct transcript {
    uint8_t out[TRANSCRIPT];
    size_t length;
    int fin;
};

/* One request stream of the client's (stream 4 k), as the server saw it. */
struct sreq {
    struct transcript t;            /* what the server wrote on it */
    uint8_t in[REQUEST_ROOM];       /* the client's octets as they came (past the room: dropped, overflow set) */
    size_t in_length;
    int open;                       /* its first octets came */
    int whole;                      /* its FIN came */
    int overflow;                   /* more came than the room holds */
    int peer_reset;                 /* the client reset its side (RESET_STREAM) */
    int answered;                   /* the end's well-formed answer went */
    int awaited;                    /* a wait for it ran out: later operations on it skip at once */
    int harness;                    /* the harness's request its :path named (-1: none yet, or no such request) */
};

/* One unidirectional stream of the server's. */
struct suni {
    struct transcript t;
    int64_t id;
};

/* One unidirectional stream of the client's, as the server saw it. */
struct cuni {
    uint8_t in[4096];
    size_t in_length;
    int open, overflow;
};

/* The server's side, the server thread's alone while an input runs (the main thread reads it after `served`). */
static int sfd = -1;
static uint16_t sport;
static struct sockaddr_in peer;                             /* this input's client */
static httpasm_quic_connection *sc;
static uint8_t *smemory;
static size_t smemory_size;
static httpasm_quic_path spath;
static int sclosed, sconnected;
static uint64_t slast;                                      /* the last datagram from the client (us) */
static uint8_t sbuffer[65536];
static httpasm_quic_event sevents[EVENTS];
static struct sreq sreqs[REQUESTS_MAX];
static struct suni sunis[UNIS_MAX];
static int suni_count, suni_current;                        /* opened, and the one operations 6, 10, 11 use (-1: none) */
static struct cuni cunis[CLIENT_UNIS_MAX];

/* The configurations, made once: the server's TLS and QUIC, with ticket keys shared and early data allowed (_early) or
 * not (_late) - the same tickets open under both, so the second refuses a 0-RTT whose resumption stands. */
static httpasm_tls13_ticket_keys ticket_keys;
static uint8_t replay_memory[64 + 8 * 1024];
static httpasm_tls13_server_config tls_early, tls_late;
static uint8_t certificate_early[400], certificate_late[400];
static httpasm_quic_config quic_early, quic_late;
static const uint8_t ALPN_H3[] = { 2, 'h', '3' };

/* The hand-over between an input (the main thread) and the server thread. script is the harness's own copy of the
 * input's script: libFuzzer frees an input when its call returns, and the server reads the script until it served. */
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t ready = PTHREAD_COND_INITIALIZER, done = PTHREAD_COND_INITIALIZER;
static int pending, served;
static uint8_t script[FUZZ_MAX];
static size_t script_length;
static int s_control, s_early;                              /* this input's control stream mode, early data allowed */
static unsigned s_first;                                    /* the first call's requests: the script's targets */

/* The client's side. */
struct hreq {
    httpasm_request request;
    httpasm_field fields[1];
    char path[8];
    const char *method;
    const char *scheme;                                     /* as given (NULL: none) */
    const char *authority;
    int extra;                                              /* X-Fuzz and Expect asked */
    size_t body;                                            /* the body's octets sent */
    int result;
    unsigned status;
    uint8_t *copy;                                          /* the body as answered (malloc'd), or NULL */
    size_t copy_length;
    uint32_t trailers;
    int seen;                                               /* the server saw it this many times */
};
static struct hreq hreqs[REQUESTS_MAX];
static unsigned hcount;
static int answered_any;                                    /* (9d part 2) this input answered a request (record(): 0) */
static uint8_t body_octets[BODY];
static uint8_t session[1 << 16];
static size_t session_length;

/* quic_peer.h's routines this fuzzer has no use for: named once so -Werror's unused-function check passes (every
 * other includer calls them). */
__attribute__((unused)) static const void *const unused_peer[] = { (const void *)qp_get, (const void *)qp_server_config };

/* ---- The server's connection. */

/* s_flush: every burst the connection has due now, each datagram sent to the client (a send the kernel refuses is
 * lost, as on a network). */
static void s_flush(void)
{
    static uint8_t out[65536];
    httpasm_quic_burst burst;
    for (int calls = 0; calls < 64; calls++) {
        int64_t n = httpasm_quic_send(sc, out, sizeof out, qp_now(), &burst);
        if (n <= 0)
            return;
        for (uint64_t at = 0; at < (uint64_t)n; at += burst.size) {
            size_t size = (uint64_t)n - at < burst.size ? (size_t)((uint64_t)n - at) : (size_t)burst.size;
            (void)sendto(sfd, out + at, size, 0, (const struct sockaddr *)&peer, sizeof peer);
        }
    }
}

/* s_write: n octets (and the FIN when fin) on stream id, appended to its transcript first - so the core reads them
 * where the oracle will - and counted only when the core took them. Returns 0, or -1 (no room, or the core refused:
 * the stream ended or was reset, every segment in use, the connection closing). */
static int s_write(struct transcript *t, int64_t id, const uint8_t *data, size_t n, int fin)
{
    if (sclosed || id < 0 || t->fin || t->length + n > TRANSCRIPT || (n == 0 && !fin))
        return -1;
    if (n > 0)
        memcpy(t->out + t->length, data, n);
    if (httpasm_quic_stream_write(sc, (uint64_t)id, t->out + t->length, n, fin) != 0)
        return -1;
    t->length += n;
    t->fin |= fin != 0;
    return 0;
}

/* s_open_uni: a unidirectional stream of the server's with its type written, the current one from now on. Returns its
 * index in sunis, or -1 (the client's limit, or all eight used). */
static int s_open_uni(uint64_t type)
{
    if (suni_count == UNIS_MAX || sclosed)
        return -1;
    int64_t id = httpasm_quic_stream_open(sc, 1);
    if (id < 0)
        return -1;
    struct suni *u = &sunis[suni_count];
    u->id = id;
    u->t.length = 0;
    u->t.fin = 0;
    uint8_t octets[8];
    size_t n = qp_varint(octets, type);
    if (s_write(&u->t, id, octets, n, 0) != 0)
        return -1;
    suni_current = suni_count;
    return suni_count++;
}

/* s_open_control: the control stream at the handshake's end, as the input's mode asks (CONTROL_*): its type and a
 * SETTINGS frame - or none at all. */
static void s_open_control(void)
{
    if (s_control == CONTROL_NONE)
        return;
    int u = s_open_uni(0x00);
    if (u < 0)
        return;
    httpasm_h3_setting settings[3];
    uint32_t count = 0;
    if (s_control == CONTROL_SMALL) {
        settings[count++] = (httpasm_h3_setting){ 0x06, 200 };
        settings[count++] = (httpasm_h3_setting){ 0x21, 1 };
    } else if (s_control == CONTROL_QPACK) {
        settings[count++] = (httpasm_h3_setting){ 0x01, 4096 };
        settings[count++] = (httpasm_h3_setting){ 0x07, 16 };
        settings[count++] = (httpasm_h3_setting){ 0x06, 65536 };
    }
    uint8_t frame[64];
    size_t n = httpasm_h3_write_settings(frame, sizeof frame, settings, count);
    FUZZ_CHECK(n > 0, "the server's SETTINGS could not be written");
    (void)s_write(&sunis[u].t, sunis[u].id, frame, n, 0);
}

/* s_stream: a STREAM event's octets: a request stream's appended to its record (its FIN noted), a unidirectional
 * stream's of the client to its own - every octet consumed, so the client's credit never runs out. */
static void s_stream(const httpasm_quic_event *e)
{
    uint64_t id = e->a;
    if ((id & 3) == 0 && (id >> 2) < REQUESTS_MAX) {
        struct sreq *r = &sreqs[id >> 2];
        r->open = 1;
        if (e->length > REQUEST_ROOM - r->in_length) {
            r->overflow = 1;
        } else if (e->length > 0) {
            memcpy(r->in + r->in_length, e->data, e->length);
            r->in_length += e->length;
        }
        if (e->flags & HTTPASM_QUIC_EF_FIN)
            r->whole = 1;
    } else if ((id & 3) == 2 && (id >> 2) < CLIENT_UNIS_MAX) {
        struct cuni *u = &cunis[id >> 2];
        u->open = 1;
        if (e->length > sizeof u->in - u->in_length)
            u->overflow = 1;
        else if (e->length > 0) {
            memcpy(u->in + u->in_length, e->data, e->length);
            u->in_length += e->length;
        }
    }
    if (e->length > 0)
        (void)httpasm_quic_stream_consumed(sc, id, e->length);
}

/* s_events: what one receive or expire reported. */
static void s_events(int64_t count)
{
    for (int64_t i = 0; i < count; i++) {
        const httpasm_quic_event *e = &sevents[i];
        if (e->kind == HTTPASM_QUIC_EVENT_CONNECTED && !sconnected) {
            sconnected = 1;
            s_open_control();
        } else if (e->kind == HTTPASM_QUIC_EVENT_CLOSED) {
            sclosed = 1;
        } else if (e->kind == HTTPASM_QUIC_EVENT_STREAM) {
            s_stream(e);
        } else if (e->kind == HTTPASM_QUIC_EVENT_STREAM_RESET && (e->a & 3) == 0 && (e->a >> 2) < REQUESTS_MAX) {
            sreqs[e->a >> 2].open = 1;
            sreqs[e->a >> 2].peer_reset = 1;
        }
    }
}

/* s_step: the connection run for up to wait_ms: what is due sent, the client's datagrams taken (a datagram from any
 * other address - an earlier input's client - dropped), the timers run, what they made due sent. */
static void s_step(int wait_ms)
{
    s_flush();
    uint64_t now = qp_now(), deadline = httpasm_quic_deadline(sc);
    int ms = wait_ms;
    if (deadline <= now)
        ms = 0;
    else if (deadline != UINT64_MAX && (deadline - now + 999) / 1000 < (uint64_t)ms)
        ms = (int)((deadline - now + 999) / 1000);
    struct pollfd p = { .fd = sfd, .events = POLLIN };
    if (poll(&p, 1, ms) > 0) {
        for (int i = 0; i < 64 && !sclosed; i++) {
            struct sockaddr_in from;
            socklen_t from_length = sizeof from;
            ssize_t n = recvfrom(sfd, sbuffer, sizeof sbuffer, 0, (struct sockaddr *)&from, &from_length);
            if (n <= 0)
                break;
            if (from.sin_port != peer.sin_port || from.sin_addr.s_addr != peer.sin_addr.s_addr)
                continue;
            slast = qp_now();
            int64_t count = httpasm_quic_receive(sc, sbuffer, (size_t)n, &spath, 0, slast, sevents, EVENTS);
            if (count < 0)
                sclosed = 1;
            else
                s_events(count);
        }
    }
    if (!sclosed && qp_now() >= httpasm_quic_deadline(sc)) {
        int64_t count = httpasm_quic_expire(sc, qp_now(), sevents, EVENTS);
        if (count < 0)
            sclosed = 1;
        else
            s_events(count);
    }
    if (!sclosed)
        s_flush();
}

/* s_await: request stream k open (the client's first octets of it came), waiting up to WAIT_MS for it - once: a wait
 * that ran out marks it, so a script of many operations on a request the client never opened (refused unsent) costs one
 * wait, not one each. Returns 1 when it is open. */
static int s_await(unsigned k)
{
    struct sreq *r = &sreqs[k];
    uint64_t end = qp_now() + WAIT_MS * 1000u;
    while (!r->open && !r->awaited && !sclosed && qp_now() < end)
        s_step(5);
    if (!r->open)
        r->awaited = 1;
    return r->open && !sclosed;
}

/* s_answer: one of the well-formed answers (see ANSWER_*) on request stream k, with its FIN. */
static void s_answer(unsigned k, unsigned variant)
{
    static const uint8_t *const answers[4] = { ANSWER_OK, ANSWER_INTERIM, ANSWER_204, ANSWER_TRAILERS };
    static const size_t lengths[4] = { sizeof ANSWER_OK, sizeof ANSWER_INTERIM, sizeof ANSWER_204,
                                       sizeof ANSWER_TRAILERS };
    (void)s_write(&sreqs[k].t, (int64_t)k * 4, answers[variant & 3], lengths[variant & 3], 1);
}

/* s_script: the input's operations, [operation][argument] each, in order, until they end, SCRIPT_MS passes or the
 * connection closes (the operation is the octet mod 13; "the target" is a request of the first call, request stream
 * target, 0 at first):
 *   0  the next `argument` octets of the input on the target (no FIN)          7  a well-formed answer on the target
 *   1  the target's FIN                                                           (ANSWER_*: argument mod 4)
 *   2  the target becomes request argument mod (the first call's requests)     8  a pause of argument mod 64 ms
 *   3  the target's sending side reset (CODES[argument mod 8])                 9  the connection closed (an application
 *   4  the target's receiving side stopped (STOP_SENDING, CODES[...])             error, CODES[argument mod 8]): the end
 *   5  a unidirectional stream opened, its type UNI_TYPES[argument mod 6] -   10  GOAWAY 4 x (argument mod 9) on the
 *      the current one                                                            current unidirectional stream
 *   6  the next `argument` octets of the input on the current unidirectional  11  the current unidirectional stream's
 *      stream (the control stream's octets past its SETTINGS: frames)              end: its FIN (argument even) or a reset
 *  12  the next 64 x argument octets of the input on the target (bulk: a long body or section)
 * An operation on a request the client has not opened waits for it a little (s_await); one that cannot be done (no
 * stream, no room, a stream ended) is skipped. Between operations the connection runs (what is due goes out). */
static void s_script(const uint8_t *in, size_t n)
{
    uint64_t end = qp_now() + SCRIPT_MS * 1000u;
    unsigned target = 0;
    size_t at = 0;
    while (at + 2 <= n && !sclosed && qp_now() < end) {
        unsigned op = in[at] % 13, arg = in[at + 1];
        at += 2;
        size_t take = op == 12 ? (size_t)arg * 64 : arg;
        if (take > n - at)
            take = n - at;
        switch (op) {
        case 0:
        case 12:
            if (take > 0 && s_await(target))
                (void)s_write(&sreqs[target].t, (int64_t)target * 4, in + at, take, 0);
            at += take;
            break;
        case 1:
            if (s_await(target))
                (void)s_write(&sreqs[target].t, (int64_t)target * 4, NULL, 0, 1);
            break;
        case 2:
            target = arg % s_first;
            break;
        case 3:
            if (s_await(target))
                (void)httpasm_quic_stream_reset(sc, (uint64_t)target * 4, CODES[arg % 8]);
            break;
        case 4:
            if (s_await(target))
                (void)httpasm_quic_stream_stop(sc, (uint64_t)target * 4, CODES[arg % 8]);
            break;
        case 5:
            (void)s_open_uni(UNI_TYPES[arg % 6]);
            break;
        case 6:
            if (take > 0 && suni_current >= 0)
                (void)s_write(&sunis[suni_current].t, sunis[suni_current].id, in + at, take, 0);
            at += take;
            break;
        case 7:
            if (s_await(target))
                s_answer(target, arg);
            break;
        case 8:
            for (uint64_t pause = qp_now() + (arg % 64) * 1000u; !sclosed && qp_now() < pause;)
                s_step(5);
            break;
        case 9:
            (void)httpasm_quic_close(sc, CODES[arg % 8], 1, NULL, 0);
            return;
        case 10:
            if (suni_current >= 0) {
                uint8_t frame[16];
                size_t m = httpasm_h3_write_value(frame, sizeof frame, 0x07, 4u * (arg % 9));
                (void)s_write(&sunis[suni_current].t, sunis[suni_current].id, frame, m, 0);
            }
            break;
        case 11:
            if (suni_current >= 0) {
                if (arg % 2 == 0)
                    (void)s_write(&sunis[suni_current].t, sunis[suni_current].id, NULL, 0, 1);
                else
                    (void)httpasm_quic_stream_reset(sc, (uint64_t)sunis[suni_current].id, CODES[arg % 8]);
            }
            break;
        }
        s_step(0);
    }
}

/* serve: one input's connection, on the server thread: the client's first datagram accepted (anything else - an
 * earlier input's late datagrams - dropped), the handshake, the script, then the end: every request past the first
 * call's answered well (the second call's), until the client closes, falls quiet or INPUT_MS passes; then our close and
 * the wipe. */
static void serve(void)
{
    const httpasm_quic_config *config = s_early ? &quic_early : &quic_late;
    uint64_t start = qp_now(), end = start + INPUT_MS * 1000u;
    memset(sreqs, 0, sizeof sreqs);
    memset(cunis, 0, sizeof cunis);
    for (int k = 0; k < REQUESTS_MAX; k++)
        sreqs[k].harness = -1;
    suni_count = 0;
    suni_current = -1;
    sclosed = sconnected = 0;
    for (;;) {
        if (qp_now() >= end)
            return;
        struct pollfd p = { .fd = sfd, .events = POLLIN };
        if (poll(&p, 1, 20) <= 0)
            continue;
        struct sockaddr_in from;
        socklen_t from_length = sizeof from;
        ssize_t n = recvfrom(sfd, sbuffer, sizeof sbuffer, 0, (struct sockaddr *)&from, &from_length);
        if (n <= 0)
            continue;
        memset(&spath, 0, sizeof spath);
        spath.local.family = spath.remote.family = AF_INET;
        spath.local.port = sport;
        spath.remote.port = ntohs(from.sin_port);
        memcpy(spath.local.address, &(uint32_t){ htonl(INADDR_LOOPBACK) }, 4);
        memcpy(spath.remote.address, &from.sin_addr.s_addr, 4);
        memset(sc, 0, sizeof *sc);
        int accepted = httpasm_quic_accept(sc, config, smemory, smemory_size, sbuffer, (size_t)n, &spath, 0, qp_now());
        if (accepted == -1)
            continue;                                       /* no first datagram: a late one of an earlier client */
        peer = from;
        slast = qp_now();
        if (accepted == -2) {
            s_flush();
            httpasm_quic_wipe(sc);
            return;
        }
        break;
    }
    while (!sconnected && !sclosed && qp_now() < end)
        s_step(10);
    if (sconnected && !sclosed)
        s_script(script, script_length);
    while (!sclosed && qp_now() < end) {
        for (unsigned k = s_first; k < REQUESTS_MAX; k++)
            if (sreqs[k].open && !sreqs[k].answered) {
                sreqs[k].answered = 1;
                s_answer(k, 0);
            }
        s_step(10);
        if (qp_now() - slast > QUIET_MS * 1000u)
            break;
    }
    if (!sclosed && httpasm_quic_close(sc, HTTPASM_H3_NO_ERROR, 1, NULL, 0) == 0)
        s_flush();
    httpasm_quic_wipe(sc);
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

/* A section decoded: its records and strings (the oracle's room, larger than the client's). */
static httpasm_field fields[FIELDS_MAX];
static uint8_t space[SPACE];
static uint8_t decoder_memory[4096] __attribute__((aligned(64)));

/* decode: a field section decoded against QPACK's static table alone (a decoder of capacity 0, as the client's and
 * the server's here are). Returns the records' count, or -1 when it does not decode whole. */
static int64_t decode(const uint8_t *section, size_t n)
{
    size_t size = httpasm_qpack_decoder_size(0, 0);
    FUZZ_CHECK(size <= sizeof decoder_memory && httpasm_qpack_decoder_init(decoder_memory, size, 0, 0) == 0,
               "a QPACK decoder of capacity 0 could not be made");
    httpasm_hpack_output out = { fields, space, sizeof space, 0, 0, FIELDS_MAX, 0 };
    int64_t r = httpasm_qpack_decode((httpasm_qpack_decoder *)decoder_memory, 0, section, n, &out);
    return r == 0 ? (int64_t)out.count : -1;
}

/* A response as the oracle reads a stream's octets. */
struct verdict {
    int valid;
    unsigned status;
    size_t body_length;
    uint32_t trailers;
};
static uint8_t oracle_body[TRANSCRIPT], oracle_section[TRANSCRIPT];

/* oracle: the server's octets of a request stream read as a client must read them (RFC 9114 4.1; the client's own
 * order, qc_request_data and qc_section_done): frames by the library's reader (a server's request stream); each
 * section decoded and held to HTTP/3's response rules (httpasm_h3_response), 1xx but 101 interim and dropped; DATA only
 * after the final head, none with content for HEAD, 204 and 304, within content-length; a trailer section by its rules,
 * nothing after it; the stream's end clean, after a final head, the content-length met. A PUSH_PROMISE (never allowed
 * by the client) or any error is no response. The body goes to oracle_body. */
static struct verdict oracle(const uint8_t *in, size_t n, int head_request)
{
    struct verdict v = { 0, 0, 0, 0 };
    uint64_t reader_memory[HTTPASM_H3_READER_SIZE / 8];
    httpasm_h3_reader *reader = (httpasm_h3_reader *)reader_memory;
    FUZZ_CHECK(httpasm_h3_reader_init(reader, HTTPASM_H3_READ_REQUEST | HTTPASM_H3_READ_FROM_SERVER) == 0,
               "the oracle's reader could not be made");
    enum { HEAD, BODY, TRAILERS } state = HEAD;
    int in_section = 0, no_body = 0, has_length = 0;
    uint64_t content_length = 0;
    size_t section_length = 0, at = 0;
    for (;;) {
        httpasm_h3_event e;
        int64_t used = httpasm_h3_read(reader, in + at, n - at, &e);
        if (used < 0)
            return v;
        at += (size_t)used;
        if (e.event == HTTPASM_H3_EVENT_NONE)
            break;
        if (e.event == HTTPASM_H3_EVENT_FRAME) {
            if (e.type == 0x00) {                          /* DATA */
                if (state != BODY)
                    return v;
                if (e.value > 0 && (no_body || (has_length && e.value > content_length - v.body_length)))
                    return v;
            } else if (e.type == 0x01) {                   /* HEADERS */
                if (state == TRAILERS)
                    return v;
                in_section = 1;
                section_length = 0;
            } else {
                return v;                                  /* PUSH_PROMISE */
            }
        } else if (e.event == HTTPASM_H3_EVENT_PAYLOAD) {
            uint8_t *to = in_section ? oracle_section + section_length : oracle_body + v.body_length;
            FUZZ_CHECK((in_section ? section_length : v.body_length) + e.size <= TRANSCRIPT, "the oracle's room");
            memcpy(to, e.data, e.size);
            if (in_section)
                section_length += e.size;
            else
                v.body_length += e.size;
        } else if (e.event == HTTPASM_H3_EVENT_END && in_section) {
            in_section = 0;
            int64_t count = decode(oracle_section, section_length);
            if (count < 0)
                return v;
            if (state == HEAD) {
                httpasm_response_head head;
                memset(&head, 0, sizeof head);
                if (httpasm_h3_response(fields, (uint32_t)count, &head) != 0 || head.status == 101)
                    return v;
                if (head.status < 200)
                    continue;                              /* interim: dropped */
                state = BODY;
                v.status = head.status;
                no_body = head_request || (head.flags & HTTPASM_RESPONSE_HEAD_NO_BODY) != 0;
                has_length = (head.flags & HTTPASM_RESPONSE_HEAD_CONTENT_LENGTH) != 0;
                content_length = head.content_length;
            } else {
                if (httpasm_h3_trailers(fields, (uint32_t)count) != 0)
                    return v;
                state = TRAILERS;
                v.trailers = (uint32_t)count;
            }
        }
    }
    if (httpasm_h3_reader_end(reader) != 0 || state == HEAD)
        return v;
    if (!no_body && has_length && v.body_length != content_length)
        return v;
    v.valid = 1;
    return v;
}

/* field_is: whether the decoded list holds name with value (exactly). */
static int field_is(int64_t count, const char *name, const char *value)
{
    for (int64_t i = 0; i < count; i++)
        if (fields[i].name_length == strlen(name) && memcmp(fields[i].name, name, fields[i].name_length) == 0)
            return fields[i].value_length == strlen(value) && memcmp(fields[i].value, value, fields[i].value_length) == 0;
    return 0;
}

/* field_has: whether the decoded list holds name at all. */
static int field_has(int64_t count, const char *name)
{
    for (int64_t i = 0; i < count; i++)
        if (fields[i].name_length == strlen(name) && memcmp(fields[i].name, name, fields[i].name_length) == 0)
            return 1;
    return 0;
}

/* check_request: request stream k as the server saw it, against what the harness asked: its HEADERS (when its first
 * frame came whole) a request of the harness's, seen once, valid, with the method, path, scheme and authority asked (or
 * the client's defaults: https, the connect's server name); when the stream came whole and unreset, its body, its
 * content-length (present for a body or for POST, PUT and PATCH), X-Fuzz and Expect as asked. Notes the harness's
 * request in sreqs[k].harness for the oracle. */
static void check_request(unsigned k)
{
    struct sreq *r = &sreqs[k];
    uint64_t reader_memory[HTTPASM_H3_READER_SIZE / 8];
    httpasm_h3_reader *reader = (httpasm_h3_reader *)reader_memory;
    FUZZ_CHECK(httpasm_h3_reader_init(reader, HTTPASM_H3_READ_REQUEST) == 0, "a request reader could not be made");
    size_t at = 0, section_length = 0, body = 0;
    int in_section = 0, heads = 0, data_frames_first = 0;
    int64_t count = -1;
    for (;;) {
        httpasm_h3_event e;
        int64_t used = httpasm_h3_read(reader, r->in + at, r->in_length - at, &e);
        FUZZ_CHECK(used >= 0, "request stream %u: the client sent what HTTP/3's reader refuses (%lld)", k, (long long)used);
        at += (size_t)used;
        if (e.event == HTTPASM_H3_EVENT_NONE)
            break;
        if (e.event == HTTPASM_H3_EVENT_FRAME) {
            FUZZ_CHECK(e.type == 0x00 || e.type == 0x01, "request stream %u: the client sent frame type %llu", k,
                       (unsigned long long)e.type);
            if (e.type == 0x01) {
                in_section = 1;
                section_length = 0;
                heads++;
            } else if (heads == 0) {
                data_frames_first = 1;
            }
        } else if (e.event == HTTPASM_H3_EVENT_PAYLOAD) {
            if (in_section) {
                memcpy(oracle_section + section_length, e.data, e.size);
                section_length += e.size;
            } else {
                body += e.size;
            }
        } else if (e.event == HTTPASM_H3_EVENT_END && in_section) {
            in_section = 0;
            if (heads == 1) {
                count = decode(oracle_section, section_length);
                FUZZ_CHECK(count >= 0, "request stream %u: the client's section does not decode", k);
            }
        }
    }
    FUZZ_CHECK(!data_frames_first, "request stream %u: DATA before the client's HEADERS", k);
    FUZZ_CHECK(heads <= 1, "request stream %u: the client sent %d HEADERS frames", k, heads);
    if (count < 0)
        return;                                            /* its head never came whole (cut off): nothing to judge */
    httpasm_request view;
    memset(&view, 0, sizeof view);
    FUZZ_CHECK(httpasm_h3_request(fields, (uint32_t)count, &view) == 0,
               "request stream %u: the client sent a request HTTP/3's rules refuse (%u)", k, (unsigned)view.error);
    /* Which of the harness's: its :path (fields keep the pseudo-fields first: read them from the list itself). */
    int which = -1;
    for (unsigned j = 0; j < hcount; j++)
        if (view.target_length == strlen(hreqs[j].path) && memcmp(view.target, hreqs[j].path, view.target_length) == 0)
            which = (int)j;
    FUZZ_CHECK(which >= 0, "request stream %u: a :path the harness never asked for (%.*s)", k, (int)view.target_length,
               (const char *)view.target);
    struct hreq *h = &hreqs[which];
    FUZZ_CHECK(++h->seen == 1, "request %s was sent twice (stream %u the second)", h->path, k);
    r->harness = which;
    const char *scheme = h->scheme != NULL && h->scheme[0] != '\0' ? h->scheme : "https";
    const char *authority = h->authority != NULL && h->authority[0] != '\0' ? h->authority : "fuzz";
    FUZZ_CHECK(view.method_length == strlen(h->method) && memcmp(view.method, h->method, view.method_length) == 0,
               "request %s: the method %.*s, not %s", h->path, (int)view.method_length, (const char *)view.method,
               h->method);
    FUZZ_CHECK(view.scheme_length == strlen(scheme) && memcmp(view.scheme, scheme, view.scheme_length) == 0,
               "request %s: the scheme %.*s, not %s", h->path, (int)view.scheme_length, (const char *)view.scheme, scheme);
    FUZZ_CHECK(view.authority_length == strlen(authority) && memcmp(view.authority, authority, view.authority_length) == 0,
               "request %s: the authority %.*s, not %s", h->path, (int)view.authority_length,
               (const char *)view.authority, authority);
    FUZZ_CHECK(field_is(count, "x-fuzz", "1") == h->extra && field_is(count, "expect", "100-continue") == h->extra,
               "request %s: X-Fuzz and Expect %s asked", h->path, h->extra ? "were" : "were not");
    int framed = h->body > 0 || strcmp(h->method, "POST") == 0 || strcmp(h->method, "PUT") == 0
                 || strcmp(h->method, "PATCH") == 0;
    char digits[24];
    snprintf(digits, sizeof digits, "%zu", h->body);
    FUZZ_CHECK(framed ? field_is(count, "content-length", digits) : !field_has(count, "content-length"),
               "request %s: content-length is not as its body (%zu octets) asks", h->path, h->body);
    if (r->whole && !r->peer_reset && !r->overflow) {
        FUZZ_CHECK(httpasm_h3_reader_end(reader) == 0, "request %s: its stream ended inside a frame", h->path);
        FUZZ_CHECK(body == h->body, "request %s: %zu octets of body came, not %zu", h->path, body, h->body);
    }
}

/* check_client_streams: the client's unidirectional streams - one at most, its control stream, read by the library's
 * reader without an error (SETTINGS first) - and (M4 step 9d part 2, mutation testing's J2) one at least once a request
 * was answered: the client opens and writes its control stream before any request, at the handshake's end or in 0-RTT
 * (RFC 9114 6.2.1: "Each side MUST initiate a single control stream at the beginning of the connection"), so a server
 * that answered one has it - after a refused 0-RTT too, which discards the 0-RTT one: the client opens it again in
 * 1-RTT (qc_rejected). A server that allows no unidirectional stream, or stops the control stream, fails the requests.
 *   answered  1 when some request of the input was answered (0). */
static void check_client_streams(int answered)
{
    int open = 0;
    for (int i = 0; i < CLIENT_UNIS_MAX; i++) {
        struct cuni *u = &cunis[i];
        if (!u->open)
            continue;
        open++;
        uint64_t reader_memory[HTTPASM_H3_READER_SIZE / 8];
        httpasm_h3_reader *reader = (httpasm_h3_reader *)reader_memory;
        FUZZ_CHECK(httpasm_h3_reader_init(reader, HTTPASM_H3_READ_UNI) == 0, "a reader could not be made");
        size_t at = 0;
        for (;;) {
            httpasm_h3_event e;
            int64_t used = httpasm_h3_read(reader, u->in + at, u->in_length - at, &e);
            FUZZ_CHECK(used >= 0, "the client's unidirectional stream %d: HTTP/3's reader refuses it (%lld)", i,
                       (long long)used);
            at += (size_t)used;
            if (e.event == HTTPASM_H3_EVENT_NONE)
                break;
            FUZZ_CHECK(e.event != HTTPASM_H3_EVENT_STREAM || e.type == 0x00,
                       "the client opened a unidirectional stream of type %llu", (unsigned long long)e.type);
        }
    }
    FUZZ_CHECK(open <= 1, "the client opened %d unidirectional streams", open);
    FUZZ_CHECK(open == 1 || !answered, "a request was answered, yet the client opened no control stream");
}

/* documented: whether a request's answer is one httpasm.h names for it. */
static int documented(int answer)
{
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
    answered_any |= answer == 0;                /* (shape's zeroing leaves a request never sent at 0 too: not this) */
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

/* shape: request j as the harness asks it (the input's header, this file's header), into hreqs[j]. */
static void shape(unsigned j, int methods, const uint8_t *shapes, size_t body)
{
    struct hreq *h = &hreqs[j];
    memset(h, 0, sizeof *h);
    uint8_t s = shapes != NULL ? shapes[j] : 0;
    snprintf(h->path, sizeof h->path, "/r%u", j);
    h->method = !methods ? "GET" : METHODS[(shapes != NULL ? s : j) & 7];
    h->scheme = (s & 0x08) ? "https" : (s & 0x10) ? "" : NULL;
    h->authority = (s & 0x20) ? "fuzz:443" : (s & 0x40) ? "" : NULL;
    h->extra = (s & 0x80) != 0;
    int bodied = strcmp(h->method, "POST") == 0 || strcmp(h->method, "PUT") == 0 || strcmp(h->method, "PATCH") == 0;
    h->body = bodied ? body : 0;
    httpasm_request *q = &h->request;
    q->method = (const uint8_t *)h->method;
    q->method_length = (uint32_t)strlen(h->method);
    q->target = (const uint8_t *)h->path;
    q->target_length = (uint32_t)strlen(h->path);
    if (h->scheme != NULL) {
        q->scheme = (const uint8_t *)h->scheme;
        q->scheme_length = (uint32_t)strlen(h->scheme);
    }
    if (h->authority != NULL) {
        q->authority = (const uint8_t *)h->authority;
        q->authority_length = (uint32_t)strlen(h->authority);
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
    FUZZ_CHECK(qp_setup() == 0, "the QUIC configurations were refused");
    uint8_t name[16], secret[32];
    FUZZ_CHECK(httpasm_tls_random(NULL, name, sizeof name) == 0 && httpasm_tls_random(NULL, secret, sizeof secret) == 0
               && httpasm_tls13_ticket_keys_add(&ticket_keys, name, secret) == 0, "the ticket key was refused");
    FUZZ_CHECK(httpasm_tls13_replay_init((httpasm_tls13_replay *)replay_memory, sizeof replay_memory, 10000,
                                         httpasm_tls_time(NULL) - 30000) == 0, "the replay filter was refused");
    const uint8_t *chain[1] = { qp_cert_der };
    size_t lengths[1] = { sizeof qp_cert_der };
    httpasm_tls13_server_config *tls[2] = { &tls_early, &tls_late };
    uint8_t *certificates[2] = { certificate_early, certificate_late };
    httpasm_quic_config *quic[2] = { &quic_early, &quic_late };
    for (int i = 0; i < 2; i++) {
        tls[i]->key = &qp_key;
        tls[i]->random = httpasm_tls_random;
        tls[i]->time = httpasm_tls_time;
        tls[i]->flags = HTTPASM_TLS_QUIC;
        tls[i]->alpn = ALPN_H3;
        tls[i]->alpn_length = sizeof ALPN_H3;
        tls[i]->ticket_keys = &ticket_keys;
        tls[i]->replay = (httpasm_tls13_replay *)replay_memory;
        tls[i]->max_early_data = i == 0 ? 0xFFFFFFFFu : 0;
        /* (M4 step 9d part 2) The refusing configuration sends the most tickets a full handshake may (8, where the
         * default is 2): the client's SESSION event then counts eight. (Written to make the client save a session over
         * another - mutation testing's S2 -, which it does not: eight of ours still fit one 1-RTT packet, told as one
         * event; client_quic.asm says what a second save would take.) */
        tls[i]->tickets = i == 0 ? 0 : 8;
        FUZZ_CHECK(httpasm_tls13_server_config_init(tls[i], chain, lengths, 1, certificates[i], 400) == 0,
                   "the server's TLS configuration %d was refused", i);
        quic[i]->flags = HTTPASM_QUIC_CF_SERVER;
        quic[i]->tls_server = tls[i];
        quic[i]->params = qp_params();
        quic[i]->random = httpasm_tls_random;
        quic[i]->reset_key = qp_reset_key;
        quic[i]->token_key = &qp_token_key;
        FUZZ_CHECK(httpasm_quic_config_init(quic[i]) == 0, "the server's QUIC configuration %d was refused", i);
    }
    smemory_size = quic_early.memory > quic_late.memory ? quic_early.memory : quic_late.memory;
    smemory = malloc(smemory_size);
    sc = aligned_alloc(64, (sizeof *sc + 63) / 64 * 64);
    FUZZ_CHECK(smemory != NULL && sc != NULL, "no memory for the server's connection");
    sfd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    struct sockaddr_in at = { .sin_family = AF_INET, .sin_port = 0, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    socklen_t at_length = sizeof at;
    FUZZ_CHECK(sfd >= 0 && bind(sfd, (struct sockaddr *)&at, sizeof at) == 0
               && getsockname(sfd, (struct sockaddr *)&at, &at_length) == 0, "the server's socket: %d", errno);
    sport = ntohs(at.sin_port);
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
    httpasm_quic_address address;
    memset(&address, 0, sizeof address);
    address.family = AF_INET;
    address.port = sport;
    uint32_t loopback = htonl(INADDR_LOOPBACK);
    memcpy(address.address, &loopback, 4);
    int resume = (h0 & 0x80) != 0 && session_length > 0, error = 0;
    httpasm_client *client = httpasm_client_connect_quic(&address, 1500, &qp_tls_client_h3, "fuzz",
                                                         resume ? session : NULL, resume ? session_length : 0, &error);
    if (client == NULL) {
        FUZZ_CHECK(error == -ETIMEDOUT || error == -ECONNREFUSED || error == -ECONNRESET || error == -EPROTO
                   || error == -ENOMEM || (error <= -HTTPASM_ERROR_TLS_ALERT && error > -(HTTPASM_ERROR_TLS_ALERT + 0x200)),
                   "the connect failed with %d", error);
    } else {
        httpasm_client_limit(client, limits[(h1 >> 1) & 3], (h1 & 8) ? 300 : 1000);
        static httpasm_client_response responses[REQUESTS_MAX];
        memset(responses, 0, sizeof responses);
        if (count == 1) {
            struct hreq *h = &hreqs[0];
            int answer = httpasm_client_send(client, &h->request, h->body > 0 ? body_octets : NULL, h->body,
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

    for (unsigned k = 0; k < REQUESTS_MAX; k++)
        if (sreqs[k].open)
            check_request(k);
    check_client_streams(answered_any);
    for (unsigned j = 0; j < hcount; j++) {
        struct hreq *h = &hreqs[j];
        if (h->result != 0)
            continue;
        int k = -1;
        for (unsigned i = 0; i < REQUESTS_MAX; i++)
            if (sreqs[i].harness == (int)j)
                k = (int)i;
        FUZZ_CHECK(k >= 0, "request %s answered 0, never seen by the server", h->path);
        struct sreq *r = &sreqs[k];
        FUZZ_CHECK(r->t.fin, "request %s answered 0 without the server's FIN", h->path);
        struct verdict v = oracle(r->t.out, r->t.length, strcmp(h->method, "HEAD") == 0);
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
