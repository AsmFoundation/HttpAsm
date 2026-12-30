/*
 * h3_hostile.h - the hostile HTTP/3 server the two client fuzzers share: quic_client.c (M4 step 9d: httpasm_client_connect_quic, one
 * connection an input) and h3_client.c (M5's client, C4f: the asynchronous upstream client, which dials as often as it likes). Taken
 * out of quic_client.c, whose inputs mean what they meant.
 *
 * The server is the library's own QUIC connection in the server's role (httpasm_quic_accept) on a UDP socket on loopback, one a
 * client address, all of them run by the thread that calls these routines. It completes the handshake with the real client, then does
 * what a script says (h_script): well-formed answers, any octets on any request stream, unidirectional streams of its own of any type
 * with any octets, resets, stops, pauses, GOAWAYs, a close. Everything it wrote is kept (struct transcript) and read again by the
 * library's own HTTP/3 reader, QPACK decoder and response rules in RFC 9114's order (h_oracle): what a client took for an answer must be
 * one. Everything the client sent is kept too, and held to what the harness asked for (h_check_request, h_check_client_streams).
 *
 * The includer defines FUZZ_CONNECTIONS, the connections an input may have, first.
 */
#ifndef HTTPASM_FUZZ_H3_HOSTILE_H
#define HTTPASM_FUZZ_H3_HOSTILE_H

#include "fuzz.h"
#include "../native/quic_peer.h"

#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

enum {
    REQUESTS_MAX = 16,              /* request streams the server follows on a connection (stream 4 k is request stream k) */
    UNIS_MAX = 8,                   /* unidirectional streams the server opens (the client allows eight) */
    CLIENT_UNIS_MAX = 4,            /* the client's unidirectional streams the server records */
    TRANSCRIPT = FUZZ_MAX + 1024,   /* one stream's octets the server wrote: the input's at most, and an answer */
    REQUEST_ROOM = 8192,            /* a request's octets as they came: its head and a small body */
    EVENTS = 64,                    /* the server's events per call */
    SCRIPT_MS = 400,                /* the script's time at most */
    WAIT_MS = 40,                   /* an operation's wait for its request's stream to open */
    QUIET_MS = 60,                  /* after the script: the client's silence that ends the connection */
    INPUT_MS = 4000,                /* one input at most (the server's side) */
    FIELDS_MAX = 4096,              /* the oracle's records: more than the client's, so it refuses nothing the client
                                       takes for want of room */
    SPACE = 1 << 20,                /* the oracle's string room, as large for the same reason */
};

/* The control stream the server opens at the handshake's end. */
enum { CONTROL_EMPTY = 0, CONTROL_NONE = 1, CONTROL_SMALL = 2, CONTROL_QPACK = 3 };

/* The application error codes the script's resets, stops and close use (H3_NO_ERROR, the request ones, the general
 * ones, and 0 - no HTTP/3 code at all). */
static const uint64_t CODES[8] = { HTTPASM_H3_NO_ERROR, HTTPASM_H3_GENERAL_PROTOCOL_ERROR, HTTPASM_H3_INTERNAL_ERROR,
                                   HTTPASM_H3_REQUEST_REJECTED, HTTPASM_H3_REQUEST_CANCELLED,
                                   HTTPASM_H3_REQUEST_INCOMPLETE, HTTPASM_H3_MESSAGE_ERROR, 0 };

/* The unidirectional stream types the script opens (operation 5): control, push, QPACK's encoder and decoder, a
 * reserved one (0x1f x 1 + 0x21) and an unknown one. */
static const uint64_t UNI_TYPES[6] = { 0x00, 0x01, 0x02, 0x03, 0x40, 0x54 };

/* The well-formed answers (operation 7's argument mod hostile_server.answers, and the end's answers: the first), each HEADERS - QPACK's
 * static table by hand: the prefix 00 00 (no dynamic table), an indexed line 0xC0 | index (:status 200 is static index
 * 25, 103 is 24, 204 is 64: 0xFF 0x01, 421 is 69 and 425 is 70), a literal with a static name reference 0x50 | index and its value
 * (content-length is index 4, etag 7) - then DATA, then the FIN the caller adds:
 *   0  200 with content-length 2 and "ok";
 *   1  103 (interim, dropped by the client), then 0's answer;
 *   2  204, no body;
 *   3  200 without content-length, "ok", and a trailer section (etag: x);
 *   4  425 (Too Early), which an early request's client answers by sending it again (RFC 8470 5.2);
 *   5  421 (Misdirected Request) and "ok". */
static const uint8_t ANSWER_OK[] = { 0x01, 0x06, 0x00, 0x00, 0xD9, 0x54, 0x01, '2', 0x00, 0x02, 'o', 'k' };
static const uint8_t ANSWER_INTERIM[] = { 0x01, 0x03, 0x00, 0x00, 0xD8,
                                          0x01, 0x06, 0x00, 0x00, 0xD9, 0x54, 0x01, '2', 0x00, 0x02, 'o', 'k' };
static const uint8_t ANSWER_204[] = { 0x01, 0x04, 0x00, 0x00, 0xFF, 0x01 };
static const uint8_t ANSWER_TRAILERS[] = { 0x01, 0x03, 0x00, 0x00, 0xD9, 0x00, 0x02, 'o', 'k',
                                           0x01, 0x05, 0x00, 0x00, 0x57, 0x01, 'x' };
static const uint8_t ANSWER_425[] = { 0x01, 0x04, 0x00, 0x00, 0xFF, 0x07 };
static const uint8_t ANSWER_421[] = { 0x01, 0x04, 0x00, 0x00, 0xFF, 0x06, 0x00, 0x02, 'o', 'k' };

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
    int early;                      /* some of them came in early data */
    int peer_reset;                 /* the client reset its side (RESET_STREAM) */
    int refused;                    /* the server said that it did not process it: reset with H3_REQUEST_REJECTED */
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

/* One connection: the server's side of it, the server's thread's alone while an input runs. */
struct hostile {
    struct sockaddr_in peer;                                /* its client */
    httpasm_quic_connection *conn;                          /* (allocated once, used by each input's connection in its place) */
    uint8_t *memory;
    size_t memory_size;
    httpasm_quic_path path;
    int closed, connected;
    int control;                                            /* the control stream at its handshake's end (CONTROL_*) */
    unsigned first;                                         /* the request streams the script's operation 2 chooses from */
    uint64_t last;                                          /* the last datagram from the client (us) */
    struct sreq requests[REQUESTS_MAX];
    struct suni unis[UNIS_MAX];
    int uni_count, uni_current;                             /* opened, and the one operations 6, 10, 11 use (-1: none) */
    struct cuni client_unis[CLIENT_UNIS_MAX];
};

/* The server: its socket and an input's connections, in the order they came. */
static struct hostile_server {
    int fd;
    uint16_t port;
    const httpasm_quic_config *config;                      /* a new connection's */
    int control;                                            /* a new connection's control stream (CONTROL_*) */
    unsigned first;                                         /* a new connection's .first */
    unsigned answers;                                       /* the kinds of answer operation 7 knows, 1 to 6 */
    int room;                                               /* the connections this input may still have, those it has included:
                                                               a client past them is not heard */
    int count;
    struct hostile connections[FUZZ_CONNECTIONS];
    uint8_t buffer[65536];
    httpasm_quic_event events[EVENTS];
} hostile = { .fd = -1, .answers = 4 };

/* The configurations, made once: the server's TLS and QUIC, with ticket keys shared and early data allowed (_early) or
 * not (_late) - the same tickets open under both, so the second refuses a 0-RTT whose resumption stands. */
static httpasm_tls13_ticket_keys ticket_keys;
static uint8_t replay_memory[64 + 8 * 1024];
static httpasm_tls13_server_config tls_early, tls_late;
static uint8_t certificate_early[400], certificate_late[400];
static httpasm_quic_config quic_early, quic_late;
static const uint8_t ALPN_H3[] = { 2, 'h', '3' };

/* quic_peer.h's routines the fuzzers have no use for: named once so -Werror's unused-function check passes (every
 * other includer calls them). */
__attribute__((unused)) static const void *const unused_peer[] = { (const void *)qp_get, (const void *)qp_server_config };

/* ---- A connection. */

/* h_flush: every burst the connection has due now, each datagram sent to the client (a send the kernel refuses is
 * lost, as on a network). */
static void h_flush(struct hostile *s)
{
    static uint8_t out[65536];
    httpasm_quic_burst burst;
    for (int calls = 0; calls < 64; calls++) {
        int64_t n = httpasm_quic_send(s->conn, out, sizeof out, qp_now(), &burst);
        if (n <= 0)
            return;
        for (uint64_t at = 0; at < (uint64_t)n; at += burst.size) {
            size_t size = (uint64_t)n - at < burst.size ? (size_t)((uint64_t)n - at) : (size_t)burst.size;
            (void)sendto(hostile.fd, out + at, size, 0, (const struct sockaddr *)&s->peer, sizeof s->peer);
        }
    }
}

/* h_write: n octets (and the FIN when fin) on stream id, appended to its transcript first - so the core reads them
 * where the oracle will - and counted only when the core took them. Returns 0, or -1 (no room, or the core refused:
 * the stream ended or was reset, every segment in use, the connection closing). */
static int h_write(struct hostile *s, struct transcript *t, int64_t id, const uint8_t *data, size_t n, int fin)
{
    if (s->closed || id < 0 || t->fin || t->length + n > TRANSCRIPT || (n == 0 && !fin))
        return -1;
    if (n > 0)
        memcpy(t->out + t->length, data, n);
    if (httpasm_quic_stream_write(s->conn, (uint64_t)id, t->out + t->length, n, fin) != 0)
        return -1;
    t->length += n;
    t->fin |= fin != 0;
    return 0;
}

/* h_open_uni: a unidirectional stream of the server's with its type written, the current one from now on. Returns its
 * index in unis, or -1 (the client's limit, or all eight used). */
static int h_open_uni(struct hostile *s, uint64_t type)
{
    if (s->uni_count == UNIS_MAX || s->closed)
        return -1;
    int64_t id = httpasm_quic_stream_open(s->conn, 1);
    if (id < 0)
        return -1;
    struct suni *u = &s->unis[s->uni_count];
    u->id = id;
    u->t.length = 0;
    u->t.fin = 0;
    uint8_t octets[8];
    size_t n = qp_varint(octets, type);
    if (h_write(s, &u->t, id, octets, n, 0) != 0)
        return -1;
    s->uni_current = s->uni_count;
    return s->uni_count++;
}

/* h_open_control: the control stream at the handshake's end, as the connection's mode asks (CONTROL_*): its type and a
 * SETTINGS frame - or none at all. */
static void h_open_control(struct hostile *s)
{
    if (s->control == CONTROL_NONE)
        return;
    int u = h_open_uni(s, 0x00);
    if (u < 0)
        return;
    httpasm_h3_setting settings[3];
    uint32_t count = 0;
    if (s->control == CONTROL_SMALL) {
        settings[count++] = (httpasm_h3_setting){ 0x06, 200 };
        settings[count++] = (httpasm_h3_setting){ 0x21, 1 };
    } else if (s->control == CONTROL_QPACK) {
        settings[count++] = (httpasm_h3_setting){ 0x01, 4096 };
        settings[count++] = (httpasm_h3_setting){ 0x07, 16 };
        settings[count++] = (httpasm_h3_setting){ 0x06, 65536 };
    }
    uint8_t frame[64];
    size_t n = httpasm_h3_write_settings(frame, sizeof frame, settings, count);
    FUZZ_CHECK(n > 0, "the server's SETTINGS could not be written");
    (void)h_write(s, &s->unis[u].t, s->unis[u].id, frame, n, 0);
}

/* h_stream: a STREAM event's octets: a request stream's appended to its record (its FIN noted), a unidirectional
 * stream's of the client to its own - every octet consumed, so the client's credit never runs out. */
static void h_stream(struct hostile *s, const httpasm_quic_event *e)
{
    uint64_t id = e->a;
    if ((id & 3) == 0 && (id >> 2) < REQUESTS_MAX) {
        struct sreq *r = &s->requests[id >> 2];
        r->open = 1;
        r->early |= (e->flags & HTTPASM_QUIC_EF_EARLY) != 0;
        if (e->length > REQUEST_ROOM - r->in_length) {
            r->overflow = 1;
        } else if (e->length > 0) {
            memcpy(r->in + r->in_length, e->data, e->length);
            r->in_length += e->length;
        }
        if (e->flags & HTTPASM_QUIC_EF_FIN)
            r->whole = 1;
    } else if ((id & 3) == 2 && (id >> 2) < CLIENT_UNIS_MAX) {
        struct cuni *u = &s->client_unis[id >> 2];
        u->open = 1;
        if (e->length > sizeof u->in - u->in_length)
            u->overflow = 1;
        else if (e->length > 0) {
            memcpy(u->in + u->in_length, e->data, e->length);
            u->in_length += e->length;
        }
    }
    if (e->length > 0)
        (void)httpasm_quic_stream_consumed(s->conn, id, e->length);
}

/* h_events: what one receive or expire reported (hostile.events; -1: the connection is over). */
static void h_events(struct hostile *s, int64_t count)
{
    if (count < 0)
        s->closed = 1;
    for (int64_t i = 0; i < count; i++) {
        const httpasm_quic_event *e = &hostile.events[i];
        if (e->kind == HTTPASM_QUIC_EVENT_CONNECTED && !s->connected) {
            s->connected = 1;
            h_open_control(s);
        } else if (e->kind == HTTPASM_QUIC_EVENT_CLOSED) {
            s->closed = 1;
        } else if (e->kind == HTTPASM_QUIC_EVENT_STREAM) {
            h_stream(s, e);
        } else if (e->kind == HTTPASM_QUIC_EVENT_STREAM_RESET && (e->a & 3) == 0 && (e->a >> 2) < REQUESTS_MAX) {
            s->requests[e->a >> 2].open = 1;
            s->requests[e->a >> 2].peer_reset = 1;
        }
    }
}

/* h_accept: a datagram of an address no connection has: the first of a new one, when the input has room for one and it is a first
 * datagram at all (an earlier input's late ones are not). */
static void h_accept(const struct sockaddr_in *from, size_t n)
{
    if (hostile.count >= hostile.room || hostile.count >= FUZZ_CONNECTIONS)
        return;
    struct hostile *s = &hostile.connections[hostile.count];
    for (int k = 0; k < REQUESTS_MAX; k++) {
        struct sreq *r = &s->requests[k];
        r->t.length = r->in_length = 0;
        r->t.fin = r->open = r->whole = r->overflow = r->early = r->peer_reset = r->refused = r->answered = r->awaited = 0;
        r->harness = -1;
    }
    memset(s->client_unis, 0, sizeof s->client_unis);
    s->uni_count = 0;
    s->uni_current = -1;
    s->closed = s->connected = 0;
    s->control = hostile.control;
    s->first = hostile.first;
    s->peer = *from;
    memset(&s->path, 0, sizeof s->path);
    s->path.local.family = s->path.remote.family = AF_INET;
    s->path.local.port = hostile.port;
    s->path.remote.port = ntohs(from->sin_port);
    memcpy(s->path.local.address, &(uint32_t){ htonl(INADDR_LOOPBACK) }, 4);
    memcpy(s->path.remote.address, &from->sin_addr.s_addr, 4);
    memset(s->conn, 0, sizeof *s->conn);
    int accepted = httpasm_quic_accept(s->conn, hostile.config, s->memory, s->memory_size, hostile.buffer, n, &s->path, 0, qp_now());
    if (accepted == -1)
        return;
    s->last = qp_now();
    hostile.count++;
    if (accepted == -2) {                                   /* begun and closing: what it has to say goes, and it is over */
        h_flush(s);
        s->closed = 1;
    }
}

/* h_step: every connection run for up to wait_ms: what is due sent, the clients' datagrams taken - one of an address no connection
 * has begins one, while the input has room (h_accept) -, the timers run, what they made due sent. */
static void h_step(int wait_ms)
{
    int ms = wait_ms;
    for (int i = 0; i < hostile.count; i++) {
        struct hostile *s = &hostile.connections[i];
        if (s->closed)
            continue;
        h_flush(s);
        uint64_t now = qp_now(), deadline = httpasm_quic_deadline(s->conn);
        if (deadline <= now)
            ms = 0;
        else if (deadline != UINT64_MAX && (deadline - now + 999) / 1000 < (uint64_t)ms)
            ms = (int)((deadline - now + 999) / 1000);
    }
    struct pollfd p = { .fd = hostile.fd, .events = POLLIN };
    if (poll(&p, 1, ms) > 0) {
        for (int i = 0; i < 64; i++) {
            struct sockaddr_in from;
            socklen_t from_length = sizeof from;
            ssize_t n = recvfrom(hostile.fd, hostile.buffer, sizeof hostile.buffer, 0, (struct sockaddr *)&from, &from_length);
            if (n <= 0)
                break;
            struct hostile *s = NULL;
            for (int j = hostile.count - 1; j >= 0 && s == NULL; j--)
                if (from.sin_port == hostile.connections[j].peer.sin_port
                    && from.sin_addr.s_addr == hostile.connections[j].peer.sin_addr.s_addr)
                    s = &hostile.connections[j];
            if (s == NULL) {
                h_accept(&from, (size_t)n);
            } else if (!s->closed) {
                s->last = qp_now();
                h_events(s, httpasm_quic_receive(s->conn, hostile.buffer, (size_t)n, &s->path, 0, s->last, hostile.events, EVENTS));
            }
        }
    }
    for (int i = 0; i < hostile.count; i++) {
        struct hostile *s = &hostile.connections[i];
        if (!s->closed && qp_now() >= httpasm_quic_deadline(s->conn))
            h_events(s, httpasm_quic_expire(s->conn, qp_now(), hostile.events, EVENTS));
        if (!s->closed)
            h_flush(s);
    }
}

/* h_await: request stream k open (the client's first octets of it came), waiting up to WAIT_MS for it - once: a wait
 * that ran out marks it, so a script of many operations on a request the client never opened (refused unsent) costs one
 * wait, not one each. Returns 1 when it is open. */
static int h_await(struct hostile *s, unsigned k)
{
    struct sreq *r = &s->requests[k];
    uint64_t end = qp_now() + WAIT_MS * 1000u;
    while (!r->open && !r->awaited && !s->closed && qp_now() < end)
        h_step(5);
    if (!r->open)
        r->awaited = 1;
    return r->open && !s->closed;
}

/* h_answer: one of the well-formed answers (see ANSWER_*) on request stream k, with its FIN. */
static void h_answer(struct hostile *s, unsigned k, unsigned variant)
{
    static const uint8_t *const answers[6] = { ANSWER_OK, ANSWER_INTERIM, ANSWER_204, ANSWER_TRAILERS, ANSWER_425, ANSWER_421 };
    static const size_t lengths[6] = { sizeof ANSWER_OK, sizeof ANSWER_INTERIM, sizeof ANSWER_204,
                                       sizeof ANSWER_TRAILERS, sizeof ANSWER_425, sizeof ANSWER_421 };
    (void)h_write(s, &s->requests[k].t, (int64_t)k * 4, answers[variant % hostile.answers], lengths[variant % hostile.answers], 1);
}

/* h_script: a script's operations on a connection, [operation][argument] each, in order, until they end, the time runs out or the
 * connection closes (the operation is the octet mod `operations`, 13, or 14 with "leave"; "the target" is one of the connection's
 * first request streams, 0 at first):
 *   0  the next `argument` octets of the input on the target (no FIN)          7  a well-formed answer on the target
 *   1  the target's FIN                                                           (ANSWER_*: argument mod hostile.answers)
 *   2  the target becomes request stream argument mod .first                   8  a pause of argument mod 64 ms
 *   3  the target's sending side reset (CODES[argument mod 8])                 9  the connection closed (an application
 *   4  the target's receiving side stopped (STOP_SENDING, CODES[...])             error, CODES[argument mod 8]): the end
 *   5  a unidirectional stream opened, its type UNI_TYPES[argument mod 6] -   10  GOAWAY 4 x (argument mod 9) on the
 *      the current one                                                            current unidirectional stream
 *   6  the next `argument` octets of the input on the current unidirectional  11  the current unidirectional stream's
 *      stream (the control stream's octets past its SETTINGS: frames)              end: its FIN (argument even) or a reset
 *  12  the next 64 x argument octets of the input on the target (bulk: a long body or section)
 *  13  leave: the rest of the script is another connection's
 * An operation on a request the client has not opened waits for it a little (h_await); one that cannot be done (no
 * stream, no room, a stream ended) is skipped. Between operations the connections run (what is due goes out).
 *   s  the connection; in, n  the script; operations  13 or 14; end  when it ends at the latest (qp_now's clock).
 * Returns the octets it used: n, unless it left (13), the connection closed or the time ran out. */
static size_t h_script(struct hostile *s, const uint8_t *in, size_t n, unsigned operations, uint64_t end)
{
    unsigned target = 0;
    size_t at = 0;
    while (at + 2 <= n && !s->closed && qp_now() < end) {
        unsigned op = in[at] % operations, arg = in[at + 1];
        at += 2;
        size_t take = op == 12 ? (size_t)arg * 64 : arg;
        if (take > n - at)
            take = n - at;
        switch (op) {
        case 0:
        case 12:
            if (take > 0 && h_await(s, target))
                (void)h_write(s, &s->requests[target].t, (int64_t)target * 4, in + at, take, 0);
            at += take;
            break;
        case 1:
            if (h_await(s, target))
                (void)h_write(s, &s->requests[target].t, (int64_t)target * 4, NULL, 0, 1);
            break;
        case 2:
            target = arg % s->first;
            break;
        case 3:
            if (h_await(s, target)) {
                s->requests[target].refused |= CODES[arg % 8] == HTTPASM_H3_REQUEST_REJECTED;
                (void)httpasm_quic_stream_reset(s->conn, (uint64_t)target * 4, CODES[arg % 8]);
            }
            break;
        case 4:
            if (h_await(s, target))
                (void)httpasm_quic_stream_stop(s->conn, (uint64_t)target * 4, CODES[arg % 8]);
            break;
        case 5:
            (void)h_open_uni(s, UNI_TYPES[arg % 6]);
            break;
        case 6:
            if (take > 0 && s->uni_current >= 0)
                (void)h_write(s, &s->unis[s->uni_current].t, s->unis[s->uni_current].id, in + at, take, 0);
            at += take;
            break;
        case 7:
            if (h_await(s, target))
                h_answer(s, target, arg);
            break;
        case 8:
            for (uint64_t pause = qp_now() + (arg % 64) * 1000u; !s->closed && qp_now() < pause;)
                h_step(5);
            break;
        case 9:
            (void)httpasm_quic_close(s->conn, CODES[arg % 8], 1, NULL, 0);
            return at;
        case 10:
            if (s->uni_current >= 0) {
                uint8_t frame[16];
                size_t m = httpasm_h3_write_value(frame, sizeof frame, 0x07, 4u * (arg % 9));
                (void)h_write(s, &s->unis[s->uni_current].t, s->unis[s->uni_current].id, frame, m, 0);
            }
            break;
        case 11:
            if (s->uni_current >= 0) {
                if (arg % 2 == 0)
                    (void)h_write(s, &s->unis[s->uni_current].t, s->unis[s->uni_current].id, NULL, 0, 1);
                else
                    (void)httpasm_quic_stream_reset(s->conn, (uint64_t)s->unis[s->uni_current].id, CODES[arg % 8]);
            }
            break;
        case 13:
            return at;
        }
        h_step(0);
    }
    return s->closed || qp_now() >= end ? at : n;
}

/* h_end: the connection closed (H3_NO_ERROR), unless it is already, and wiped: the client hears it, and nothing of the input stays. */
static void h_end(struct hostile *s)
{
    if (!s->closed && httpasm_quic_close(s->conn, HTTPASM_H3_NO_ERROR, 1, NULL, 0) == 0)
        h_flush(s);
    s->closed = 1;
    httpasm_quic_wipe(s->conn);
}

/* h_socket: a new socket on a port of its own, the last one closed: an input that must not hear an earlier one's clients - whose dials may
 * still run - asks for it before its server's thread starts. Aborts if it cannot be made. */
static void h_socket(void)
{
    if (hostile.fd >= 0)
        close(hostile.fd);
    hostile.fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    struct sockaddr_in at = { .sin_family = AF_INET, .sin_port = 0, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    socklen_t at_length = sizeof at;
    FUZZ_CHECK(hostile.fd >= 0 && bind(hostile.fd, (struct sockaddr *)&at, sizeof at) == 0
               && getsockname(hostile.fd, (struct sockaddr *)&at, &at_length) == 0, "the server's socket: %d", errno);
    hostile.port = ntohs(at.sin_port);
}

/* h_setup: the configurations and the socket, once for the whole run; quic_peer.h's own set up first (qp_setup). params changes
 * the server's transport parameters (NULL: quic_peer.h's). Aborts if one cannot be made. */
static void h_setup(void (*params)(httpasm_quic_params *))
{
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
        if (params != NULL)
            params(&quic[i]->params);
        quic[i]->random = httpasm_tls_random;
        quic[i]->reset_key = qp_reset_key;
        quic[i]->token_key = &qp_token_key;
        FUZZ_CHECK(httpasm_quic_config_init(quic[i]) == 0, "the server's QUIC configuration %d was refused", i);
    }
    for (int i = 0; i < FUZZ_CONNECTIONS; i++) {
        struct hostile *s = &hostile.connections[i];
        s->memory_size = quic_early.memory > quic_late.memory ? quic_early.memory : quic_late.memory;
        s->memory = malloc(s->memory_size);
        s->conn = aligned_alloc(64, (sizeof *s->conn + 63) / 64 * 64);
        FUZZ_CHECK(s->memory != NULL && s->conn != NULL, "no memory for the server's connection");
    }
    h_socket();
}

/* ---- The checks. */

/* A section decoded: its records and strings (the oracle's room, larger than the client's). */
static httpasm_field fields[FIELDS_MAX];
static uint8_t space[SPACE];
static uint8_t decoder_memory[4096] __attribute__((aligned(64)));

/* h_decode: a field section decoded against QPACK's static table alone (a decoder of capacity 0, as the client's and
 * the server's here are), into fields. Returns the records' count, or -1 when it does not decode whole. */
static int64_t h_decode(const uint8_t *section, size_t n)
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

/* h_oracle: the server's octets of a request stream read as a client must read them (RFC 9114 4.1; the client's own
 * order, qc_request_data and qc_section_done): frames by the library's reader (a server's request stream); each
 * section decoded and held to HTTP/3's response rules (httpasm_h3_response), 1xx but 101 interim and dropped; DATA only
 * after the final head, none with content for HEAD, 204 and 304, within content-length; a trailer section by its rules,
 * nothing after it; the stream's end clean, after a final head, the content-length met. A PUSH_PROMISE (never allowed
 * by the client) or any error is no response. The body goes to oracle_body. */
static struct verdict h_oracle(const uint8_t *in, size_t n, int head_request)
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
            int64_t count = h_decode(oracle_section, section_length);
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

/* h_field_is: whether the decoded list holds name with value (exactly). */
static int h_field_is(int64_t count, const char *name, const char *value)
{
    for (int64_t i = 0; i < count; i++)
        if (fields[i].name_length == strlen(name) && memcmp(fields[i].name, name, fields[i].name_length) == 0)
            return fields[i].value_length == strlen(value) && memcmp(fields[i].value, value, fields[i].value_length) == 0;
    return 0;
}

/* h_field_has: whether the decoded list holds name at all. */
static int h_field_has(int64_t count, const char *name)
{
    for (int64_t i = 0; i < count; i++)
        if (fields[i].name_length == strlen(name) && memcmp(fields[i].name, name, fields[i].name_length) == 0)
            return 1;
    return 0;
}

/* A request the harness asked for, as the server must see it. */
struct expected {
    const char *path, *method, *scheme, *authority;         /* path: unique in the input */
    size_t body;                                            /* the body's octets */
    int64_t length;                                         /* its content-length, or -1: none may be there */
    int seen;                                               /* the server saw it this many times */
};

/* h_show: a request stream as the server saw it, for a check that fails on it: which connection of the input it was on, its state, and the
 * first octets each side sent. */
static void h_show(const struct hostile *s, unsigned k)
{
    const struct sreq *r = &s->requests[k];
    fprintf(stderr, "fuzz: connection %td of %d (connected %d, closed %d), request stream %u: whole %d, early %d, reset by the client %d, "
            "refused %d\nfuzz:   the client's %zu octets:", s - hostile.connections + 1, hostile.count, s->connected, s->closed, k, r->whole,
            r->early, r->peer_reset, r->refused, r->in_length);
    for (size_t i = 0; i < r->in_length && i < 256; i++)
        fprintf(stderr, " %02x", r->in[i]);
    fprintf(stderr, "\nfuzz:   the server's %zu octets%s:", r->t.length, r->t.fin ? " and FIN" : "");
    for (size_t i = 0; i < r->t.length && i < 256; i++)
        fprintf(stderr, " %02x", r->t.out[i]);
    fputc('\n', stderr);
}

/* H_CHECK: FUZZ_CHECK on request stream k of connection s, which is shown first when it fails. */
#define H_CHECK(s, k, condition, ...)     \
    do {                                  \
        if (!(condition)) {               \
            h_show(s, k);                 \
            FUZZ_CHECK(0, __VA_ARGS__);   \
        }                                 \
    } while (0)

/* h_check_request: request stream k of a connection as the server saw it, against what the harness asked: its HEADERS (when its first
 * frame came whole) one of the harness's requests, valid by HTTP/3's rules (httpasm_h3_request), with the method, path, scheme and
 * authority asked and the content-length; when the stream came whole and unreset, its body's octets. The request is noted in
 * .harness, for the oracle, and counted in .seen; its fields stay in `fields`.
 *   s, k  the stream; asked, asked_count  the harness's requests.
 * Returns the count of its fields, or -1: its head never came whole, nothing to judge. */
static int64_t h_check_request(struct hostile *s, unsigned k, struct expected *asked, unsigned asked_count)
{
    struct sreq *r = &s->requests[k];
    uint64_t reader_memory[HTTPASM_H3_READER_SIZE / 8];
    httpasm_h3_reader *reader = (httpasm_h3_reader *)reader_memory;
    H_CHECK(s, k, httpasm_h3_reader_init(reader, HTTPASM_H3_READ_REQUEST) == 0, "a request reader could not be made");
    size_t at = 0, section_length = 0, body = 0;
    int in_section = 0, heads = 0, data_frames_first = 0;
    int64_t count = -1;
    for (;;) {
        httpasm_h3_event e;
        int64_t used = httpasm_h3_read(reader, r->in + at, r->in_length - at, &e);
        H_CHECK(s, k, used >= 0, "request stream %u: the client sent what HTTP/3's reader refuses (%lld)", k, (long long)used);
        at += (size_t)used;
        if (e.event == HTTPASM_H3_EVENT_NONE)
            break;
        if (e.event == HTTPASM_H3_EVENT_FRAME) {
            H_CHECK(s, k, e.type == 0x00 || e.type == 0x01, "request stream %u: the client sent frame type %llu", k,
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
                count = h_decode(oracle_section, section_length);
                H_CHECK(s, k, count >= 0, "request stream %u: the client's section does not decode", k);
            }
        }
    }
    H_CHECK(s, k, !data_frames_first, "request stream %u: DATA before the client's HEADERS", k);
    H_CHECK(s, k, heads <= 1, "request stream %u: the client sent %d HEADERS frames", k, heads);
    if (count < 0)
        return -1;                                         /* its head never came whole (cut off): nothing to judge */
    httpasm_request view;
    memset(&view, 0, sizeof view);
    H_CHECK(s, k, httpasm_h3_request(fields, (uint32_t)count, &view, 0) == 0,
               "request stream %u: the client sent a request HTTP/3's rules refuse (%u)", k, (unsigned)view.error);
    /* Which of the harness's: its :path (fields keep the pseudo-fields first: read them from the list itself). */
    int which = -1;
    for (unsigned j = 0; j < asked_count; j++)
        if (view.target_length == strlen(asked[j].path) && memcmp(view.target, asked[j].path, view.target_length) == 0)
            which = (int)j;
    H_CHECK(s, k, which >= 0, "request stream %u: a :path the harness never asked for (%.*s)", k, (int)view.target_length,
               (const char *)view.target);
    struct expected *h = &asked[which];
    h->seen++;
    r->harness = which;
    H_CHECK(s, k, view.method_length == strlen(h->method) && memcmp(view.method, h->method, view.method_length) == 0,
               "request %s: the method %.*s, not %s", h->path, (int)view.method_length, (const char *)view.method,
               h->method);
    H_CHECK(s, k, view.scheme_length == strlen(h->scheme) && memcmp(view.scheme, h->scheme, view.scheme_length) == 0,
               "request %s: the scheme %.*s, not %s", h->path, (int)view.scheme_length, (const char *)view.scheme, h->scheme);
    H_CHECK(s, k, view.authority_length == strlen(h->authority) && memcmp(view.authority, h->authority, view.authority_length) == 0,
               "request %s: the authority %.*s, not %s", h->path, (int)view.authority_length,
               (const char *)view.authority, h->authority);
    char digits[24];
    snprintf(digits, sizeof digits, "%lld", (long long)h->length);
    H_CHECK(s, k, h->length >= 0 ? h_field_is(count, "content-length", digits) : !h_field_has(count, "content-length"),
               "request %s: content-length is not as its body (%zu octets) asks", h->path, h->body);
    H_CHECK(s, k, r->overflow || body <= h->body, "request %s: %zu octets of body came of %zu", h->path, body, h->body);
    if (r->whole && !r->peer_reset && !r->overflow) {
        H_CHECK(s, k, httpasm_h3_reader_end(reader) == 0, "request %s: its stream ended inside a frame", h->path);
        H_CHECK(s, k, body == h->body, "request %s: %zu octets of body came, not %zu", h->path, body, h->body);
    }
    return count;
}

/* h_goaway: the lowest ID any GOAWAY names that the server wrote on a unidirectional stream of the connection, or UINT64_MAX: what the
 * client was told is not processed. Read from the streams' octets, for a script writes frames of its own making too, up to
 * where a stream breaks the rules: the client reads no further. */
__attribute__((unused)) static uint64_t h_goaway(const struct hostile *s)
{
    uint64_t lowest = UINT64_MAX;
    for (int i = 0; i < s->uni_count; i++) {
        const struct transcript *t = &s->unis[i].t;
        uint64_t reader_memory[HTTPASM_H3_READER_SIZE / 8];
        httpasm_h3_reader *reader = (httpasm_h3_reader *)reader_memory;
        FUZZ_CHECK(httpasm_h3_reader_init(reader, HTTPASM_H3_READ_UNI | HTTPASM_H3_READ_FROM_SERVER) == 0, "a reader could not be made");
        size_t at = 0;
        for (;;) {
            httpasm_h3_event e;
            int64_t used = httpasm_h3_read(reader, t->out + at, t->length - at, &e);
            if (used < 0)
                break;
            at += (size_t)used;
            if (e.event == HTTPASM_H3_EVENT_NONE)
                break;
            if (e.event == HTTPASM_H3_EVENT_FRAME && e.type == 0x07 && e.value < lowest)
                lowest = e.value;
        }
    }
    return lowest;
}

/* h_check_client_streams: the client's unidirectional streams on a connection - one at most, its control stream, read by the library's
 * reader without an error (SETTINGS first) - and (M4 step 9d part 2, mutation testing's J2) one at least once a request
 * was answered there: the client opens and writes its control stream before any request, at the handshake's end or in 0-RTT
 * (RFC 9114 6.2.1: "Each side MUST initiate a single control stream at the beginning of the connection"), so a server
 * that answered one has it - after a refused 0-RTT too, which discards the 0-RTT one: the client opens it again in
 * 1-RTT (qc_rejected). A server that allows no unidirectional stream, or stops the control stream, fails the requests.
 *   answered  1 when some request of the connection was answered (0). */
static void h_check_client_streams(const struct hostile *s, int answered)
{
    int open = 0;
    for (int i = 0; i < CLIENT_UNIS_MAX; i++) {
        const struct cuni *u = &s->client_unis[i];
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

#endif
