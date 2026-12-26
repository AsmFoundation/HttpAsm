/*
 * h1_reads.c - (M5's client, C5) fuzzes what the reader of a streamed HTTP/1.1 answer gets, in the clear and over TLS (upstream.asm: httpasm_upstream_read, stream_turn, stream_direct; chunked.asm;
 * httpasm.h: httpasm_upstream_read, _drain), against an origin in this process that frames a body the harness knows and sends it cut and delayed as the input says. client.c and client_tls.c hold a
 * whole answer to the parsers; here most answers are as they should be, and what can go wrong is an order: octets lost or told twice at the seam of two reads, a failure told in the place of
 * what had come before it, a reader who waits for octets that lie there, a connection that goes back with something of the last answer in it. h2_reads.c asks the same of HTTP/2, h3_client.c of HTTP/3.
 *
 * The input. Its first octet: bit 0, over TLS 1.3; bit 1, the client's worker does its I/O through io_uring (epoll, where the kernel has none); bits 2-3, one more than so many requests, each posted
 * once the one before has ended, over whatever connection the client takes; bits 4-5, the octets of a TLS record (RECORDS); bit 6, every other read is of the other kind, one that asks to be filled or one
 * that does not. Then, for each request, two octets and its answer's steps:
 *   the first: bits 0-1, how the body ends (enum framing); bits 2-4, the room of a read (ROOMS); bit 5, reads that ask to be filled; bit 6, a reader that pauses: every third read is lent by the
 *     harness's thread, not from inside the callback; bit 7, one that gives up, as the second octet says;
 *   the second: bits 0-2, after so many reads with octets (0: at the head); bits 3-4, what a drain may read (LIMITS); bit 5, a cancel in its place; bit 6, the head leaves by itself; bit 7, chunk
 *     sizes in other forms than the shortest.
 * A step is an octet, its low three bits say which (enum what), the other five how:
 *   PIECE     a piece of the body - with chunks, a chunk - of SIZES octets
 *   PIECES    as many as the next octet says and one more, each of the first sixteen of SIZES
 *   ODD       a piece of the next octet's octets, times the five bits and one more
 *   LEAVES    what gathered goes out, but for the last octets on the wire (KEEPS), which leave with what comes next; then by the low two bits: nothing; a pause; until the reader has all that can be
 *             read, so that nothing which is sent later wakes it; a longer pause
 *   ENDS      the body's end; bit 0: with four octets behind it that belong to nothing; bit 1: in a send of its own. An input that ends ends its answer so
 *   BREAKS    the answer's, by the low two bits: the origin's FIN (over TLS without its close_notify); its reset, once the head is read; a chunk whose size is none (bit 2: in a send of its own); a TLS
 *             record that nobody can open. Where the last two cannot be, a FIN
 *   UPDATES   (TLS) a KeyUpdate, bit 0: which asks for the client's. So many in a row as a client bears (UPDATES_MOST)
 *   RECORD    (TLS) records of another length from here on
 *
 * For every input it requires:
 *   - the callbacks come as httpasm.h has them: one head, one answer for each read, one final status, nothing behind it; a plain read is answered with one octet at least, a read that asks to be filled with
 *     its whole room, or either with the end;
 *   - every octet is the body's next. A body that ended well is there whole, with its trailers; one that broke off is told as such, behind every octet that came before the break: a plain read has them all, one
 *     that asks to be filled hears of the break alone where it was not full. Two breaks take octets along that nobody has read yet: a reset, those that the origin's kernel had not sent; a chunk without a
 *     size, those that came in one receive with it;
 *   - what lies there comes to a reader who waits, without anything more being sent;
 *   - a drain ends as httpasm.h has it, by what was left, what it might read and how the answer ends; a cancel with -ECANCELED;
 *   - a connection whose answer was read to its end, or drained to it, carries the next request, but not where octets came with that end which belong to nothing; and the client closes every other one, and the
 *     last one once the origin has ended its side;
 *   - each of these within WAIT_MS.
 *
 * Nondeterministic as h2_reads.c is (threads, loopback's timing): the corpus steers, the invariants judge.
 */
#define _GNU_SOURCE                     /* accept4, memmem */
#include "tls_peer.h"
#include "streamed.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <semaphore.h>

enum {
    EXCHANGES = 4,                      /* an input's requests */
    STEPS_MOST = 100,                   /* an answer's: what follows them is the next one's */
    ROOM_MOST = 262144,                 /* the largest of ROOMS */
    BODY_MOST = 2 << 20,                /* a body's octets: past what one turn of a connection reads, sixteen inputs of 64 KiB */
    READS_MOST = 1500,                  /* and no more than so many of its reads take, */
    RECORDS_MOST = 1500,                /* nor than so many records carry */
    UPDATES_MOST = 32,                  /* KeyUpdates in a row: a client refuses more as a flood (engine.inc's TE_IGNORED_MAX) */
    MISSING = 1000,                     /* what a Content-Length names beyond the octets that come, where the answer breaks off */
    ONE_SEGMENT = 1400,                 /* octets that a send puts into one segment, whole: the client's kernel has all of them or none */
    GATHERED = 1 << 20,                 /* what gathers before it leaves by itself */
    WAIT_MS = 4000,                     /* whatever has to come comes within this */
    PATTERN = 65521                     /* the bodies' octets repeat after this many (a prime: at no edge of a record's, an input's or a read's) */
};

/* The rooms a read may have: one octet, below a TLS record, a record, and past the 64 KiB that a connection's input holds. */
static const uint32_t ROOMS[8] = { 1, 63, 777, 4096, 16384, 65536, 100000, ROOM_MOST };

/* The octets of a record. */
static const uint32_t RECORDS[4] = { 16384, 1000, 64, 5 };

/* A piece's octets: around the widths by which chunks are moved to their place (16, 32, 64 and 128), a record's, an input's, a read's. */
static const uint32_t SIZES[32] = { 1, 2, 3, 5, 8, 15, 16, 17, 31, 33, 63, 64, 65, 100, 127, 129, 255, 256, 1000, 1448, 4095, 4096, 16383, 16384, 16385, 20000, 65535, 65536, 65537, 100000, 262144, 1048576 };

/* What a drain may read of a body. */
static const uint32_t LIMITS[4] = { 0, 100, 65536, 1 << 20 };

/* The last octets on the wire that stay behind for a while: within a chunk's size and its CRLF, a record's head, its tag. */
static const uint8_t KEEPS[8] = { 0, 1, 2, 3, 5, 16, 21, 100 };

enum framing { LENGTH, CHUNKS, CLOSE, TRAILED };        /* Content-Length; chunks; the connection's end; chunks and a trailer field */
enum what { PIECE, PIECES, ODD, LEAVES, ENDS, BREAKS, UPDATES, RECORD };
enum how_it_ends { WELL, WITH_MORE, FIN, RESET, NO_CHUNK, FORGED };

/* What is owed to a request by the harness's thread, as a callback left it. */
enum owed { NOTHING, A_READ, GIVING_UP };

/* An answer as the input has it. */
static struct plan {
    enum framing framing;
    int fills, pauses, gives_up, cancels, apart, forms;
    int updates;                        /* a KeyUpdate is among its steps */
    size_t room, limit;
    unsigned after;                     /* the reads with octets behind which it gives up */
    struct step {
        enum what what;
        int how;
        unsigned times;
        size_t size;
    } steps[STEPS_MOST];
    unsigned count;
    enum how_it_ends ends;
    int by_itself;                      /* the end leaves in a send of its own */
    size_t body;                        /* the octets of its body before the end, or the break */
} plans[EXCHANGES];

/* A request, and what its callbacks said of it. Written by the client's worker and by the harness's thread, read by the origin's too, under the gate. */
static struct call {
    uint8_t *buffer;                    /* its reads' room, ROOM_MOST octets that end at an inaccessible page (made once) */
    int heads, finals;                  /* one of each */
    int error;                          /* the final one's: 0, or why */
    int dropped;                        /* given up: it may end anyhow, and have less than was sent */
    int lent, fills;                    /* a read is on its way; and it asks to be filled */
    unsigned deliveries;                /* reads that brought octets */
    size_t received;
    uint32_t trailers;                  /* that came with its end */
    enum owed owes;
    httpasm_upstream_stream *stream;    /* its body on its way; NULL past the final call */
    int connection;                     /* the number of the connection it came over; 0: none yet */
    enum strays { NONE, LATER, WITH_ITS_END } strays;   /* octets behind its answer that belong to nothing: none; some; some in one segment with its end */
} calls[EXCHANGES];
static pthread_mutex_t gate = PTHREAD_MUTEX_INITIALIZER;
static sem_t wake;                      /* posted for whatever the harness's thread has to see to, and at each end */

/* The input in flight. */
static int tls, mixed;
static size_t first_record;
static unsigned exchanges;

/* The clients: epoll's and io_uring's, each with an upstream in the clear and one over TLS. */
static httpasm_server *clients[2], *client;
static httpasm_upstream *upstreams[2][2];
static httpasm_tls13_client_config client_config;
static uint8_t client_certificate[8];

/* The bodies' octets: that of answer e at place p is pattern[(p + e * 7919) % PATTERN]; the array goes on past PATTERN, so that ROOM_MOST octets from any place lie in a row. */
static uint8_t pattern[PATTERN + ROOM_MOST];

/* body_at: answer e's body from a place on, ROOM_MOST octets of it. */
static const uint8_t *body_at(unsigned e, size_t place)
{
    return pattern + (place + e * 7919u) % PATTERN;
}

/* now: CLOCK_MONOTONIC in milliseconds. */
static int64_t now(void)
{
    return tls_peer_now_ms();
}

/* ---- The reader: the callbacks, on the client's worker. Each of these with the gate held. */

/* takes: octets of a body, which must be the next ones. */
static void takes(struct call *c, const uint8_t *octets, size_t n)
{
    const unsigned e = (unsigned)(c - calls);
    for (size_t at = 0; at < n;) {
        const size_t part = n - at < ROOM_MOST ? n - at : ROOM_MOST;
        FUZZ_CHECK(memcmp(octets + at, body_at(e, c->received), part) == 0, "answer %u: %zu octets that are not its body's at %zu", e, part, c->received);
        c->received += part;
        at += part;
    }
}

/* takes_trailers: the fields behind a body, which are the one that the origin sends. */
static void takes_trailers(struct call *c, const httpasm_field *fields, uint32_t count)
{
    FUZZ_CHECK(count == 0 || (count == 1 && fields->name_length == 3 && memcmp(fields->name, "x-t", 3) == 0 && fields->value_length == 1 && fields->value[0] == '1'), "answer %u: %u trailers, and not the origin's one",
               (unsigned)(c - calls), count);
    c->trailers = count;
}

/* ends: a request's last callback. */
static void ends(struct call *c, int error)
{
    FUZZ_CHECK(++c->finals == 1, "answer %u ended %d times", (unsigned)(c - calls), c->finals);
    c->error = error;
    c->stream = NULL;                           /* no call may name it any more */
    c->owes = NOTHING;
    sem_post(&wake);
}

/* lends: a request's next read, the last of its buffer's octets, so that a write behind them meets the inaccessible page. */
static void lends(struct call *c)
{
    const struct plan *p = &plans[c - calls];
    c->lent = 1;                                /* (first: the worker may answer before this returns, and then waits for the gate) */
    c->fills = p->fills ^ (mixed && c->deliveries % 2 == 1);
    const int answer = httpasm_upstream_read(client, c->stream, c->buffer + ROOM_MOST - p->room, p->room, c->fills ? HTTPASM_UPSTREAM_READ_FILL : 0);
    FUZZ_CHECK(answer == 0, "answer %u: a read was refused (%d)", (unsigned)(c - calls), answer);
}

/* goes_on: what a reader does behind the head, and behind a read's answer: gives up, pauses, or reads on at once. */
static void goes_on(struct call *c)
{
    const struct plan *p = &plans[c - calls];
    if (p->gives_up && c->deliveries >= p->after)
        c->owes = GIVING_UP;
    else if (p->pauses && c->deliveries % 3 == 1)
        c->owes = A_READ;
    else
        lends(c);
    if (c->owes != NOTHING)
        sem_post(&wake);
}

/* on_head: the answer's head (httpasm_upstream_head): with no stream it came whole, or failed. */
static void on_head(void *context, httpasm_upstream_stream *stream, const httpasm_client_response *response, int error)
{
    struct call *c = context;
    const unsigned e = (unsigned)(c - calls);
    pthread_mutex_lock(&gate);
    FUZZ_CHECK(++c->heads == 1 && c->finals == 0, "answer %u: its head told %d times", e, c->heads);
    FUZZ_CHECK((response != NULL) == (error == 0) && (stream == NULL || response != NULL), "answer %u: %s head and error %d", e, response ? "a" : "no", error);
    FUZZ_CHECK(response == NULL || response->head.status == 200, "answer %u: status %u", e, response->head.status);
    if (stream == NULL) {
        if (response != NULL) {
            takes(c, response->body, response->body_length);
            takes_trailers(c, response->trailers, response->trailer_count);
        }
        ends(c, error);
    } else {
        FUZZ_CHECK(response->body_length == 0, "answer %u: a body on its way, and %zu octets of it here", e, response->body_length);
        c->stream = stream;
        goes_on(c);
    }
    pthread_mutex_unlock(&gate);
}

/* on_body: a read's answer, or a body's end that no read waited for (httpasm_upstream_body). Returns 0: nothing is pushed here. */
static int on_body(void *context, const uint8_t *octets, size_t length, int status)
{
    struct call *c = context;
    const unsigned e = (unsigned)(c - calls);
    const struct plan *p = &plans[e];
    const httpasm_field *trailers;
    pthread_mutex_lock(&gate);
    FUZZ_CHECK(c->heads == 1 && c->finals == 0 && status <= 1, "answer %u: a call of its body's behind its end, or before its head, status %d", e, status);
    FUZZ_CHECK(c->lent || (octets == NULL && c->dropped && status != 0), "answer %u: nobody waited for a read's answer, status %d", e, status);
    FUZZ_CHECK(octets == NULL ? length == 0 && status != 0 : octets == c->buffer + ROOM_MOST - p->room && length <= p->room, "answer %u: a read of %zu answered with %zu octets elsewhere, status %d", e, p->room, length,
               status);
    FUZZ_CHECK(status != 0 || (c->fills ? length == p->room : length > 0), "answer %u: a read of %zu answered with %zu octets, and there are more", e, p->room, length);
    FUZZ_CHECK(status >= 0 || length == 0, "answer %u: %zu octets with the error %d", e, length, status);
    c->lent = 0;
    takes(c, octets, length);
    c->deliveries += length > 0;
    const uint32_t count = take_trailers(c->stream, status, &trailers);
    takes_trailers(c, trailers, count);
    if (status != 0)
        ends(c, status < 0 ? status : 0);
    else
        goes_on(c);
    pthread_mutex_unlock(&gate);
    return 0;
}

/* ---- The origin, on a thread of its own for each input. */

static httpasm_private_key key;
static httpasm_tls13_server_config server_config;
static uint8_t server_certificate[400];
static int listener;
static httpasm_address address;

static int fd = -1, number;             /* the connection that is spoken on, and how many there were */
static struct tls_peer peer;            /* its TLS */
static size_t record;
static uint8_t said[2048];              /* what the client said on it, and nobody has read */
static size_t said_length;
static uint8_t plain[GATHERED + ROOM_MOST + 64], wire[2 * GATHERED];    /* what gathered: not sealed yet; and on its way to the socket */
static size_t plain_length, wire_length;
static int past[4 * EXCHANGES];         /* the connections that no more is said on: their client closes them */
static unsigned past_count;

/* lets_go: nothing more is said on the connection. With closed it is closed, else its client has to. */
static void lets_go(int closed)
{
    if (fd < 0)
        return;
    if (tls)
        tls_peer_end(&peer);
    if (closed) {
        close(fd);
    } else {
        FUZZ_CHECK(past_count < sizeof past / sizeof past[0], "the client opens one connection after another");
        shutdown(fd, SHUT_WR);
        past[past_count++] = fd;
    }
    fd = -1;
    said_length = plain_length = wire_length = 0;
}

/* hears: what the client says; at its end the connection is gone. */
static void hears(void)
{
    const ssize_t n = tls ? recv(fd, peer.in + peer.have, sizeof peer.in - peer.have, MSG_DONTWAIT) : recv(fd, said + said_length, sizeof said - said_length, MSG_DONTWAIT);
    if (n > 0 && tls) {
        peer.have += (size_t)n;
        tls_peer_take(&peer, said, &said_length, sizeof said);
    } else if (n > 0) {
        said_length += (size_t)n;
    } else if (n == 0 || (errno != EAGAIN && errno != EINTR)) {
        lets_go(1);
    }
}

/* sends: the first octets of the wire leave. The client may be gone: then so is the connection. */
static void sends(size_t n)
{
    size_t at = 0;
    for (int64_t since = now(); at < n && fd >= 0;) {
        const ssize_t w = send(fd, wire + at, n - at, MSG_NOSIGNAL | MSG_DONTWAIT);
        if (w > 0) {
            at += (size_t)w;
            since = now();
        } else if (errno == EAGAIN) {
            struct pollfd p = { fd, POLLIN | POLLOUT, 0 };
            FUZZ_CHECK(now() - since < WAIT_MS, "nobody has read the connection for %d ms", WAIT_MS);
            if (poll(&p, 1, 100) > 0 && (p.revents & ~POLLOUT) != 0)
                hears();
        } else if (errno != EINTR) {
            lets_go(1);
        }
    }
    if (fd >= 0) {
        memmove(wire, wire + n, wire_length - n);
        wire_length -= n;
    }
}

/* seals: what gathered goes onto the wire, in records over TLS. (More than the wire holds sends what lies there.) */
static void seals(void)
{
    size_t at = 0;
    while (fd >= 0 && (at < plain_length || tls)) {
        const uint8_t *out = plain;
        size_t n = plain_length;
        if (tls) {
            if (at < plain_length) {
                const int64_t taken = httpasm_tls13_send(&peer.c, plain + at, plain_length - at < record ? plain_length - at : record);
                FUZZ_CHECK(taken >= 0, "the origin's TLS has failed");
                at += (size_t)taken;
            }
            n = httpasm_tls13_output(&peer.c, &out);
            if (n == 0)
                break;
        } else {
            at = n;
        }
        if (n > sizeof wire - wire_length)
            sends(wire_length);
        if (fd < 0)
            return;
        memcpy(wire + wire_length, out, n);
        wire_length += n;
        if (tls)
            httpasm_tls13_output_done(&peer.c, n);
    }
    plain_length = 0;
}

/* leaves: what gathered goes out, but for the last octets, which wait on the wire for what comes next. */
static void leaves(size_t keeps)
{
    seals();
    if (wire_length > keeps)
        sends(wire_length - keeps);
}

/* gathers: octets of an answer, behind what gathered. */
static void gathers(const void *octets, size_t n)
{
    if (n > sizeof plain - plain_length)
        leaves(0);
    if (fd < 0)
        return;
    memcpy(plain + plain_length, octets, n);
    plain_length += n;
}

/* gathers_piece: a piece of answer e's body from a place on, a chunk with chunks, whose size is written in one of five forms (RFC 9112 7.1). */
static void gathers_piece(unsigned e, size_t place, size_t n)
{
    static const char *const forms[] = { "%zx\r\n", "%zX\r\n", "%08zx\r\n", "%zx;a=b\r\n", "%zx ;a=\"b;\\\"c\"\r\n" };
    const int chunked = plans[e].framing == CHUNKS || plans[e].framing == TRAILED;
    char size[48];
    if (chunked)
        gathers(size, (size_t)snprintf(size, sizeof size, forms[plans[e].forms ? (place + n) % 5 : 0], n));
    for (size_t at = 0; at < n;) {
        const size_t part = n - at < ROOM_MOST ? n - at : ROOM_MOST;
        gathers(body_at(e, place + at), part);
        at += part;
    }
    if (chunked)
        gathers("\r\n", 2);
}

/* has_all: whether a reader has every octet that it can be told of, when n have come: all of them, or its read waits to be filled and the rest is not enough. With the gate held. */
static int has_all(const struct plan *p, const struct call *c, size_t n)
{
    return c->received == n || (c->fills && c->received < n && n - c->received < p->room);
}

/* arrives: waits until the reader has every octet of n that it can be told of, or gave up. Nothing is said meanwhile: who waits on has been forgotten. */
static void arrives(unsigned e, size_t n)
{
    const struct plan *p = &plans[e];
    for (const int64_t since = now();; usleep(20)) {
        pthread_mutex_lock(&gate);
        const struct call *c = &calls[e];
        const int there = (c->heads != 0 && (n == 0 || (c->lent && has_all(p, c, n)))) || c->finals != 0 || c->dropped;
        const size_t received = c->received;
        const int fills = c->fills;
        pthread_mutex_unlock(&gate);
        if (there)
            return;
        FUZZ_CHECK(now() - since < WAIT_MS, "answer %u: %zu octets have come, and the reader, whose read has room for %zu%s, waits with %zu", e, n, p->room, fills ? " and asks to be filled" : "", received);
    }
}

/* accepts: the client's next connection, with its handshake over TLS. */
static void accepts(void)
{
    const int one = 1;
    fd = accept4(listener, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
    if (fd < 0)
        return;
    number++;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
    if (tls) {
        memset(&peer.c, 0, sizeof peer.c);
        peer.have = 0;
        peer.connected = peer.closed = peer.failed = 0;
        peer.fd = fd;
        peer.memory = malloc(server_config.memory);
        FUZZ_CHECK(peer.memory != NULL && httpasm_tls13_server_init(&peer.c, &server_config, peer.memory, server_config.memory) == 0, "the origin's TLS");
        FUZZ_CHECK(tls_peer_handshake(&peer, now() + WAIT_MS, said, &said_length, sizeof said) == 0, "no handshake came of a connection");
    }
}

/* comes: request e, on the connection that is there or on another one. */
static void comes(unsigned e)
{
    char line[32];
    const size_t n = (size_t)snprintf(line, sizeof line, "GET /%u HTTP/1.1\r\n", e);
    const uint8_t *end = NULL;
    for (const int64_t since = now(); fd < 0 || (end = memmem(said, said_length, "\r\n\r\n", 4)) == NULL;) {
        struct pollfd p[2] = { { listener, POLLIN, 0 }, { fd, POLLIN, 0 } };
        FUZZ_CHECK(now() - since < WAIT_MS, "request %u never came", e);
        if (poll(p, 2, 100) <= 0)
            continue;
        if (fd >= 0 && p[1].revents != 0) {
            hears();
        } else if (p[0].revents != 0) {
            lets_go(0);                         /* (its client has given it up, and closes it: judged below) */
            accepts();
        }
    }
    FUZZ_CHECK(said_length >= n && memcmp(said, line, n) == 0 && end + 4 == said + said_length, "another request than the due one, %u: %.*s", e, (int)(said_length < 60 ? said_length : 60), (const char *)said);
    said_length = 0;
    pthread_mutex_lock(&gate);
    calls[e].connection = number;
    pthread_mutex_unlock(&gate);
}

/* finishes: the end of answer e's body, or what breaks it off, behind sent octets of it. */
static void finishes(unsigned e, size_t sent)
{
    static const struct linger at_once = { 1, 0 };
    const struct plan *p = &plans[e];
    const int chunked = p->framing == CHUNKS || p->framing == TRAILED;
    if ((p->ends > WITH_MORE && p->ends != NO_CHUNK) || p->by_itself)
        leaves(0);
    if (fd < 0)
        return;
    switch (p->ends) {
    case WELL:
    case WITH_MORE: {
        /* (Behind a Content-Length's last octet nothing may leave later than that one: the client may have sent its next request by then, and no client could tell whose the octets are.) */
        const int strays = p->ends == WITH_MORE && (chunked || plain_length + wire_length > 0);
        if (chunked)
            gathers(p->framing == TRAILED ? "0\r\nx-t: 1\r\n\r\n" : "0\r\n\r\n", p->framing == TRAILED ? 13 : 5);
        if (strays) {
            gathers("more", 4);
            seals();
            pthread_mutex_lock(&gate);
            /* (What lies on the wire of a Content-Length's answer may be a KeyUpdate behind its end.) */
            calls[e].strays = wire_length <= ONE_SEGMENT && !(p->framing == LENGTH && p->updates) ? WITH_ITS_END : LATER;
            pthread_mutex_unlock(&gate);
        }
        if (p->framing == CLOSE && tls) {
            leaves(0);
            if (fd >= 0)
                httpasm_tls13_close(&peer.c);
        }
        leaves(0);
        if (p->framing == CLOSE)
            lets_go(0);
        return;
    }
    case FIN:
        break;
    case RESET:
        for (const int64_t since = now();; usleep(20)) {        /* (one that comes before the head may have the request sent again) */
            pthread_mutex_lock(&gate);
            const int there = calls[e].heads != 0;
            pthread_mutex_unlock(&gate);
            if (there)
                break;
            FUZZ_CHECK(now() - since < WAIT_MS, "answer %u: its head has come, and is not told", e);
        }
        setsockopt(fd, SOL_SOCKET, SO_LINGER, &at_once, sizeof at_once);
        lets_go(1);
        return;
    case NO_CHUNK:
        gathers("no size\r\n", 9);
        leaves(0);
        break;
    case FORGED:
        gathers(body_at(e, sent), 16);
        FUZZ_CHECK(httpasm_tls13_send(&peer.c, plain, plain_length) == (int64_t)plain_length, "the origin's TLS has failed");
        plain_length = 0;
        leaves(1);
        if (fd < 0)
            return;
        wire[0] ^= 1;                                           /* (the last octet of the record's tag) */
        leaves(0);
        break;
    }
    lets_go(0);
}

/* answers: answer e, step by step, for as long as the client is there. */
static void answers(unsigned e)
{
    const struct plan *p = &plans[e];
    char head[96];
    size_t sent = 0;
    record = first_record;
    const int n = p->framing == LENGTH ? snprintf(head, sizeof head, "HTTP/1.1 200 OK\r\nContent-Length: %zu\r\n\r\n", p->body + (p->ends > WITH_MORE ? MISSING : 0))
        : snprintf(head, sizeof head, "HTTP/1.1 200 OK\r\n%s\r\n", p->framing == CLOSE ? "Connection: close\r\n" : "Transfer-Encoding: chunked\r\n");
    gathers(head, (size_t)n);
    if (p->apart) {
        leaves(0);
        usleep(50);
    }
    for (unsigned i = 0; i < p->count && fd >= 0; i++) {
        const struct step *s = &p->steps[i];
        switch (s->what) {
        case PIECE:
        case PIECES:
        case ODD:
            for (unsigned k = 0; k < s->times; k++, sent += s->size)
                gathers_piece(e, sent, s->size);
            break;
        case LEAVES:
            leaves(KEEPS[s->how >> 2]);
            if ((s->how & 3) == 2 && s->how >> 2 == 0 && fd >= 0)
                arrives(e, sent);
            else if ((s->how & 3) != 0)
                usleep((s->how & 3) == 1 ? 50 : 500);
            break;
        case UPDATES:
            leaves(0);
            if (tls && fd >= 0)
                httpasm_tls13_key_update(&peer.c, s->how & 1);  /* (refused while an earlier one waits for its answer) */
            break;
        case RECORD:
            leaves(0);
            record = RECORDS[s->how & 3];
            break;
        case ENDS:
        case BREAKS:
            break;                              /* (never among the steps) */
        }
    }
    if (fd >= 0)
        finishes(e, sent);
}

/* origin_main: one input's origin: its answers, and then its end of every connection, which the client answers with its own. */
static void *origin_main(void *unused)
{
    (void)unused;
    for (unsigned e = 0; e < exchanges; e++) {
        comes(e);
        answers(e);
    }
    lets_go(0);
    for (unsigned i = 0; i < past_count; i++) {
        uint8_t rest[4096];
        for (const int64_t since = now();;) {
            struct pollfd p = { past[i], POLLIN, 0 };
            FUZZ_CHECK(now() - since < WAIT_MS, "the client leaves a connection open that the origin has ended");
            if (poll(&p, 1, 100) <= 0)
                continue;
            const ssize_t n = recv(past[i], rest, sizeof rest, MSG_DONTWAIT);
            if (n == 0 || (n < 0 && errno != EAGAIN && errno != EINTR))
                break;
        }
        close(past[i]);
    }
    past_count = 0;
    return NULL;
}

/* ---- The harness's thread. */

/* reads_plan: the next answer of the input. Returns where the one behind it begins. */
static size_t reads_plan(struct plan *p, const uint8_t *data, size_t at, size_t size)
{
    size_t octets = first_record, records = 0;  /* a record's, and how many of them the answer has taken by now */
    unsigned in_a_row = 0;                      /* KeyUpdates */
    const uint8_t a = at < size ? data[at++] : 0, b = at < size ? data[at++] : 0;
    memset(p, 0, sizeof *p);
    p->framing = (enum framing)(a & 3);
    p->room = ROOMS[a >> 2 & 7];
    p->fills = a >> 5 & 1;
    p->pauses = a >> 6 & 1;
    p->gives_up = a >> 7;
    p->after = b & 7;
    p->limit = LIMITS[b >> 3 & 3];
    p->cancels = b >> 5 & 1;
    p->apart = b >> 6 & 1;
    p->forms = b >> 7;
    p->ends = WELL;
    while (at < size && p->count < STEPS_MOST) {
        struct step *s = &p->steps[p->count];
        const uint8_t octet = data[at++];
        *s = (struct step){ .what = (enum what)(octet & 7), .how = octet >> 3, .times = 1 };
        if (s->what == ENDS) {
            p->ends = s->how & 1 && p->framing != CLOSE ? WITH_MORE : WELL;
            p->by_itself = s->how >> 1 & 1;
            break;
        }
        if (s->what == BREAKS) {
            static const enum how_it_ends breaks[4] = { FIN, RESET, NO_CHUNK, FORGED };
            p->ends = breaks[s->how & 3];
            p->by_itself = s->how >> 2 & 1;
            if ((p->ends == NO_CHUNK && (p->framing == LENGTH || p->framing == CLOSE)) || (p->ends == FORGED && !tls))
                p->ends = FIN;
            if (p->ends == FIN && p->framing == CLOSE && !tls)
                p->ends = WELL;                 /* (that is how such a body ends) */
            break;
        }
        if (s->what <= ODD) {
            const uint8_t more = s->what != PIECE && at < size ? data[at++] : 0;
            s->size = s->what == ODD ? (size_t)more * (size_t)(s->how + 1) : SIZES[s->what == PIECES ? s->how & 15 : s->how];
            s->times = s->what == PIECES ? more + 1u : 1;
            /* What is too much for a body, its reads or its records is left out, whole. */
            const size_t all = s->size * s->times, most = READS_MOST * p->room < BODY_MOST ? READS_MOST * p->room : BODY_MOST;
            const size_t more_records = tls ? (all + 12 * s->times) / octets + 1 : 0;
            if (all == 0 || p->body + all > most || records + more_records > RECORDS_MOST)
                continue;
            p->body += all;
            records += more_records;
            in_a_row = 0;
        }
        if (s->what == UPDATES) {
            if (++in_a_row > UPDATES_MOST)
                continue;
            p->updates = 1;
        }
        if (s->what == RECORD)
            octets = RECORDS[s->how & 3];
        p->count++;
    }
    return at;
}

/* attends: request e is seen to its end: reads lent, and what is given up drained or cancelled, as its callbacks ask. */
static void attends(unsigned e)
{
    struct call *c = &calls[e];
    const struct plan *p = &plans[e];
    for (;;) {
        int answer = 0;
        pthread_mutex_lock(&gate);              /* (every call on a stream is made under the lock that its last callback takes) */
        const enum owed owes = c->owes;
        c->owes = NOTHING;
        if (owes == A_READ) {
            lends(c);
        } else if (owes == GIVING_UP) {
            c->dropped = 1;
            answer = p->cancels ? httpasm_upstream_cancel(client, c) : httpasm_upstream_drain(client, c->stream, p->limit, WAIT_MS / 2);
        }
        FUZZ_CHECK(answer == 0, "answer %u: it cannot be given up (%d)", e, answer);
        const int ended = c->finals != 0;
        pthread_mutex_unlock(&gate);
        if (ended)
            return;
        struct timespec deadline;
        clock_gettime(CLOCK_REALTIME, &deadline);
        deadline.tv_sec += WAIT_MS / 1000 + 1;  /* (the origin's own checks, which say more, come first) */
        while (sem_timedwait(&wake, &deadline) != 0)
            FUZZ_CHECK(errno == EINTR, "answer %u: nothing has happened for %d ms: %zu octets of %zu in %u reads", e, WAIT_MS + 1000, c->received, p->body, c->deliveries);
    }
}

/* breaks_so: whether an error is what a break is told as: the connection's end, a rule of HTTP/1.1's, or TLS's alert. */
static int breaks_so(enum how_it_ends ends, int error)
{
    switch (ends) {
    case FIN:
    case RESET:
        return error == -ECONNRESET;
    case NO_CHUNK:
        return error <= -HTTPASM_ERROR_RULE && error > -HTTPASM_ERROR_RULE - 0x100;
    case FORGED:
        return error <= -HTTPASM_ERROR_TLS_ALERT && error > -HTTPASM_ERROR_TLS_ALERT - 0x200;
    default:
        return 0;
    }
}

/* given_up_so: whether an answer that its reader gave up ended as httpasm_upstream_cancel's and _drain's words have it. */
static int given_up_so(const struct plan *p, const struct call *c)
{
    const size_t left = p->body - c->received;
    if (p->cancels)
        return c->error == -ECANCELED;
    if (breaks_so(p->ends, c->error))           /* (met by the drain, or already with the octets that the last read got: then it is told whatever is left) */
        return 1;
    if (p->framing == CLOSE)
        return c->error == -ECANCELED;          /* (nothing to keep) */
    if (p->ends <= WITH_MORE)
        return c->error == (left <= p->limit ? 0 : -EMSGSIZE);
    return c->error == -EMSGSIZE && (left + (p->framing == LENGTH ? MISSING : 0) > p->limit);
}

/* judges: how an answer ended, against what the origin said, and which connection its request came over. */
static void judges(unsigned e)
{
    const struct plan *p = &plans[e];
    const struct call *c = &calls[e];
    if (e > 0 && calls[e - 1].strays == LATER)
        return;                                 /* (octets that belonged to nothing may have been this request's answer: then it failed) */
    if (c->dropped) {
        FUZZ_CHECK(c->received <= p->body && given_up_so(p, c), "answer %u, given up by a %s, ends with %d behind %zu octets of %zu", e, p->cancels ? "cancel" : "drain", c->error, c->received, p->body);
    } else if (p->ends <= WITH_MORE) {
        FUZZ_CHECK(c->error == 0 && c->received == p->body && c->trailers == (p->framing == TRAILED), "answer %u ended with %d, %zu octets of %zu and %u trailers, and nothing was wrong with it", e, c->error, c->received, p->body,
                   c->trailers);
    } else {
        FUZZ_CHECK(breaks_so(p->ends, c->error), "answer %u broke off behind %zu octets, and ended with %d behind %zu", e, p->body, c->error, c->received);
        FUZZ_CHECK(p->ends == RESET || p->ends == NO_CHUNK ? c->received <= p->body : has_all(p, c, p->body), "answer %u, reads of %zu: it broke off (%d) behind %zu octets, and %zu were read", e, p->room,
                   c->error, p->body, c->received);
    }
    if (e + 1 == exchanges || c->error != 0 || p->framing == CLOSE)
        return;
    const int same = calls[e + 1].connection == c->connection;
    if (c->strays == WITH_ITS_END)
        FUZZ_CHECK(!same, "octets that belong to nothing came with the end of answer %u, and the next request went over the same connection", e);
    else if (c->strays == NONE && !(p->updates && p->framing == LENGTH))    /* (a KeyUpdate behind a Content-Length's last octet comes to a connection that idles by then) */
        FUZZ_CHECK(same, "answer %u ended well over connection %d, and the next request came over connection %d", e, c->connection, calls[e + 1].connection);
}

/* set_up: once: the bodies' octets, the reads' rooms, the origin's listener and its TLS, and the clients with their upstreams. */
static void set_up(void)
{
    static const uint8_t protocols[] = "\x08http/1.1";
    uint32_t x = 1;
    for (size_t i = 0; i < PATTERN; i++) {
        x = x * 1103515245u + 12345u;
        pattern[i] = (uint8_t)(x >> 16);
    }
    for (size_t i = PATTERN; i < sizeof pattern; i++)
        pattern[i] = pattern[i - PATTERN];
    for (unsigned e = 0; e < EXCHANGES; e++) {
        uint8_t *map = mmap(NULL, ROOM_MOST + FUZZ_PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        FUZZ_CHECK(map != MAP_FAILED && mprotect(map + ROOM_MOST, FUZZ_PAGE, PROT_NONE) == 0, "a read's room");
        calls[e].buffer = map;
    }
    sem_init(&wake, 0, 0);
    listener = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    socklen_t length = sizeof a;
    FUZZ_CHECK(listener >= 0 && bind(listener, (struct sockaddr *)&a, sizeof a) == 0 && listen(listener, 64) == 0 && getsockname(listener, (struct sockaddr *)&a, &length) == 0, "the listener");
    address.family = AF_INET;
    address.port = ntohs(a.sin_port);
    address.address[0] = 127;
    address.address[3] = 1;
    tls_peer_server_config(&server_config, &key, server_certificate, sizeof server_certificate, protocols, sizeof protocols - 1);
    tls_peer_client_config(&client_config, client_certificate, sizeof client_certificate, protocols, sizeof protocols - 1);
    for (int ring = 0; ring < 2; ring++) {
        httpasm_server_options o;
        int error = 0;
        memset(&o, 0, sizeof o);
        o.flags = HTTPASM_SERVER_NO_LISTEN | (ring ? HTTPASM_SERVER_URING : 0);
        o.workers = 1;
        clients[ring] = httpasm_server_create(&o, &error);
        if (clients[ring] == NULL || httpasm_server_start(clients[ring]) != 0) {
            FUZZ_CHECK(ring, "the client's server: %d", error);
            clients[ring] = clients[0];         /* (no io_uring here) */
        }
        for (int over = 0; over < 2; over++) {  /* (its own two, for servers that share one share its counts of idle connections) */
            httpasm_upstream_member member;
            httpasm_upstream_options u;
            memset(&member, 0, sizeof member);
            member.address = address;
            member.flags = over ? HTTPASM_UPSTREAM_MEMBER_TLS : HTTPASM_UPSTREAM_MEMBER_PLAIN;
            memset(&u, 0, sizeof u);
            u.members = &member;
            u.member_count = 1;
            u.tls = over ? &client_config : NULL;
            u.flags = HTTPASM_UPSTREAM_FAIL_FAST;                               /* (HttpAsmHandler's: no member rests for what one input did) */
            u.response_timeout_ms = u.keepalive_ms = 60000;                     /* (a wait without an end is this harness's to find, by name) */
            upstreams[ring][over] = httpasm_upstream_create(&u, &error);
            FUZZ_CHECK(upstreams[ring][over] != NULL, "an upstream: %d", error);
        }
    }
}

/* LLVMFuzzerTestOneInput: an input, as this file's head describes it. */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static int ready;
    if (!ready) {
        set_up();
        ready = 1;
    }
    if (size < 3)
        return 0;
    const int ring = data[0] >> 1 & 1;
    tls = data[0] & 1;
    mixed = data[0] >> 6 & 1;
    client = clients[ring];
    exchanges = 1 + (data[0] >> 2 & 3);
    first_record = RECORDS[data[0] >> 4 & 3];
    size_t at = 1;
    for (unsigned e = 0; e < exchanges; e++) {
        at = reads_plan(&plans[e], data, at, size);
        memset(&calls[e].heads, 0, sizeof calls[e] - offsetof(struct call, heads));
    }
    while (sem_trywait(&wake) == 0)
        ;                                       /* (what the last input's requests left) */
    number = 0;
    pthread_t thread;
    FUZZ_CHECK(pthread_create(&thread, NULL, origin_main, NULL) == 0, "the origin's thread");
    for (unsigned e = 0; e < exchanges; e++) {
        char target[8];
        httpasm_request r;
        memset(&r, 0, sizeof r);
        r.method = (const uint8_t *)"GET";
        r.method_length = 3;
        r.target = (const uint8_t *)target;
        r.target_length = (uint32_t)snprintf(target, sizeof target, "/%u", e);
        r.authority = (const uint8_t *)"fuzz.test";
        r.authority_length = 9;
        const int posted = httpasm_upstream_post_streamed(client, upstreams[ring][tls], &r, NULL, 0, HTTPASM_UPSTREAM_STREAM_PULL, on_head, on_body, &calls[e]);
        FUZZ_CHECK(posted == 0, "the post of request %u: %d", e, posted);
        attends(e);
    }
    pthread_join(thread, NULL);
    for (unsigned e = 0; e < exchanges; e++)
        judges(e);
    return 0;
}
