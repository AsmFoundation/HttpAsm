/*
 * h2_client.c - fuzzes the upstream client's HTTP/2 (uh2.asm: M5's client, C3d step 3) end to end: a server thread in
 * this process accepts the client's connection, reads its preface (the 24-octet magic, its SETTINGS and WINDOW_UPDATE)
 * and its request's HEADERS, then answers with the input's octets - after a SETTINGS of its own unless the input's first
 * octet says it carries its own - and half-closes, reading until the client closes. The client: a server of one worker
 * that never listens (HTTPASM_SERVER_NO_LISTEN), one upstream of one H2C member, one GET posted (httpasm_upstream_post).
 * A client that misreads a hostile server's frames - their sizes, padding, CONTINUATION, HPACK - answers its caller
 * with what the server never said; one that hangs, crashes or calls done() twice is one a server can attack.
 *
 * The input: its first octet's bit 0 set says the rest carries the server's preface itself (its first frame must then
 * be SETTINGS, or the client refuses); clear, the harness sends an empty SETTINGS first. The rest: the server's octets,
 * sent in reads cut where the input's hash says (fuzz_cuts), as a connection would see them.
 *
 * For every input it requires:
 *   - done() exactly once (a second call aborts), within 4 s;
 *   - every connection the client opened closed by the client once the server's half-close came (a client that keeps
 *     a dead connection is a leak);
 *   - an answer done() takes (0) agrees with an independent reading of the octets sent: their frames walked here - each
 *     whole (9-octet header, payload), PADDED's pad length within the payload -, every HEADERS and CONTINUATION block
 *     decoded in order by nghttp2's inflater (1.71.0, the pinned sources hpack_nghttp2.c compiles: an implementation
 *     written apart from HttpAsm's), stream 1's interim heads skipped: the final head's :status and its fields in order,
 *     the body the DATA of stream 1 less padding, the trailers - all ending with END_STREAM on stream 1 before any
 *     frame the walk finds broken;
 *   - a failure (< 0) is not judged against the octets: the client's rules are many, and a harness that knew them all
 *     would be a second client. The sanitizers, the single done() and the closes guard it.
 * HttpAsm runs at the best tier the CPU has.
 */
#include "fuzz.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <nghttp2/nghttp2.h>
#include <poll.h>
#include <pthread.h>
#include <semaphore.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

/* The answer's records the done() copies: the head's fields and the trailers (the client takes up to its limits;
 * past them it fails the request, which the oracle does not judge). */
enum { MAX_FIELDS = 128, MAX_TEXT = 256 * 1024, MAX_BODY = FUZZ_MAX };

/* A field as copied out of done() or decoded by nghttp2: offsets into a text arena. */
struct field {
    uint32_t name, name_length, value, value_length;
};

/* What done() took, copied (its pointers are valid only during the call). */
static struct {
    int calls;                          /* done() calls for the input in flight (a second aborts) */
    int error;
    unsigned status;
    struct field fields[MAX_FIELDS], trailers[MAX_FIELDS];
    unsigned field_count, trailer_count;
    uint8_t text[MAX_TEXT];
    size_t text_used;
    uint8_t body[MAX_BODY];
    size_t body_length;
    int overflow;                       /* more than these records hold: the oracle skips the input */
} got;

static sem_t done_sem;

/* copy_text: octets into got.text; the offset, or UINT32_MAX when the arena is full (got.overflow set). */
static uint32_t copy_text(const uint8_t *octets, uint32_t n)
{
    if (got.text_used + n > MAX_TEXT) {
        got.overflow = 1;
        return UINT32_MAX;
    }
    memcpy(got.text + got.text_used, octets, n);
    uint32_t at = (uint32_t)got.text_used;
    got.text_used += n;
    return at;
}

/* copy_fields: a list of the library's fields into one of got's (count clipped, overflow marked). */
static unsigned copy_fields(const httpasm_field *from, uint32_t n, struct field *to)
{
    if (n > MAX_FIELDS) {
        got.overflow = 1;
        n = MAX_FIELDS;
    }
    for (uint32_t i = 0; i < n; i++) {
        to[i].name = copy_text(from[i].name, from[i].name_length);
        to[i].name_length = from[i].name_length;
        to[i].value = copy_text(from[i].value, from[i].value_length);
        to[i].value_length = from[i].value_length;
    }
    return n;
}

/* on_done: the post's answer, on the worker: copied, counted, the waiting fuzzer woken. A second call for one input is
 * the finding this harness exists for. */
static void on_done(void *context, httpasm_exchange *exchange, const httpasm_client_response *response, int error)
{
    (void)context;
    (void)exchange;
    FUZZ_CHECK(++got.calls == 1, "done() called %d times for one request", got.calls);
    got.error = error;
    if (error == 0 && response != NULL) {
        got.status = response->head.status;
        got.field_count = copy_fields(response->head.fields, response->head.field_count, got.fields);
        got.trailer_count = copy_fields(response->trailers, response->trailer_count, got.trailers);
        if (response->body_length > MAX_BODY)
            got.overflow = 1;
        else {
            memcpy(got.body, response->body, response->body_length);
            got.body_length = response->body_length;
        }
    }
    sem_post(&done_sem);
}

/* documented: whether a request's end is one httpasm.h names for it over HTTP/2. An error code that ended it is the server's, any number at
 * all, or the client's own for a rule the server broke: PROTOCOL_ERROR, FLOW_CONTROL_ERROR, FRAME_SIZE_ERROR, COMPRESSION_ERROR or
 * ENHANCE_YOUR_CALM. */
static int documented(int error)
{
    if (error <= -HTTPASM_ERROR_STREAM_RESET) {
        int whose = -error & ~HTTPASM_ERROR_CODE_OTHER, code = -error & HTTPASM_ERROR_CODE_OTHER;
        return whose == HTTPASM_ERROR_STREAM_RESET || whose == HTTPASM_ERROR_CONNECTION_ENDED
            || (whose == HTTPASM_ERROR_PROTOCOL && (code == 0x1 || code == 0x3 || code == 0x6 || code == 0x9 || code == 0xb));
    }
    return error == 0 || error == -EAGAIN || error == -ECONNRESET || error == -EPIPE || error == -ETIMEDOUT || error == -EMSGSIZE
        || error == -ENOMEM || error == -HTTPASM_ERROR_HTTP11_REQUIRED
        || (error < -HTTPASM_ERROR_RULE && error > -(HTTPASM_ERROR_RULE + 0x1000))
        || (error < -HTTPASM_ERROR_CONNECT && error > -(HTTPASM_ERROR_CONNECT + 4096));
}

/* ---- the server thread */

static int listener;
static uint16_t port;
/* The octets the server sends for the input in flight (the harness's SETTINGS first, unless the input carries its own),
 * and where they are cut into writes. */
static uint8_t sent[FUZZ_MAX + 16];
static size_t sent_length;
static size_t cuts[8], cut_count;
/* Set once done() came: the server thread stops taking connections (a GOAWAY's retry may have dialled anew). */
static volatile int answered;
/* Connections the client left open past the server's half-close (the leak check). */
static int unclosed;

/* read_full: n octets from fd within the deadline (poll in steps); 1 when read, 0 at EOF or the deadline. */
static int read_full(int fd, uint8_t *out, size_t n, int ms)
{
    size_t got_n = 0;
    while (got_n < n) {
        struct pollfd p = { fd, POLLIN, 0 };
        if (poll(&p, 1, ms) <= 0)
            return 0;
        ssize_t r = recv(fd, out + got_n, n - got_n, 0);
        if (r <= 0)
            return 0;
        got_n += (size_t)r;
    }
    return 1;
}

/* serve_one: one connection: the client's preface and request read (up to its HEADERS on stream 1), the input sent in
 * its cuts, the half-close, then reads until the client closes (counted as unclosed when it does not within 3 s). */
static void serve_one(int fd)
{
    uint8_t buffer[16384 + 9];
    if (!read_full(fd, buffer, 24, 2000))
        goto out;                       /* no preface: the client gave up (a dial the fuzzer's end raced) */
    for (;;) {
        if (!read_full(fd, buffer, 9, 2000))
            goto out;
        size_t length = (size_t)buffer[0] << 16 | (size_t)buffer[1] << 8 | buffer[2];
        uint8_t type = buffer[3], flags = buffer[4];
        uint32_t stream = ((uint32_t)buffer[5] << 24 | (uint32_t)buffer[6] << 16 | (uint32_t)buffer[7] << 8 | buffer[8]) & 0x7fffffffu;
        if (length > 16384 || !read_full(fd, buffer + 9, length, 2000))
            goto out;
        if ((type == 1 || type == 9) && stream == 1 && (flags & 0x4))
            break;                      /* the request's head ended (a GET: END_STREAM with it) */
    }
    size_t at = 0;
    for (size_t k = 0; k <= cut_count; k++) {
        size_t end = k < cut_count ? cuts[k] : sent_length;
        while (at < end) {
            ssize_t w = send(fd, sent + at, end - at, MSG_NOSIGNAL);
            if (w <= 0)
                goto drain;             /* the client closed early: what it read decides */
            at += (size_t)w;
        }
    }
drain:
    shutdown(fd, SHUT_WR);
    for (;;) {
        struct pollfd p = { fd, POLLIN, 0 };
        int ready = poll(&p, 1, 3000);
        if (ready <= 0) {
            unclosed++;
            break;
        }
        ssize_t r = recv(fd, buffer, sizeof buffer, 0);
        if (r <= 0)
            break;                      /* the client's close (or its reset: either ends it) */
    }
out:
    close(fd);
}

/* server_main: connections taken until done() came (a retry after GOAWAY dials again: it gets the same octets). */
static void *server_main(void *unused)
{
    (void)unused;
    while (!answered) {
        struct pollfd p = { listener, POLLIN, 0 };
        if (poll(&p, 1, 20) <= 0)
            continue;
        int fd = accept(listener, NULL, NULL);
        if (fd < 0)
            continue;
        serve_one(fd);
    }
    return NULL;
}

/* ---- the independent reading */

/* What the walk read, in got's form. */
static struct {
    int complete, broken;
    unsigned status;
    struct field fields[MAX_FIELDS], trailers[MAX_FIELDS];
    unsigned field_count, trailer_count;
    uint8_t text[MAX_TEXT];
    size_t text_used;
    uint8_t body[MAX_BODY];
    size_t body_length;
    int overflow;
} want;

/* want_text: octets into want.text (overflow marked when full). */
static uint32_t want_text(const uint8_t *octets, size_t n)
{
    if (want.text_used + n > MAX_TEXT) {
        want.overflow = 1;
        return UINT32_MAX;
    }
    memcpy(want.text + want.text_used, octets, n);
    uint32_t at = (uint32_t)want.text_used;
    want.text_used += n;
    return at;
}

/* decode_block: one gathered header block through nghttp2's inflater (every block, in order: the dynamic table is the
 * connection's). For stream 1: an interim head (1xx) is dropped; the first final head's :status and fields kept; a
 * block after it, the trailers. Returns 0, or -1 when nghttp2 refused the block (the walk is broken there). */
static int decode_block(nghttp2_hd_inflater *inflater, const uint8_t *block, size_t length, uint32_t stream, int *head_seen)
{
    struct field list[MAX_FIELDS];
    unsigned count = 0;
    int status = -1;
    const uint8_t *in = block;
    size_t left = length;
    for (;;) {
        nghttp2_nv nv;
        int flags = 0;
        nghttp2_ssize used = nghttp2_hd_inflate_hd3(inflater, &nv, &flags, in, left, 1);
        if (used < 0)
            return -1;
        in += used;
        left -= (size_t)used;
        if (flags & NGHTTP2_HD_INFLATE_EMIT) {
            if (nv.namelen == 7 && memcmp(nv.name, ":status", 7) == 0 && nv.valuelen == 3)
                status = (nv.value[0] - '0') * 100 + (nv.value[1] - '0') * 10 + (nv.value[2] - '0');
            else if (nv.namelen > 0 && nv.name[0] != ':') {
                if (count == MAX_FIELDS)
                    want.overflow = 1;
                else {
                    list[count].name = want_text(nv.name, nv.namelen);
                    list[count].name_length = (uint32_t)nv.namelen;
                    list[count].value = want_text(nv.value, nv.valuelen);
                    list[count].value_length = (uint32_t)nv.valuelen;
                    count++;
                }
            }
        }
        if (flags & NGHTTP2_HD_INFLATE_FINAL) {
            nghttp2_hd_inflate_end_headers(inflater);
            break;
        }
        if (used == 0 && left == 0)
            return -1;                  /* no progress and nothing left, without FINAL: a block cut short */
    }
    if (stream != 1)
        return 0;
    if (!*head_seen) {
        if (status >= 100 && status < 200)
            return 0;                   /* an interim head: skipped, as the client skips it */
        want.status = status < 0 ? 0 : (unsigned)status;
        memcpy(want.fields, list, sizeof list[0] * count);
        want.field_count = count;
        *head_seen = 1;
    } else {
        memcpy(want.trailers, list, sizeof list[0] * count);
        want.trailer_count = count;
    }
    return 0;
}

/* walk: the octets sent, frame by frame, to stream 1's END_STREAM (want.complete) or to the first frame broken
 * (want.broken: cut short, a pad longer than its payload, a block nghttp2 refuses). */
static void walk(const uint8_t *octets, size_t n)
{
    nghttp2_hd_inflater *inflater = NULL;
    FUZZ_CHECK(nghttp2_hd_inflate_new(&inflater) == 0, "nghttp2's inflater");
    static uint8_t block[FUZZ_MAX];
    size_t block_length = 0;
    uint32_t block_stream = 0;
    int gathering = 0, block_end_stream = 0, head_seen = 0;
    size_t at = 0;
    while (!want.complete && !want.broken) {
        if (n - at < 9) {
            want.broken = 1;            /* the octets end before stream 1 did */
            break;
        }
        const uint8_t *h = octets + at;
        size_t length = (size_t)h[0] << 16 | (size_t)h[1] << 8 | h[2];
        uint8_t type = h[3], flags = h[4];
        uint32_t stream = ((uint32_t)h[5] << 24 | (uint32_t)h[6] << 16 | (uint32_t)h[7] << 8 | h[8]) & 0x7fffffffu;
        if (length > 16384 || n - at - 9 < length) {
            want.broken = 1;            /* past our SETTINGS_MAX_FRAME_SIZE, or cut short */
            break;
        }
        const uint8_t *p = h + 9;
        at += 9 + length;
        if (gathering && type != 9) {
            want.broken = 1;            /* a block's CONTINUATIONs come in a row (6.10) */
            break;
        }
        if (type == 0 && stream == 1) {                 /* DATA */
            size_t pad = 0, off = 0;
            if (flags & 0x8) {
                if (length < 1 || (size_t)p[0] >= length) {
                    want.broken = 1;
                    break;
                }
                pad = p[0];
                off = 1;
            }
            size_t data = length - off - pad;
            if (want.body_length + data > MAX_BODY)
                want.overflow = 1;
            else {
                memcpy(want.body + want.body_length, p + off, data);
                want.body_length += data;
            }
            if (flags & 0x1)
                want.complete = 1;
        } else if (type == 1 || type == 9) {            /* HEADERS, CONTINUATION */
            size_t off = 0, pad = 0;
            if (type == 1) {
                if (flags & 0x8) {
                    if (length < 1) {
                        want.broken = 1;
                        break;
                    }
                    pad = p[0];
                    off = 1;
                }
                if (flags & 0x20)
                    off += 5;           /* PRIORITY's exclusive bit, dependency and weight */
                if (off + pad > length) {
                    want.broken = 1;
                    break;
                }
                block_length = 0;
                block_stream = stream;
                block_end_stream = (flags & 0x1) != 0;
            } else if (!gathering || stream != block_stream) {
                want.broken = 1;        /* a CONTINUATION with no block gathered, or of another stream */
                break;
            }
            size_t fragment = length - off - pad;
            memcpy(block + block_length, p + off, fragment);
            block_length += fragment;
            gathering = (flags & 0x4) == 0;
            if (!gathering) {
                if (decode_block(inflater, block, block_length, block_stream, &head_seen) != 0) {
                    want.broken = 1;
                    break;
                }
                if (block_stream == 1 && block_end_stream && head_seen)
                    want.complete = 1;
            }
        }
        /* other frames (SETTINGS, PING, WINDOW_UPDATE, GOAWAY, RST_STREAM, PRIORITY, extensions; other streams'
           DATA) carry nothing of the answer: the client's rules for them are its own. */
    }
    nghttp2_hd_inflate_del(inflater);
}

/* same_fields: got's list and want's agree, name and value, in order. */
static int same_fields(const struct field *a, unsigned an, const struct field *b, unsigned bn)
{
    if (an != bn)
        return 0;
    for (unsigned i = 0; i < an; i++) {
        if (a[i].name_length != b[i].name_length || a[i].value_length != b[i].value_length
            || memcmp(got.text + a[i].name, want.text + b[i].name, a[i].name_length) != 0
            || memcmp(got.text + a[i].value, want.text + b[i].value, a[i].value_length) != 0)
            return 0;
    }
    return 1;
}

/* ---- the fuzzer */

static httpasm_server *server;
static httpasm_upstream *upstream;

/* set_up: once - the listener on 127.0.0.1, the client's server (one worker, never listening) and its upstream (one
 * H2C member: the listener; a failed dial fails its request at once; a 1 s response window, so a silent input ends
 * soon; GOAWAY's retries bounded by a 50 ms try window). */
static void set_up(void)
{
    listener = socket(AF_INET, SOCK_STREAM, 0);
    FUZZ_CHECK(listener >= 0, "socket");
    int one = 1;
    setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    FUZZ_CHECK(bind(listener, (struct sockaddr *)&a, sizeof a) == 0 && listen(listener, 16) == 0, "listen");
    socklen_t len = sizeof a;
    getsockname(listener, (struct sockaddr *)&a, &len);
    port = ntohs(a.sin_port);

    httpasm_server_options o;
    memset(&o, 0, sizeof o);
    o.flags = HTTPASM_SERVER_NO_LISTEN;
    o.workers = 1;
    int error = 0;
    server = httpasm_server_create(&o, &error);
    FUZZ_CHECK(server != NULL && httpasm_server_start(server) == 0, "the client's server: %d", error);

    httpasm_upstream_member member;
    memset(&member, 0, sizeof member);
    member.address.family = AF_INET;
    member.address.port = port;
    uint32_t loopback = htonl(INADDR_LOOPBACK);
    memcpy(member.address.address, &loopback, sizeof loopback);
    member.flags = HTTPASM_UPSTREAM_MEMBER_H2C;
    httpasm_upstream_options u;
    memset(&u, 0, sizeof u);
    u.members = &member;
    u.member_count = 1;
    u.flags = HTTPASM_UPSTREAM_FAIL_FAST;
    u.response_timeout_ms = 1000;
    u.try_duration_ms = 50;
    upstream = httpasm_upstream_create(&u, &error);
    FUZZ_CHECK(upstream != NULL, "the upstream: %d", error);
    sem_init(&done_sem, 0, 0);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static int ready;
    if (!ready) {
        set_up();
        ready = 1;
    }
    if (size < 1)
        return 0;
    /* The octets sent: an empty SETTINGS first unless the input carries its own preface. */
    sent_length = 0;
    if ((data[0] & 1) == 0) {
        static const uint8_t settings[9] = { 0, 0, 0, 4, 0, 0, 0, 0, 0 };
        memcpy(sent, settings, sizeof settings);
        sent_length = sizeof settings;
    }
    memcpy(sent + sent_length, data + 1, size - 1);
    sent_length += size - 1;
    cut_count = fuzz_cuts(fuzz_hash(data, size), sent_length, cuts, sizeof cuts / sizeof cuts[0]);

    memset(&got, 0, sizeof got);
    memset(&want, 0, sizeof want);
    answered = 0;
    unclosed = 0;
    pthread_t thread;
    FUZZ_CHECK(pthread_create(&thread, NULL, server_main, NULL) == 0, "the server thread");

    static const httpasm_request request = { .method = (const uint8_t *)"GET", .method_length = 3,
                                             .target = (const uint8_t *)"/", .target_length = 1,
                                             .authority = (const uint8_t *)"fuzz.test", .authority_length = 9 };
    int posted = httpasm_upstream_post(server, upstream, &request, NULL, 0, on_done, NULL);
    FUZZ_CHECK(posted == 0, "the post: %d", posted);
    struct timespec deadline;
    clock_gettime(CLOCK_REALTIME, &deadline);
    deadline.tv_sec += 4;
    int waited;
    while ((waited = sem_timedwait(&done_sem, &deadline)) != 0 && errno == EINTR)
        ;
    FUZZ_CHECK(waited == 0, "done() never came within 4 s");
    answered = 1;
    pthread_join(thread, NULL);
    FUZZ_CHECK(unclosed == 0, "%d connection(s) the client never closed after the server's", unclosed);
    FUZZ_CHECK(documented(got.error), "the request ended with %d", got.error);

    if (got.error == 0 && !got.overflow) {
        walk(sent, sent_length);
        if (!want.overflow) {
            FUZZ_CHECK(want.complete, "the client answered 0 (status %u, %zu octets) where the octets hold no whole answer",
                       got.status, got.body_length);
            FUZZ_CHECK(got.status == want.status, "status: the client %u, nghttp2's reading %u", got.status, want.status);
            FUZZ_CHECK(same_fields(got.fields, got.field_count, want.fields, want.field_count),
                       "the head's fields differ (%u and %u)", got.field_count, want.field_count);
            FUZZ_CHECK(got.body_length == want.body_length && memcmp(got.body, want.body, got.body_length) == 0,
                       "the body differs (%zu and %zu octets)", got.body_length, want.body_length);
            FUZZ_CHECK(same_fields(got.trailers, got.trailer_count, want.trailers, want.trailer_count),
                       "the trailers differ (%u and %u)", got.trailer_count, want.trailer_count);
        }
    }
    return 0;
}
