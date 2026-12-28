/*
 * h3client.c - HTTP/3 clients for this folder's measurements of a server, on the library's own QUIC client: h2load as the distributions have it speaks no HTTP/3, and Python does not either.
 *
 * Usage: h3client hold PORT FIRST MORE
 *            connections that ask once and then wait, as a browser's do. FIRST of them come one after another, each asks for /bytes/128 and reads the answer; then it prints "held" and waits for a line on its
 *            input. MORE come likewise, and it prints and waits again. Then each of them asks once more, for /bytes/300, and it prints "answered": a connection that costs a server nothing because it is
 *            gone would look best of all. All acknowledgments that are due are sent while it waits, and nothing else is, so the server has nothing left to do for them.
 *        h3client come PORT PLACES MS
 *            visitors: at each of PLACES places one connects, asks for /bytes/128, reads the answer and leaves (CONNECTION_CLOSE, H3_NO_ERROR), and the next one comes. After MS milliseconds those that are
 *            there finish. Prints "requests: N total, N succeeded, 0 failed", the words that h2load has for it, so cycles.py reads both alike.
 *
 * Every handshake is a full one (no session is kept): TLS 1.3 with the hybrid key share, as a browser's first visit. One thread; the server is on 127.0.0.1.
 * Exit status: 0; 1 when a connection could not start, ended, was not answered within ten seconds or got another content than it asked for, with what; 2 for a wrong call.
 * Build: benchmarks/server/server.sh does (with tests/native in the include path, for quic_peer.h).
 */
#include <errno.h>
#include <poll.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <unistd.h>

#include "quic_peer.h"

/* One connection: its socket, the library's connection and its memory, and the one request that it may have under way. */
struct visitor {
    int fd;                     /* -1: nobody is here */
    httpasm_quic_connection *c; /* (these two stay with the place: the next visitor has them) */
    uint8_t *memory;
    httpasm_quic_path path;
    int64_t stream;             /* the request's, or -1 when none waits for its answer */
    size_t expected;            /* how much content the answer has to have */
    uint8_t answer[1024];       /* the answer's stream: a head and 300 octets at the most */
    size_t length;
    uint64_t since;             /* when it came or asked last (qp_now): ten seconds later it is given up */
    int served;                 /* its request was answered */
};

enum { PATIENCE_US = 10 * 1000000 };

static uint8_t requests[2][256];    /* GET /bytes/128 and /bytes/300, as HTTP/3 has them. The library reads what is written until it is acknowledged: these never change, so all visitors share them. */
static size_t request_lengths[2];
static const size_t sizes[2] = { 128, 300 };
static uint16_t port;
static int poller;                  /* the epoll that all sockets are in */

/* failed: something did not go as it should: the end, with a sentence. */
static _Noreturn void __attribute__((format(printf, 1, 2))) failed(const char *format, ...)
{
    va_list list;
    va_start(list, format);
    fputs("h3client: ", stderr);
    vfprintf(stderr, format, list);
    fputc('\n', stderr);
    va_end(list);
    exit(1);
}

/* speak: all datagrams that a visitor's connection has to send now. One that the kernel refuses is lost, as on a network. */
static void speak(struct visitor *v)
{
    static uint8_t out[1 << 16];
    httpasm_quic_burst burst;
    int64_t n;
    while ((n = httpasm_quic_send(v->c, out, sizeof out, qp_now(), &burst)) > 0)
        for (uint64_t at = 0; at < (uint64_t)n; at += burst.size)
            if (send(v->fd, out + at, (uint64_t)n - at < burst.size ? (size_t)((uint64_t)n - at) : (size_t)burst.size, 0) < 0) { }
}

/* ask: the next request, on a stream of its own. which: 0 for 128 octets, 1 for 300. */
static void ask(struct visitor *v, int which)
{
    v->stream = httpasm_quic_stream_open(v->c, 0);
    v->expected = sizes[which];
    v->length = 0;
    v->served = 0;
    v->since = qp_now();
    if (v->stream < 0 || httpasm_quic_stream_write(v->c, (uint64_t)v->stream, requests[which], request_lengths[which], 1) != 0)
        failed("a request's stream does not open");
}

/* learn: what a call on a visitor's connection reported. With its handshake over it opens its control stream and asks for the first time. */
static void learn(struct visitor *v, const httpasm_quic_event *events, int64_t count)
{
    if (count < 0)
        failed("a connection refuses its own call");
    for (int64_t i = 0; i < count; i++) {
        const httpasm_quic_event *e = &events[i];
        if (e->kind == HTTPASM_QUIC_EVENT_CONNECTED) {
            int64_t control = httpasm_quic_stream_open(v->c, 1);
            if (control < 0 || httpasm_quic_stream_write(v->c, (uint64_t)control, qp_h3_control, sizeof qp_h3_control, 0) != 0)
                failed("a control stream does not open");
            ask(v, 0);
        } else if (e->kind == HTTPASM_QUIC_EVENT_CLOSED)
            failed("the server ended a connection with error %llu", (unsigned long long)e->a);
        else if (e->kind == HTTPASM_QUIC_EVENT_STREAM_RESET)
            failed("a request was reset with %llu", (unsigned long long)e->b);
        else if (e->kind == HTTPASM_QUIC_EVENT_STREAM) {
            int its = (int64_t)e->a == v->stream;       /* (else one of the server's own: read, and not looked at) */
            if (its && e->length > sizeof v->answer - v->length)
                failed("an answer of %zu octets has more", v->expected);
            if (its && e->length != 0)
                memcpy(v->answer + v->length, e->data, e->length);
            if (its)
                v->length += e->length;
            if (e->length != 0)
                httpasm_quic_stream_consumed(v->c, e->a, e->length);
            if (its && (e->flags & HTTPASM_QUIC_EF_FIN)) {
                uint8_t content[sizeof v->answer];
                long n = qp_h3_frames(v->answer, v->length, content, sizeof content);
                if (n != (long)v->expected)
                    failed("an answer has %ld octets of content and not %zu", n, v->expected);
                v->stream = -1;
                v->served = 1;
            }
        }
    }
}

/* arrive: a new visitor at a place, its first datagrams sent. */
static void arrive(struct visitor *v)
{
    struct sockaddr_in to = { .sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK) }, from;
    socklen_t size = sizeof from;
    struct epoll_event event = { .events = EPOLLIN, .data.ptr = v };
    if (v->c == NULL && ((v->c = aligned_alloc(16, sizeof *v->c)) == NULL || (v->memory = malloc(qp_client_h3.memory)) == NULL))
        failed("no memory");
    if ((v->fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0)) < 0 || connect(v->fd, (struct sockaddr *)&to, sizeof to) != 0
        || getsockname(v->fd, (struct sockaddr *)&from, &size) != 0 || epoll_ctl(poller, EPOLL_CTL_ADD, v->fd, &event) != 0)
        failed("no socket: %s", strerror(errno));
    memset(v->c, 0, sizeof *v->c);
    memset(&v->path, 0, sizeof v->path);
    v->path.local.family = v->path.remote.family = AF_INET;
    v->path.local.port = ntohs(from.sin_port);
    v->path.remote.port = port;
    memcpy(v->path.local.address, &to.sin_addr, 4);
    memcpy(v->path.remote.address, &to.sin_addr, 4);
    v->stream = -1;
    v->served = 0;
    v->since = qp_now();
    if (httpasm_quic_connect(v->c, &qp_client_h3, v->memory, qp_client_h3.memory, &v->path, NULL, v->since) != 0)
        failed("a connection does not start");
    speak(v);
}

/* leave: a visitor goes, and says so. */
static void leave(struct visitor *v)
{
    if (httpasm_quic_close(v->c, 0x100, 1, NULL, 0) == 0)       /* H3_NO_ERROR */
        speak(v);
    httpasm_quic_wipe(v->c);
    close(v->fd);
    v->fd = -1;
}

/* turn: every visitor hears what came for it within wait_ms, does what its timers ask for, and says what it has to.
 *   others: a descriptor whose input ends the wait as well, or -1. Returns 1 when that has any. */
static int turn(struct visitor *all, int many, int wait_ms, int others)
{
    static uint8_t in[1 << 16];
    httpasm_quic_event events[64];
    struct epoll_event ready[64];
    uint64_t now = qp_now(), due = now + (uint64_t)wait_ms * 1000;
    for (int i = 0; i < many; i++) {
        uint64_t its = all[i].fd < 0 ? UINT64_MAX : httpasm_quic_deadline(all[i].c);
        due = its < due ? its : due;
    }
    struct pollfd wait[2] = { { .fd = poller, .events = POLLIN }, { .fd = others, .events = POLLIN } };
    poll(wait, 2, due <= now ? 0 : (int)((due - now + 999) / 1000));
    int n = epoll_wait(poller, ready, 64, 0);
    for (int i = 0; i < n; i++) {
        struct visitor *v = ready[i].data.ptr;
        ssize_t got;
        while ((got = recv(v->fd, in, sizeof in, 0)) > 0)
            learn(v, events, httpasm_quic_receive(v->c, in, (size_t)got, &v->path, 0, qp_now(), events, 64));
        speak(v);
    }
    now = qp_now();
    for (int i = 0; i < many; i++) {
        struct visitor *v = &all[i];
        if (v->fd < 0)
            continue;
        if (httpasm_quic_deadline(v->c) <= now) {
            learn(v, events, httpasm_quic_expire(v->c, now, events, 64));
            speak(v);
        }
        if (!v->served && now - v->since > PATIENCE_US)
            failed("no answer came within ten seconds");
    }
    return (wait[1].revents & (POLLIN | POLLHUP)) != 0;
}

/* attended: so many visitors go on until each of them has been served. */
static void attended(struct visitor *all, int many)
{
    for (;;) {
        int waiting = 0;
        for (int i = 0; i < many; i++)
            waiting += !all[i].served;
        if (waiting == 0)
            return;
        turn(all, many, 100, -1);
    }
}

/* told: a word for whoever started this, and the wait for its line. The connections go on with what they owe, which is little and soon done. */
static void told(const char *word, struct visitor *all, int many)
{
    char line[16];
    puts(word);
    fflush(stdout);
    while (!turn(all, many, 1000, STDIN_FILENO)) { }
    if (read(STDIN_FILENO, line, sizeof line) <= 0)
        failed("nobody waits for these connections any more");
}

/* hold: the "hold" command (this file's header). */
static int hold(int first, int more)
{
    int all = first + more, here = 0;
    struct visitor *v = calloc((size_t)all, sizeof *v);
    if (v == NULL)
        failed("no memory");
    for (int phase = 0; phase < 2; phase++) {
        for (int until = phase == 0 ? first : all; here < until; here++) {
            /* One after another: how much a server needs for a crowd of handshakes at once is another question. */
            arrive(&v[here]);
            while (!v[here].served)
                turn(v, here + 1, 100, -1);
        }
        told("held", v, here);
    }
    for (int i = 0; i < all; i++) {
        ask(&v[i], 1);
        speak(&v[i]);
    }
    attended(v, all);
    puts("answered");
    for (int i = 0; i < all; i++)
        leave(&v[i]);
    return 0;
}

/* come: the "come" command (this file's header). */
static int come(int places, int ms)
{
    struct visitor *v = calloc((size_t)places, sizeof *v);
    uint64_t end = qp_now() + (uint64_t)ms * 1000;
    unsigned long long many = 0;
    int here = places;
    if (v == NULL)
        failed("no memory");
    for (int i = 0; i < places; i++)
        arrive(&v[i]);
    while (here != 0) {
        turn(v, places, 100, -1);
        for (int i = 0; i < places; i++) {
            if (v[i].fd < 0 || !v[i].served)
                continue;
            many++;
            leave(&v[i]);
            if (qp_now() < end)
                arrive(&v[i]);
            else
                here--;
        }
    }
    printf("requests: %llu total, %llu succeeded, 0 failed\n", many, many);
    return 0;
}

/* number: a decimal argument from least to most, or -1. */
static int number(const char *word, int least, int most)
{
    char *end;
    long n = strtol(word, &end, 10);
    return *word == '\0' || *end != '\0' || n < least || n > most ? -1 : (int)n;
}

int main(int argc, char **argv)
{
    int holds = argc == 5 && strcmp(argv[1], "hold") == 0, comes = argc == 5 && strcmp(argv[1], "come") == 0;
    int to = holds || comes ? number(argv[2], 1, 65535) : -1, one = to > 0 ? number(argv[3], 1, 100000) : -1, two = one > 0 ? number(argv[4], 1, 100000) : -1;
    if (two < 0) {
        fprintf(stderr, "usage: h3client hold PORT FIRST MORE\n       h3client come PORT PLACES MS\n");
        return 2;
    }
    struct rlimit files;
    if (getrlimit(RLIMIT_NOFILE, &files) == 0) {
        files.rlim_cur = files.rlim_max;
        setrlimit(RLIMIT_NOFILE, &files);
    }
    port = (uint16_t)to;
    if (qp_setup() != 0 || (poller = epoll_create1(EPOLL_CLOEXEC)) < 0)
        failed("the library refuses the QUIC configuration");
    request_lengths[0] = qp_h3_head(requests[0], "/bytes/128", 0);
    request_lengths[1] = qp_h3_head(requests[1], "/bytes/300", 0);
    return holds ? hold(one, two) : come(one, two);
}
