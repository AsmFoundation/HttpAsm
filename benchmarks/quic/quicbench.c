/*
 * quicbench.c - (M4 step 6c) HTTP over QUIC under load: a server and a load generator, both on the library, so the QUIC
 * side's I/O backend (epoll, or io_uring) is chosen by measurement, as M1 chose TCP's. benchmarks/quic.sh runs them:
 * the servers of the builds and backends compared side by side, interleaved, the server's CPU time per request read
 * from /proc (which stays meaningful when the load generator is the limit, as benchmarks/ab.sh's does for TCP).
 *
 *   quicbench serve PORT WORKERS IO ANSWER
 *       A server on 127.0.0.1:PORT (0: any) with options.quic - tests/native/quic_peer.h's configuration: hq-interop,
 *       the test credential, the library's random source - on WORKERS workers over IO ("epoll" or "uring": a server
 *       asking for io_uring that does not get it says so and exits 1), every request answered 200 with ANSWER octets.
 *       (M4 step 10) With QUICBENCH_TLS=1 it serves HTTPS on the same port over TCP as well (TLS 1.3, the same
 *       credential, ALPN "h2" then "http/1.1"): HTTP/2 over TLS and HTTP/3 from one process, for benchmarks/flagship.sh.
 *       Prints "quicbench: listening on port N" once it serves, then serves until SIGINT or SIGTERM, then destroys the
 *       server (a graceful stop) and exits 0.
 *   quicbench load PORT THREADS CONNECTIONS STREAMS SECONDS
 *       THREADS threads, each with CONNECTIONS connections of its own (one connected UDP socket each, the library's own
 *       client), each keeping STREAMS hq-interop requests ("GET /") in flight - a new stream as each answer's FIN comes -
 *       for SECONDS after every connection's handshake; prints the requests answered and the octets read, in all and
 *       per second, in one line: "quicbench: R requests, O octets in S s: X requests/s, Y MB/s" - and on stderr the
 *       load's own CPU and sleeps a request. With QUICBENCH_SPIN=1 in the environment the load threads never sleep
 *       (their waits poll): on loopback a send that wakes a sleeping receiver is paid in the sender's system time, so a
 *       load that sleeps more often makes the server's sends dearer - 22 sleeps a 1 MiB answer against an epoll server
 *       and 8 against an io_uring one were measured on 2026-12-08, the server's system time following; spinning
 *       takes the generator's sleeps out of the server's cost. With QUICBENCH_H3=1 (M4 step 8c) the load speaks HTTP/3
 *       instead (the server offers "h3" beside hq-interop: quic_peer.h's configuration): each connection opens its
 *       control stream (an empty SETTINGS) once connected, and each request is a HEADERS frame of QPACK's static table
 *       - GET / - with the stream's FIN (quic_peer.h's qp_h3_head); the answer's octets counted are its frames'. What
 *       the server's HTTP/3 engine adds to a request is then the difference against the same load over hq-interop.
 *       With QUICBENCH_GRO=1 (M4 step 10) the load's sockets take UDP_GRO: the server's GSO trains arrive whole, one
 *       buffer and one wake-up each, and the load cuts them into datagrams (gro_mode's comment says why the server's
 *       measured cost depends on it). With QUICBENCH_TARGET=PATH (M4 step 12f) each request asks for PATH instead of
 *       "/" (256 octets at most): a rival's file server - msquic's quicinteropserver, measured by benchmarks/h3.sh -
 *       answers a file's path.
 *
 * Exit status: 0; 1 on a failure (printed: a connection that could not start or ended, a request reset); 2 on a usage
 * error. Linux only (epoll, UDP on loopback); built by benchmarks/quic.sh against a tree's libhttpasm.so.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE                 /* (quic.sh passes it too) */
#endif
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <netinet/udp.h>
#include <sys/epoll.h>
#include <sys/resource.h>
#include <sys/socket.h>

#include "quic_peer.h"

/* The handler's answer: ANSWER octets of a repeated pattern (the octets do not matter; their count does). */
static uint8_t *answer;
static size_t answer_length;

/* (M4 step 10) QUICBENCH_TLS=1: the server also serves HTTPS on the same port over TCP - TLS 1.3 under quic_peer.h's
 * credential (its Ed25519 key and certificate), ALPN offering "h2" then "http/1.1" - so one process answers HTTP/2 over
 * TLS and HTTP/3 alike, and benchmarks/flagship.sh compares their CPU per octet on the same server (h2load drives the
 * HTTP/2 side). The configuration and its certificate room live as long as the server. */
static httpasm_tls13_server_config tls_tcp;
static uint8_t tls_tcp_certificate[400];
static const uint8_t tls_tcp_alpn[] = { 2, 'h', '2', 8, 'h', 't', 't', 'p', '/', '1', '.', '1' };

/* handler: every request answered 200 with the answer, at once, on the worker's thread.
 *   context  unused; exchange  the request. */
static void handler(void *context, httpasm_exchange *exchange)
{
    (void)context;
    (void)httpasm_exchange_respond(exchange, 200, NULL, 0, answer, answer_length);
}

/* number: a decimal argument, digits only, at most max; -1 when it is not one. */
static long number(const char *s, long max)
{
    long v = 0;
    if (*s == '\0')
        return -1;
    for (; *s; s++) {
        if (*s < '0' || *s > '9' || v > (max - (*s - '0')) / 10)
            return -1;
        v = v * 10 + (*s - '0');
    }
    return v;
}

/* serve: the "serve" command (this file's header). SIGINT and SIGTERM are blocked before the server starts, so its
 * workers inherit the mask and only this thread's sigwait takes them.
 *   argv  PORT WORKERS IO ANSWER. Returns the exit status. */
static int serve(char **argv)
{
    long port = number(argv[0], 65535), workers = number(argv[1], 256), size = number(argv[3], 1L << 30);
    int uring = strcmp(argv[2], "uring") == 0;
    if (port < 0 || workers < 1 || size < 0 || (!uring && strcmp(argv[2], "epoll") != 0)) {
        fprintf(stderr, "quicbench serve: PORT WORKERS epoll|uring ANSWER\n");
        return 2;
    }
    if (qp_setup() != 0) {
        fprintf(stderr, "quicbench: the library refused the QUIC configuration\n");
        return 1;
    }
    answer_length = (size_t)size;
    answer = malloc(answer_length + 1);
    if (answer == NULL)
        return 1;
    for (size_t i = 0; i < answer_length; i++)
        answer[i] = (uint8_t)('a' + i % 26);
    sigset_t signals;
    sigemptyset(&signals);
    sigaddset(&signals, SIGINT);
    sigaddset(&signals, SIGTERM);
    pthread_sigmask(SIG_BLOCK, &signals, NULL);
    httpasm_server_options o;
    memset(&o, 0, sizeof o);
    o.handler = handler;
    o.workers = (uint32_t)workers;
    o.address4 = htonl(INADDR_LOOPBACK);
    o.port = (uint16_t)port;
    o.flags = HTTPASM_SERVER_IPV4 | (uring ? HTTPASM_SERVER_URING : 0);
    o.quic = qp_server_config();
    const char *tls = getenv("QUICBENCH_TLS");
    if (tls != NULL && strcmp(tls, "1") == 0) {
        /* the TCP side's TLS: the same credential qp_setup loaded for QUIC (qp_key, qp_cert_der), without QUIC's flag */
        const uint8_t *chain[1] = { qp_cert_der };
        size_t lengths[1] = { sizeof qp_cert_der };
        tls_tcp.key = &qp_key;
        tls_tcp.random = httpasm_tls_random;
        tls_tcp.time = httpasm_tls_time;
        tls_tcp.alpn = tls_tcp_alpn;
        tls_tcp.alpn_length = sizeof tls_tcp_alpn;
        if (httpasm_tls13_server_config_init(&tls_tcp, chain, lengths, 1, tls_tcp_certificate,
                                             sizeof tls_tcp_certificate) != 0) {
            fprintf(stderr, "quicbench: the library refused the TLS configuration\n");
            return 1;
        }
        o.tls = &tls_tcp;
    }
    int error = 0;
    httpasm_server *server = httpasm_server_create(&o, &error);
    if (server == NULL) {
        fprintf(stderr, "quicbench: httpasm_server_create: %d\n", error);
        return 1;
    }
    int started = httpasm_server_start(server);
    if (started != 0) {
        fprintf(stderr, "quicbench: httpasm_server_start: %d\n", started);
        httpasm_server_destroy(server);
        return 1;
    }
    if (uring && httpasm_server_io(server) != HTTPASM_SERVER_IO_URING) {
        fprintf(stderr, "quicbench: io_uring asked for, not given to every worker (io %u)\n", httpasm_server_io(server));
        httpasm_server_destroy(server);
        return 1;
    }
    printf("quicbench: listening on port %u\n", (unsigned)httpasm_server_port(server));
    fflush(stdout);
    int signal_number;
    while (sigwait(&signals, &signal_number) != 0) {
    }
    httpasm_server_destroy(server);
    free(answer);
    return 0;
}

/* One connection of a load thread: its socket, the library's connection and memory, its path, and its counts. */
typedef struct load_conn {
    int fd;
    httpasm_quic_connection *c;
    uint8_t *memory;
    httpasm_quic_path path;
    int connected;
    int dirty;                  /* something may be due to send (after a receive, an expire, a request written) */
    uint64_t requests;          /* answers whose FIN came, inside the measured window */
    uint64_t octets;            /* their octets */
} load_conn;

/* A load thread's work and results. */
typedef struct load_thread {
    pthread_t thread;
    uint16_t port;
    int connections, streams;
    int spin;                   /* QUICBENCH_SPIN=1: wait for nothing (this file's header) */
    uint64_t seconds;
    load_conn *conns;
    uint64_t requests, octets;
    uint64_t window_us;         /* the measured window's length, as this thread saw it */
    char failure[160];          /* empty, or what ended the thread early */
} load_thread;

/* Every thread waits here until all are connected, so the window starts for all at once. */
static pthread_barrier_t connected_barrier;

/* The request every stream carries, with the stream's FIN: "GET " QUICBENCH_TARGET (M4 step 12f; "/" without it) CRLF,
 * made once by load() before any thread starts and read by all, as h3_request. A target is 256 octets at most (past
 * that the load refuses to start: a silently cut target would ask a rival's file server for another file). */
static char request_line[256 + 7];
static size_t request_line_length;

/* (M4 step 8c) QUICBENCH_H3=1: the load speaks HTTP/3 (this file's header) - h3_request is its request, GET / as one
 * HEADERS frame, made once by load() before any thread starts and read by all (the library reads written octets until
 * they are acknowledged: a buffer no one changes is safe to share). */
static int h3_mode;

/* (M4 step 10) QUICBENCH_GRO=1: the load's sockets take UDP_GRO, so a train of the server's datagrams (its GSO burst)
 * arrives as one buffer and one wake-up, the segment size in a cmsg, cut here into its datagrams - a receiver as
 * frugal as h2load's TCP is. Without it the kernel cuts every train datagram by datagram on its way in, and on loopback
 * that work runs in the sender's context: it lands in the server's system time, which flagship.sh measures. */
static int gro_mode;

/* load_receive: the next message on a load socket into buffer (room octets) - with QUICBENCH_GRO, by recvmsg with
 * UDP_GRO's cmsg read. Returns the octets (<= 0: nothing more, or an error) and, in *segment, the size of each datagram
 * the buffer holds (the last may be shorter; the whole buffer when the kernel joined none).
 *   fd  the socket;  buffer, room  where the message goes;  segment  receives the datagrams' size. */
static ssize_t load_receive(int fd, uint8_t *buffer, size_t room, size_t *segment)
{
    if (!gro_mode) {
        ssize_t got = recv(fd, buffer, room, 0);
        *segment = got > 0 ? (size_t)got : 0;
        return got;
    }
    union { struct cmsghdr align; char room[CMSG_SPACE(sizeof(int))]; } control;
    struct iovec v = { .iov_base = buffer, .iov_len = room };
    struct msghdr m = { .msg_iov = &v, .msg_iovlen = 1, .msg_control = control.room,
                        .msg_controllen = sizeof control.room };
    ssize_t got = recvmsg(fd, &m, 0);
    *segment = got > 0 ? (size_t)got : 0;
    for (struct cmsghdr *c = CMSG_FIRSTHDR(&m); got > 0 && c != NULL; c = CMSG_NXTHDR(&m, c)) {
        if (c->cmsg_level == SOL_UDP && c->cmsg_type == UDP_GRO && c->cmsg_len >= CMSG_LEN(sizeof(int))) {
            int size;
            memcpy(&size, CMSG_DATA(c), sizeof size);
            if (size > 0)
                *segment = (size_t)size;
        }
    }
    return got;
}
static uint8_t h3_request[256];
static size_t h3_request_length;

/* load_request: a new stream on c with the request and its FIN - hq-interop's line, or HTTP/3's HEADERS frame. Returns 0,
 * or -1 when no stream opened (the peer's stream limit: the next answer's end lets one open). */
static int load_request(load_conn *k)
{
    int64_t s = httpasm_quic_stream_open(k->c, 0);
    if (s < 0)
        return -1;
    const uint8_t *octets = h3_mode ? h3_request : (const uint8_t *)request_line;
    size_t length = h3_mode ? h3_request_length : request_line_length;
    if (httpasm_quic_stream_write(k->c, (uint64_t)s, octets, length, 1) != 0)
        return -1;
    k->dirty = 1;
    return 0;
}

/* load_send: every burst k's connection has due, each datagram sent (a refused send is lost, as on a network: the
 * connection's recovery sends it again). */
static void load_send(load_conn *k, uint8_t *out)
{
    httpasm_quic_burst burst;
    for (int calls = 0; calls < 256; calls++) {
        int64_t n = httpasm_quic_send(k->c, out, 65536, qp_now(), &burst);
        if (n <= 0)
            break;
        for (uint64_t at = 0; at < (uint64_t)n; at += burst.size) {
            size_t size = (uint64_t)n - at < burst.size ? (size_t)((uint64_t)n - at) : (size_t)burst.size;
            (void)send(k->fd, out + at, size, 0);
        }
    }
    k->dirty = 0;
}

/* load_events: what a call on k's connection reported. counting: inside the measured window (answers counted).
 * Returns 0, or -1 with t->failure set (the connection ended, or a request was reset). */
static int load_events(load_thread *t, load_conn *k, httpasm_quic_event *events, int64_t count, int counting)
{
    for (int64_t i = 0; i < count; i++) {
        httpasm_quic_event *e = &events[i];
        switch (e->kind) {
        case HTTPASM_QUIC_EVENT_CONNECTED:
            k->connected = 1;
            if (h3_mode) {
                /* (8c) HTTP/3's control stream first, its empty SETTINGS (a constant: read until acknowledged) */
                int64_t control = httpasm_quic_stream_open(k->c, 1);
                if (control < 0
                    || httpasm_quic_stream_write(k->c, (uint64_t)control, qp_h3_control, sizeof qp_h3_control, 0) != 0) {
                    snprintf(t->failure, sizeof t->failure, "the HTTP/3 control stream could not open");
                    return -1;
                }
                k->dirty = 1;
            }
            break;
        case HTTPASM_QUIC_EVENT_STREAM:
            if (e->length > 0) {
                (void)httpasm_quic_stream_consumed(k->c, e->a, e->length);
                if (counting)
                    k->octets += e->length;
                k->dirty = 1;
            }
            if (e->flags & HTTPASM_QUIC_EF_FIN) {
                if (counting)
                    k->requests++;
                (void)load_request(k);              /* (a refusal: the limit; the next end opens one) */
            }
            break;
        case HTTPASM_QUIC_EVENT_STREAM_RESET:
            snprintf(t->failure, sizeof t->failure, "a request reset with %llu", (unsigned long long)e->b);
            return -1;
        case HTTPASM_QUIC_EVENT_CLOSED:
            snprintf(t->failure, sizeof t->failure, "a connection closed (error %llu)", (unsigned long long)e->a);
            return -1;
        default:
            break;
        }
    }
    return 0;
}

/* load_main: a load thread (this file's header): its connections started, every handshake waited for, the barrier
 * met, then requests kept in flight for the window; at its end every connection closed.
 *   arg  its load_thread. Returns NULL. */
static void *load_main(void *arg)
{
    load_thread *t = arg;
    static __thread uint8_t in[65536], out[65536];
    httpasm_quic_event events[64];
    struct epoll_event ready[64];
    int ep = epoll_create1(EPOLL_CLOEXEC);
    struct sockaddr_in server = { .sin_family = AF_INET, .sin_port = htons(t->port),
                                  .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    int failed = ep < 0;
    /* (8c) HTTP/3's client configuration offers "h3" alone (quic_peer.h's qp_client_h3; its memory its own) */
    const httpasm_quic_config *config = h3_mode ? &qp_client_h3 : &qp_client;
    for (int i = 0; i < t->connections && !failed; i++) {
        load_conn *k = &t->conns[i];
        struct sockaddr_in local;
        socklen_t length = sizeof local;
        k->fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        k->c = aligned_alloc(16, sizeof *k->c);
        k->memory = malloc(config->memory);
        if (k->fd < 0 || k->c == NULL || k->memory == NULL
            || connect(k->fd, (struct sockaddr *)&server, sizeof server) != 0
            || getsockname(k->fd, (struct sockaddr *)&local, &length) != 0) {
            failed = 1;
            break;
        }
        int big = 4 << 20;
        (void)setsockopt(k->fd, SOL_SOCKET, SO_RCVBUF, &big, sizeof big);
        if (gro_mode) {
            int one = 1;
            if (setsockopt(k->fd, SOL_UDP, UDP_GRO, &one, sizeof one) != 0) {
                failed = 1;                     /* a GRO run that silently ran without it would mislead */
                break;
            }
        }
        uint32_t loopback = htonl(INADDR_LOOPBACK);
        memset(&k->path, 0, sizeof k->path);
        k->path.local.family = k->path.remote.family = AF_INET;
        k->path.local.port = ntohs(local.sin_port);
        k->path.remote.port = t->port;
        memcpy(k->path.local.address, &loopback, 4);
        memcpy(k->path.remote.address, &loopback, 4);
        memset(k->c, 0, sizeof *k->c);
        struct epoll_event e = { .events = EPOLLIN, .data.ptr = k };
        if (httpasm_quic_connect(k->c, config, k->memory, config->memory, &k->path, NULL, qp_now()) != 0
            || epoll_ctl(ep, EPOLL_CTL_ADD, k->fd, &e) != 0) {
            failed = 1;
            break;
        }
        k->dirty = 1;
    }
    if (failed)
        snprintf(t->failure, sizeof t->failure, "a connection could not start: %s", strerror(errno));
    /* the loop: handshakes first (counting 0), then - after the barrier - the window */
    int counting = 0;
    uint64_t start = 0, end = 0, setup_end = qp_now() + 10u * 1000000u;
    for (;;) {
        if (t->failure[0] != '\0')
            break;
        uint64_t now = qp_now();
        if (!counting) {
            int all = 1;
            for (int i = 0; i < t->connections; i++)
                all &= t->conns[i].connected;
            if (all) {
                pthread_barrier_wait(&connected_barrier);
                counting = 1;
                start = qp_now();
                end = start + t->seconds * 1000000u;
                for (int i = 0; i < t->connections; i++)
                    for (int s = 0; s < t->streams; s++)
                        (void)load_request(&t->conns[i]);
            } else if (now > setup_end) {
                snprintf(t->failure, sizeof t->failure, "the handshakes did not complete within 10 s");
                break;
            }
        } else if (now >= end) {
            break;
        }
        uint64_t earliest = UINT64_MAX;
        for (int i = 0; i < t->connections; i++) {
            load_conn *k = &t->conns[i];
            if (k->dirty)
                load_send(k, out);
            uint64_t d = httpasm_quic_deadline(k->c);
            if (d < earliest)
                earliest = d;
        }
        now = qp_now();
        int wait_ms = earliest <= now ? 0 : (int)((earliest - now + 999) / 1000);
        if (wait_ms > 50)
            wait_ms = 50;                       /* (the window's end and the barrier's turn are checked at least so often) */
        if (t->spin)
            wait_ms = 0;                        /* never asleep: no send of the server's pays to wake this thread */
        int n = epoll_wait(ep, ready, 64, wait_ms);
        for (int r = 0; r < n && t->failure[0] == '\0'; r++) {
            load_conn *k = ready[r].data.ptr;
            for (int ended = 0; !ended;) {
                size_t segment;
                ssize_t got = load_receive(k->fd, in, sizeof in, &segment);
                if (got <= 0)
                    break;
                /* each datagram of the message (one without QUICBENCH_GRO), in order */
                for (size_t at = 0; at < (size_t)got; at += segment) {
                    size_t length = (size_t)got - at < segment ? (size_t)got - at : segment;
                    int64_t count = httpasm_quic_receive(k->c, in + at, length, &k->path, 0, qp_now(), events, 64);
                    if (count < 0 || load_events(t, k, events, count, counting) != 0) {
                        if (t->failure[0] == '\0')
                            snprintf(t->failure, sizeof t->failure, "a connection ended");
                        ended = 1;
                        break;
                    }
                }
                k->dirty = 1;
            }
        }
        now = qp_now();
        for (int i = 0; i < t->connections && t->failure[0] == '\0'; i++) {
            load_conn *k = &t->conns[i];
            if (httpasm_quic_deadline(k->c) > now)
                continue;
            int64_t count = httpasm_quic_expire(k->c, now, events, 64);
            if (count < 0 || load_events(t, k, events, count, counting) != 0) {
                if (t->failure[0] == '\0')
                    snprintf(t->failure, sizeof t->failure, "a connection ended at its timer");
                break;
            }
            k->dirty = 1;
        }
    }
    t->window_us = counting ? qp_now() - start : 0;
    for (int i = 0; i < t->connections; i++) {
        load_conn *k = &t->conns[i];
        t->requests += k->requests;
        t->octets += k->octets;
        if (k->c != NULL && k->memory != NULL && k->fd >= 0) {
            if (httpasm_quic_close(k->c, 0, 0, NULL, 0) == 0)
                load_send(k, out);
            httpasm_quic_wipe(k->c);
        }
        if (k->fd >= 0)
            close(k->fd);
        free(k->memory);
        free(k->c);
    }
    if (ep >= 0)
        close(ep);
    if (!counting) {
        /* a thread that never reached the barrier would hold the others there for good: meet it on its way out */
        pthread_barrier_wait(&connected_barrier);
    }
    return NULL;
}

/* load: the "load" command (this file's header).
 *   argv  PORT THREADS CONNECTIONS STREAMS SECONDS. Returns the exit status. */
static int load(char **argv)
{
    long port = number(argv[0], 65535), threads = number(argv[1], 256), connections = number(argv[2], 4096);
    long streams = number(argv[3], 100), seconds = number(argv[4], 3600);
    if (port < 1 || threads < 1 || connections < 1 || streams < 1 || seconds < 1) {
        fprintf(stderr, "quicbench load: PORT THREADS CONNECTIONS STREAMS SECONDS\n");
        return 2;
    }
    if (qp_setup() != 0) {
        fprintf(stderr, "quicbench: the library refused the QUIC configuration\n");
        return 1;
    }
    load_thread *t = calloc((size_t)threads, sizeof *t);
    if (t == NULL || pthread_barrier_init(&connected_barrier, NULL, (unsigned)threads) != 0)
        return 1;
    const char *spin = getenv("QUICBENCH_SPIN");
    const char *h3 = getenv("QUICBENCH_H3");
    const char *gro = getenv("QUICBENCH_GRO");
    h3_mode = h3 != NULL && strcmp(h3, "1") == 0;
    gro_mode = gro != NULL && strcmp(gro, "1") == 0;
    /* (M4 step 12f) The target: QUICBENCH_TARGET, "/" without it - a rival's file server (msquic's quicinteropserver)
       answers a file's path, where quicbench's own server answers any; refused past 256 octets rather than cut. */
    const char *target = getenv("QUICBENCH_TARGET");
    if (target == NULL || target[0] == '\0')
        target = "/";
    if (strlen(target) > 256) {
        fprintf(stderr, "quicbench: QUICBENCH_TARGET is longer than 256 octets\n");
        return 2;
    }
    request_line_length = (size_t)snprintf(request_line, sizeof request_line, "GET %s\r\n", target);
    if (h3_mode)
        h3_request_length = qp_h3_head(h3_request, target, 0);   /* (before any thread: they share it, read-only) */
    for (long i = 0; i < threads; i++) {
        t[i].port = (uint16_t)port;
        t[i].spin = spin != NULL && strcmp(spin, "1") == 0;
        t[i].connections = (int)connections;
        t[i].streams = (int)streams;
        t[i].seconds = (uint64_t)seconds;
        t[i].conns = calloc((size_t)connections, sizeof *t[i].conns);
        if (t[i].conns == NULL)
            return 1;
        for (long k = 0; k < connections; k++)
            t[i].conns[k].fd = -1;
        if (pthread_create(&t[i].thread, NULL, load_main, &t[i]) != 0)
            return 1;
    }
    uint64_t requests = 0, octets = 0, window = 0;
    int status = 0;
    for (long i = 0; i < threads; i++) {
        pthread_join(t[i].thread, NULL);
        if (t[i].failure[0] != '\0') {
            fprintf(stderr, "quicbench: thread %ld: %s\n", i, t[i].failure);
            status = 1;
        }
        requests += t[i].requests;
        octets += t[i].octets;
        if (t[i].window_us > window)
            window = t[i].window_us;
        free(t[i].conns);
    }
    double s = (double)window / 1e6;
    printf("quicbench: %llu requests, %llu octets in %.3f s: %.0f requests/s, %.1f MB/s\n", (unsigned long long)requests,
           (unsigned long long)octets, s, s > 0 ? (double)requests / s : 0.0, s > 0 ? (double)octets / s / 1e6 : 0.0);
    /* the load's own cost, on stderr (quic.sh reads stdout's line alone): the generator is a party to what the server
     * pays - on loopback a send wakes a sleeping receiver at the sender's expense, so how often the load slept moves the
     * server's system time */
    struct rusage u;
    if (getrusage(RUSAGE_SELF, &u) == 0 && requests > 0)
        fprintf(stderr, "quicbench: the load: %.1f us user and %.1f us system a request, %.3f sleeps a request\n",
                ((double)u.ru_utime.tv_sec * 1e6 + (double)u.ru_utime.tv_usec) / (double)requests,
                ((double)u.ru_stime.tv_sec * 1e6 + (double)u.ru_stime.tv_usec) / (double)requests,
                (double)u.ru_nvcsw / (double)requests);
    free(t);
    return status;
}

int main(int argc, char **argv)
{
    if (argc == 6 && strcmp(argv[1], "serve") == 0)
        return serve(argv + 2);
    if (argc == 7 && strcmp(argv[1], "load") == 0)
        return load(argv + 2);
    fprintf(stderr, "usage: quicbench serve PORT WORKERS epoll|uring ANSWER\n"
                    "       quicbench load PORT THREADS CONNECTIONS STREAMS SECONDS\n");
    return 2;
}
