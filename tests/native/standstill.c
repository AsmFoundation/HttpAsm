/*
 * standstill.c - a server whose process stands still for a while, and its clients, whose time is over meanwhile by the machine's clock (2027-01-01; src/HttpAsm/server.asm's read_clock).
 *
 * A process stands still when somebody stops it (a debugger, a container's freezer, SIGSTOP), and when its machine does (a virtual one that is paused, or moved to another host). Its clients know nothing of that. They send what they owe in
 * time, and it lies in their sockets as the process goes on. So a worker counts for them only time in which it could have read what they sent: whatever it comes too late from a wait is not theirs, and nobody is late as it comes back.
 *
 * The first thing that it hears then may be nothing at all. On Linux epoll_wait ends with EINTR in a process that was stopped and goes on, without a signal handler too (signal(7)), as if no client had sent anything. And what it hears next is of 64 clients, while
 * there are more.
 *
 * What has to hold, on epoll and on io_uring:
 *   - CLIENTS clients, who owe a request, the rest of a head or the rest of a content when their server is stopped, and send it while it stands still, for three times as long as they have for that: each of them is served;
 *   - IDLERS that owe the same and never send it: they lose their connections, and soon: time passes again once the server goes on, and what was over of theirs by the wait's end but for a tick or so stays over;
 *   - VISITORS over QUIC, who owe a request, and as many idlers, at a server that has nobody else: a worker waits for QUIC's timers by themselves, to the microsecond, and has to know of that wait's end too.
 *
 * Each backend has a child process of its own for the clients over TCP and another for those over QUIC, and that one has its server in yet another, which it stops and lets go on. Where the machine is so slow that a client is late before the server is stopped, all of it is
 * done again, a few times.
 *
 * Usage: standstill
 * Exit status: 0 when all of it held; 1 with what did not.
 * Build: tests/native/build.sh.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "httpasm.h"
#include "quic_peer.h"          /* the configurations of both ends over QUIC, and how a client sends */

enum {
    TIME = 500,                 /* ms: what a client has for each thing that it owes */
    STILL = 3 * TIME,           /* how long the server stands still */
    SOON = TIME / 2 + 100,      /* and how long an idler is there at the most once it goes on: less than what it had left as the server was stopped */
    CLIENTS = 150,              /* more than twice what a worker hears of at once (HA_EVENTS) */
    VISITORS = 24,              /* (each has a handshake to go through before the first one's time is over) */
    IDLERS = 6,
    OWED = 3,                   /* the things that may be owed over TCP; over QUIC it is the first of them alone */
    TRIES = 8,                  /* what a busy machine adds shows nothing: once in time is enough */
    PATIENCE = 20,              /* seconds: what comes later than that does not come */
    RUN_SECONDS = 90            /* a run that has not ended by then hangs */
};

static const char *const owed[OWED] = { "a request", "the rest of a head", "the rest of a content" };
static const char *const sent_first[OWED] = { "", "GET / HTTP/1.1\r\nHo", "POST / HTTP/1.1\r\nHost: t\r\nContent-Length: 8\r\n\r\nhalf" };
static const char *const sent_last[OWED] = { "GET / HTTP/1.1\r\nHost: t\r\n\r\n", "st: t\r\n\r\n", "rest" };

static const char *running;     /* the run's name, for what fails in it */
static long last_wait;          /* ms: how long the last idler was there, as it was last seen */

/* fail: says what did not hold, and ends the run.
 *   format  as printf's, with what it needs. */
__attribute__((noreturn, format(printf, 1, 2))) static void fail(const char *format, ...)
{
    va_list arguments;
    va_start(arguments, format);
    printf("standstill: %s: ", running);
    vprintf(format, arguments);
    printf("\n");
    va_end(arguments);
    exit(1);
}

/* now_ms: the monotonic clock. Returns ms. */
static long now_ms(void)
{
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return now.tv_sec * 1000L + now.tv_nsec / 1000000;
}

/* pause_ms: sleeps, for no less than that.
 *   ms  how long. */
static void pause_ms(long ms)
{
    for (long end = now_ms() + ms, left; (left = end - now_ms()) > 0;)
        usleep((useconds_t)left * 1000);
}

/* handler: answers everything with two octets. */
static void handler(void *context, httpasm_exchange *exchange)
{
    (void)context;
    httpasm_exchange_respond(exchange, 200, NULL, 0, (const uint8_t *)"ok", 2);
}

/* serve: the server's process: it serves until SIGTERM, and then ends as a program ought to.
 *   tell   a pipe's end: the port goes there
 *   uring  io_uring (where the kernel refuses it the worker is on epoll all the same)
 *   quic   QUIC at the same port as well (qp_setup went before). */
__attribute__((noreturn)) static void serve(int tell, int uring, int quic)
{
    prctl(PR_SET_PDEATHSIG, SIGKILL);           /* (a run that fails leaves none behind) */
    sigset_t ends;
    sigemptyset(&ends);
    sigaddset(&ends, SIGTERM);
    sigprocmask(SIG_BLOCK, &ends, NULL);        /* (before any thread of the library's, which has this mask then) */
    int error = 0;
    httpasm_server_options options = { .handler = handler, .workers = 1, .address4 = htonl(INADDR_LOOPBACK), .flags = uring ? HTTPASM_SERVER_URING : 0, .quic = quic ? qp_server_config() : NULL,
                                       .times = { .keep_alive_ms = TIME, .head_ms = TIME, .body_rate = 1000000000, .body_grace_ms = TIME } };    /* (a rate that nobody keeps: then the grace decides) */
    httpasm_server *server = httpasm_server_create(&options, &error);
    if (server == NULL || (error = httpasm_server_start(server)) != 0)
        fail("no server: %d", error);
    uint16_t port = (uint16_t)httpasm_server_port(server);
    if (write(tell, &port, sizeof port) != sizeof port)
        fail("nobody takes the port");
    int which = 0;
    while (sigwait(&ends, &which) != 0 || which != SIGTERM)
        ;
    httpasm_server_stop(server);
    httpasm_server_destroy(server);
    exit(0);
}

/* say: sends a text whole, as far as somebody takes it.
 *   to    the connection
 *   text  the octets; none is fine.
 * Returns 1, or 0 where the connection is over. */
static int say(int to, const char *text)
{
    size_t length = strlen(text);
    return length == 0 || send(to, text, length, MSG_NOSIGNAL) == (ssize_t)length;
}

/* connected: a client's connection, which waits PATIENCE for what it reads.
 *   port  the server's. */
static int connected(uint16_t port)
{
    int client = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    struct sockaddr_in server = { .sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    struct timeval patience = { .tv_sec = PATIENCE };
    if (client < 0 || connect(client, (struct sockaddr *)&server, sizeof server) != 0 || setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &patience, sizeof patience) != 0)
        fail("no connection: %s", strerror(errno));
    return client;
}

/* served: whether what a client reads next is an answer of 200. (It has less than a segment, so it comes in one piece.)
 *   client  the connection. */
static int served(int client)
{
    char answer[512];
    ssize_t n = recv(client, answer, sizeof answer, 0);
    return n > 12 && memcmp(answer, "HTTP/1.1 200", 12) == 0;
}

/* ended: whether the server ends a connection, whatever it says before that.
 *   client  the connection. */
static int ended(int client)
{
    char rest[512];
    ssize_t n;
    while ((n = recv(client, rest, sizeof rest, 0)) > 0)
        ;
    return n == 0 || errno == ECONNRESET;
}

/* stand_still: stops a server, and waits until it is.
 *   server  its process. */
static void stand_still(pid_t server)
{
    int status = 0;
    kill(server, SIGSTOP);
    while (waitpid(server, &status, WUNTRACED) < 0 && errno == EINTR)
        ;
    if (!WIFSTOPPED(status))
        fail("the server ended: %d", status);
}

/* visit: a client's connection over QUIC (hq-interop, where a request is a line and an answer its content), whose handshake is over.
 *   v     where it goes; qp_leave lets go of it again
 *   port  the server's. */
static void visit(struct qp_visitor *v, uint16_t port)
{
    if (qp_visit(v, &qp_client, port, PATIENCE * 1000) != 0)
        fail("no connection over QUIC");
}

/* attempt_quic: attempt, with clients over QUIC.
 *   server  the server's process
 *   port    where it listens.
 * Returns as attempt. */
static int attempt_quic(pid_t server, uint16_t port)
{
    static const uint8_t request[] = { 'G', 'E', 'T', ' ', '/', '\r', '\n' };     /* (read until it is acknowledged) */
    static struct qp_visitor visitors[VISITORS + IDLERS];
    long began = now_ms();
    for (int i = 0; i < VISITORS + IDLERS; i++)
        visit(&visitors[i], port);
    for (long end = now_ms() + 50; now_ms() < end; pause_ms(5))
        for (int i = 0; i < VISITORS + IDLERS; i++)
            qp_turn(&visitors[i], 0);           /* (acknowledged, all that the server said, so that it waits for nothing else) */
    stand_still(server);
    int in_time = now_ms() - began < TIME;
    for (int i = 0; i < VISITORS; i++) {
        int64_t stream = httpasm_quic_stream_open(visitors[i].quic, 0);
        if (stream < 0 || httpasm_quic_stream_write(visitors[i].quic, (uint64_t)stream, request, sizeof request, 1) != 0)
            fail("no stream for a request");
        qp_turn(&visitors[i], 0);
    }
    if (in_time)
        pause_ms(STILL);
    long goes_on = now_ms();
    kill(server, SIGCONT);
    if (in_time) {
        int lost = 0;
        for (int i = 0; i < VISITORS; i++)
            lost += !qp_until(&visitors[i], &visitors[i].answered, PATIENCE * 1000);
        if (lost != 0)
            fail("%d of %d clients were late because their server stood still: they owed %s", lost, VISITORS, owed[0]);
        for (int i = VISITORS; i < VISITORS + IDLERS; i++)
            if (!qp_until(&visitors[i], &visitors[i].over, PATIENCE * 1000))
                fail("a client that owes %s, and never sends it, is waited for still", owed[0]);
        last_wait = now_ms() - goes_on;
    }
    for (int i = 0; i < VISITORS + IDLERS; i++)
        qp_leave(&visitors[i]);
    return in_time && last_wait <= SOON;
}

/* attempt: one stop of a server, with all of its clients.
 *   server  its process
 *   port    where it listens.
 * Returns 1 where all held, 0 where the machine was too slow for it to mean anything, or an idler was there for too long. What else does not hold ends the run. */
static int attempt(pid_t server, uint16_t port)
{
    int clients[CLIENTS + IDLERS];
    long began = now_ms();
    for (int i = 0; i < CLIENTS + IDLERS; i++) {
        clients[i] = connected(port);
        say(clients[i], sent_first[i % OWED]);
    }
    pause_ms(50);                               /* (read, all of it, and the worker waits) */
    stand_still(server);
    int in_time = now_ms() - began < TIME;
    for (int i = 0; i < CLIENTS; i++)
        say(clients[i], sent_last[i % OWED]);
    if (in_time)
        pause_ms(STILL);
    long goes_on = now_ms();
    kill(server, SIGCONT);
    if (in_time) {
        int lost[OWED] = { 0 }, all = 0;
        for (int i = 0; i < CLIENTS; i++) {
            int lost_it = !served(clients[i]);
            lost[i % OWED] += lost_it;
            all += lost_it;
        }
        if (all != 0)
            fail("%d of %d clients were late because their server stood still: %d owed %s, %d %s, %d %s", all, CLIENTS, lost[0], owed[0], lost[1], owed[1], lost[2], owed[2]);
        for (int i = CLIENTS; i < CLIENTS + IDLERS; i++)
            if (!ended(clients[i]))
                fail("a client that owes %s, and never sends it, is waited for still", owed[i % OWED]);
        last_wait = now_ms() - goes_on;
    }
    for (int i = 0; i < CLIENTS + IDLERS; i++)
        close(clients[i]);
    return in_time && last_wait <= SOON;
}

/* run: one backend, and one kind of client.
 *   uring, quic  as serve's. */
static void run(int uring, int quic)
{
    int tells[2], status = 0;
    uint16_t port = 0;
    if (quic && qp_setup() != 0)
        fail("no configuration for QUIC");
    if (pipe(tells) != 0)
        fail("no pipe");
    pid_t server = fork();
    if (server == 0)
        serve(tells[1], uring, quic);
    if (server < 0 || read(tells[0], &port, sizeof port) != sizeof port)
        fail("no server");
    int left = TRIES;
    while (left > 0 && !(quic ? attempt_quic : attempt)(server, port))
        left--;
    if (left == 0)
        fail("%d times: the machine needed more than %d ms for %d connections, or a client that never pays was there for more than %d ms (%ld)", TRIES, TIME, (quic ? VISITORS : CLIENTS) + IDLERS, SOON, last_wait);
    kill(server, SIGTERM);
    while (waitpid(server, &status, 0) < 0 && errno == EINTR)
        ;
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
        fail("the server did not end as it ought to: %d", status);
}

/* main: both backends, each with both kinds of clients, beside one another. Returns 0 when all held. */
int main(void)
{
    static const char *const names[] = { "epoll", "io_uring", "epoll, over QUIC", "io_uring, over QUIC" };
    enum { RUNS = sizeof names / sizeof names[0] };
    pid_t runs[RUNS];
    int failed = 0;
    printf("standstill: a server that stands still for %d ms, whose clients have %d\n", STILL, TIME);
    fflush(stdout);                             /* (a child must not inherit unwritten output) */
    for (int i = 0; i < RUNS; i++) {
        runs[i] = fork();
        if (runs[i] == 0) {
            alarm(RUN_SECONDS);
            running = names[i];
            run(i & 1, i >> 1);
            exit(0);
        }
    }
    for (int i = 0; i < RUNS; i++) {
        int status = 0;
        while (runs[i] > 0 && waitpid(runs[i], &status, 0) < 0 && errno == EINTR)
            ;
        int good = runs[i] > 0 && WIFEXITED(status) && WEXITSTATUS(status) == 0;
        printf("  %s: %s\n", names[i], good ? "held" : "FAILED");
        failed += !good;
    }
    printf("standstill: %s\n", failed != 0 ? "FAILED" : "all held");
    return failed != 0;
}
