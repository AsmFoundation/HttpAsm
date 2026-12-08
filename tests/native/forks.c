/*
 * forks.c - proves that the server's event registrations and its listening end with its own
 * descriptors, whatever other processes hold: a connection the server closed gets no more
 * events, a stopping server's listener stops reporting and stops listening, and a restart's
 * listeners take every connection, while a child holds copies of the server's descriptors.
 * Every fork() makes such a child for a while (the server's descriptors are CLOEXEC, so an exec
 * drops them, but between the fork and the exec the child holds every one of them), and a child
 * that never execs holds them for its whole life. A process that embeds the server and starts
 * other programs - a .NET application calling Process.Start, a test suite running tools - forks
 * at moments the server cannot know.
 *
 * Why it matters: epoll's interest list holds (descriptor, open file description) pairs, and a
 * close() takes a pair off only once every descriptor of the description is closed (epoll(7),
 * "Will closing a file descriptor cause it to be removed from all epoll interest lists?"). A
 * server that counts on close() keeps the registration while a child holds a copy: the closed
 * connection's events go on coming, level-triggered, carrying the pointer of memory the server
 * freed. The worker spins on them, reads the freed memory, and once that memory is the next
 * connection's, treats that connection by the dead one's events and closes it. The .NET suite
 * met it as h2spec's "Error: EOF" (connections closed mid-handshake) and a "double free or
 * corruption (out)" abort, whenever tests that start processes ran beside the HTTP/2 ones.
 * libuv removes each descriptor from its epoll set before closing it for the same reason.
 *
 * The listener's own life is the same story: close() ends a socket only with its last
 * descriptor, so a listener a child holds stays listening in its port's SO_REUSEPORT group, and
 * the kernel queues a share of the port's new connections on it - after a restart, beside the
 * new listeners - nobody accepting them, until the child's copy goes and they are reset. The
 * .NET suite met it as "Connection reset by peer" on the first connection after a restart
 * (ServerTests.WaitsWithEpollUnlessAskedForIoUring, 2026-12-03, once in ten whole runs: another
 * test's Process.Start forked across the stop). The server now shuts its listener before the
 * close (shutdown(SHUT_RD): Linux ends a listener's listening at once, whoever holds it).
 *
 * Each scenario runs one worker on the backend HTTPASM_TEST_IO names (uring: io_uring; anything
 * else: epoll) - listening on 127.0.0.1 and ::1 since M4 step 6a, a listener per family, so every
 * check of a listener's end holds for both families' (a refusal is checked on each) -, and holds a
 * child (forked, blocked on a pipe) across the part that matters:
 *   1. connection: connection A answered; the child forked (it holds the server's end of A); A
 *      closed by the client and the server's end seen closed (/proc/self/fd); three new
 *      connections answered twice each and kept open (the first is the likeliest to get A's
 *      freed memory); then the process' CPU time over a quiet window: a worker spinning on A's
 *      events takes all of it, an idle one next to none. After the child is released, one more
 *      connection is answered (the server still serves).
 *   2. listener: a request deferred (the stop then waits for its answer); the child forked (it
 *      holds the listener); httpasm_server_stop on a thread, and the listener seen closed; a
 *      connection to the port refused (ECONNREFUSED: the shut listener no longer listens, the
 *      child's copy notwithstanding - before the shut, the kernel queued the connection on it);
 *      the CPU time over a quiet window again (a registration the child's copy kept alive
 *      would report the shut socket's EPOLLHUP at every wait); then the deferred answer, which
 *      its client must get whole, and the stop must finish.
 *   3. restart: the child forked (it holds the listener); httpasm_server_stop; a connection to
 *      the port refused; httpasm_server_start again, on the same port; then RESTART_CONNECTIONS
 *      connections, one after another, each answered - every one reached the new listener,
 *      none queued on the old one (which, kept listening by the child's copy, would share the
 *      port's SO_REUSEPORT group with the new one and take about half of them, each answer then
 *      timing out: 2^-32 is the chance of a server that kept it passing).
 *   4. failed start: a start whose every listener listens fails (this program's pthread_create,
 *      interposed for the whole process as faults.c's allocator is, forks the child at its
 *      first call - the first worker's thread, after every worker opened - and fails with
 *      EAGAIN); a connection to the port refused (the failed start's listeners shut before
 *      their close, held by the child or not); the child released, the next start serves.
 *   5. (M4 step 6b) QUIC restart: a QUIC server of two workers (a UDP socket per worker and
 *      family, the steering program on each family's SO_REUSEPORT group) serving a request
 *      (quic_peer.h: the library's own QUIC client); the child forked (it holds every UDP
 *      socket); the stop and the start again on the same port; then 16 QUIC connections in a row,
 *      each a handshake and a request answered. A UDP socket's close() keeps it in its group too
 *      while a copy lives, and shutdown() does nothing for one: kept, the old sockets would lead
 *      the groups the restart's join, and the steering program, which names a worker by its index
 *      in the group, would send every datagram to them - no handshake would complete. The server
 *      binds each UDP socket to an interface index no interface has before its close
 *      (close_worker's detach: the rehash takes it out of the group; Linux 5.7+ allows it
 *      unprivileged), so the child's copies take nothing.
 *
 * Usage: forks            (HTTPASM_TEST_IO=uring: the server on io_uring)
 * Exit status: 0 when every check held; 1 when one did not (printed); 2 when the setup failed.
 * Build: tests/native/build.sh.
 */
#define _GNU_SOURCE                                 /* RTLD_NEXT: the C library's pthread_create */
#include <arpa/inet.h>
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "httpasm.h"
#include "quic_peer.h"                              /* (M4 step 6b) scenario 5's QUIC server and client */

/* The handler's one answer body: read_answer expects exactly these octets after each head. */
static const char body[] = "forked";

/* The quiet window (ms) and the CPU time the whole process may take over it (ms). A worker
 * spinning on stale events takes the window whole (or its share of a CPU under load, which on
 * any machine this runs on is far above the bound); an idle process takes well under 1 ms. */
#define QUIET_MS 300
#define QUIET_CPU_MS 60

/* How long a client waits for an answer, and the setup waits for the server, in ms: a server
 * that broke must fail the run, not hang it. */
#define ANSWER_TIMEOUT_MS 5000
#define WAIT_MS 2000

/* Scenario 3's connections after the restart: with the old listener kept in the port's group, each
 * would reach it with a chance of about one half (the group's hash of its addresses and ports), so
 * a server that keeps it passes with a chance of 2^-32; each takes well under a millisecond. */
#define RESTART_CONNECTIONS 32

/* The exchange the handler deferred (scenario 2), answered by main once the window is over. */
static _Atomic(httpasm_exchange *) deferred;

/* handler: answers every request 200 with `body` at once, except a request for /defer, which it
 * defers and leaves in `deferred` for main to answer.
 *   context  unused; exchange  the request. */
static void handler(void *context, httpasm_exchange *exchange)
{
    (void)context;
    const httpasm_request *request = httpasm_exchange_request(exchange);
    if (request->target_length == 6 && memcmp(request->target, "/defer", 6) == 0
        && httpasm_exchange_defer(exchange) == 0) {
        atomic_store(&deferred, exchange);
        return;
    }
    httpasm_exchange_respond(exchange, 200, NULL, 0, (const uint8_t *)body, sizeof body - 1);
}

/* monotonic_ms: CLOCK_MONOTONIC in milliseconds (deadlines). */
static double monotonic_ms(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec * 1e3 + (double)t.tv_nsec / 1e6;
}

/* cpu_ms: the CPU time of the whole process in milliseconds - every thread, so the server's
 * worker too (this program's own threads sleep or block while it is measured). */
static double cpu_ms(void)
{
    struct timespec t;
    clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &t);
    return (double)t.tv_sec * 1e3 + (double)t.tv_nsec / 1e6;
}

/* sleep_ms: sleeps `ms` milliseconds, resumed after a signal.
 *   ms  the time, 0 to 999,999. */
static void sleep_ms(long ms)
{
    struct timespec t = { .tv_sec = ms / 1000, .tv_nsec = (ms % 1000) * 1000000L };
    while (nanosleep(&t, &t) != 0 && errno == EINTR) {
    }
}

/* descriptors: how many descriptors the process has open (/proc/self/fd's entries, the listing's
 * own descriptor left out). Returns the count, or -1 when /proc cannot be read. */
static int descriptors(void)
{
    DIR *listing = opendir("/proc/self/fd");
    if (listing == NULL)
        return -1;
    int count = 0;
    struct dirent *entry;
    while ((entry = readdir(listing)) != NULL)
        if (entry->d_name[0] != '.')
            count++;
    closedir(listing);
    return count - 1;                               /* the listing's own */
}

/* wait_descriptors: waits up to WAIT_MS for the process to have `most` descriptors open or
 * fewer - how this program sees the server close one of its own (the child's copies are the
 * child's: they do not count here).
 *   most  the count to reach.
 * Returns 1 when it was reached, 0 at the deadline. */
static int wait_descriptors(int most)
{
    double deadline = monotonic_ms() + WAIT_MS;
    for (;;) {
        int open = descriptors();
        if (open >= 0 && open <= most)
            return 1;
        if (monotonic_ms() > deadline)
            return 0;
        sleep_ms(1);
    }
}

/* connect_loopback: connects fd to port on the loopback address of a family - 127.0.0.1, or ::1
 * when ipv6 (M4 step 6a).
 *   fd  a socket of that family; ipv6  nonzero for IPv6; port  the server's.
 * Returns connect's answer (0, or -1 with errno set). */
static int connect_loopback(int fd, int ipv6, uint16_t port)
{
    struct sockaddr_in to = { .sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    struct sockaddr_in6 to6 = { .sin6_family = AF_INET6, .sin6_port = htons(port), .sin6_addr = IN6ADDR_LOOPBACK_INIT };
    return ipv6 ? connect(fd, (struct sockaddr *)&to6, sizeof to6) : connect(fd, (struct sockaddr *)&to, sizeof to);
}

/* dial_at: a client socket connected to 127.0.0.1:port, or [::1]:port when ipv6 (M4 step 6a), its
 * reads timed out after ANSWER_TIMEOUT_MS (a read that times out fails the check it serves).
 *   ipv6  nonzero for IPv6; port  the server's.
 * Returns the socket, or -1 (printed). */
static int dial_at(int ipv6, uint16_t port)
{
    int fd = socket(ipv6 ? AF_INET6 : AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        perror("forks: socket");
        return -1;
    }
    struct timeval timeout = { .tv_sec = ANSWER_TIMEOUT_MS / 1000, .tv_usec = 0 };
    if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout) != 0 || connect_loopback(fd, ipv6, port) != 0) {
        perror("forks: connect");
        close(fd);
        return -1;
    }
    return fd;
}

/* dial: dial_at over IPv4. */
static int dial(uint16_t port)
{
    return dial_at(0, port);
}

/* refused_at: checks that no socket listens on port at one family's loopback address - a
 * connection to it is refused (ECONNREFUSED), the stopped server's listener included, whatever
 * copies of it the child holds.
 *   ipv6  nonzero for ::1, else 127.0.0.1; port  the stopped server's; what  the check's name.
 * Returns 0 when refused; 1 (printed) when the connection was made (a listener took it into its
 * queue, nobody accepting from it) or failed otherwise. */
static int refused_at(int ipv6, uint16_t port, const char *what)
{
    int fd = socket(ipv6 ? AF_INET6 : AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        perror("forks: socket");
        return 1;
    }
    int made = connect_loopback(fd, ipv6, port);
    int error = errno;                              /* close may change it */
    close(fd);
    if (made == 0) {
        fprintf(stderr, "forks: %s: a connection to port %u over %s was made - a listener the child's copy keeps "
                "listening took it, nobody accepting\n", what, port, ipv6 ? "IPv6" : "IPv4");
        return 1;
    }
    if (error != ECONNREFUSED) {
        fprintf(stderr, "forks: %s: connect over %s failed with %s, not ECONNREFUSED\n", what, ipv6 ? "IPv6" : "IPv4",
                strerror(error));
        return 1;
    }
    return 0;
}

/* refused: refused_at on both families (M4 step 6a: the server listens on both). */
static int refused(uint16_t port, const char *what)
{
    return refused_at(0, port, what) | refused_at(1, port, what);
}

/* send_request: sends one keep-alive GET.
 *   fd  a connected socket; target  the request-target ("/" or "/defer").
 * Returns 0, or -1 (printed). */
static int send_request(int fd, const char *target)
{
    char request[128];
    int length = snprintf(request, sizeof request, "GET %s HTTP/1.1\r\nHost: t\r\n\r\n", target);
    if (write(fd, request, (size_t)length) != length) {
        perror("forks: write");
        return -1;
    }
    return 0;
}

/* read_answer: reads one answer - its head, then the body's octets (the handler's only body, so
 * a keep-alive answer ends right there) - and checks it is a 200 carrying `body`. A read an
 * interruption ends (EINTR: a socket read under SO_RCVTIMEO is not restarted - a signal, or the
 * kernel's io_uring notifying this thread, as a server's ring made here may) is read again, until
 * ANSWER_TIMEOUT_MS from the first read: an interruption is not the server's answer.
 *   fd  the socket; what  the check's name, for the message.
 * Returns 0 when a whole 200 came; -1 (printed) when the connection ended, failed or timed out
 * first, or the answer is another. */
static int read_answer(int fd, const char *what)
{
    char answer[2048];
    size_t used = 0;
    double deadline = monotonic_ms() + ANSWER_TIMEOUT_MS;
    for (;;) {
        answer[used] = 0;
        const char *end = strstr(answer, "\r\n\r\n");
        if (end != NULL && used >= (size_t)(end - answer) + 4 + sizeof body - 1)
            break;
        if (used == sizeof answer - 1) {
            fprintf(stderr, "forks: %s: an answer longer than %zu octets\n", what, sizeof answer - 1);
            return -1;
        }
        ssize_t n = read(fd, answer + used, sizeof answer - 1 - used);
        if (n < 0 && errno == EINTR && monotonic_ms() < deadline)
            continue;
        if (n <= 0) {
            fprintf(stderr, "forks: %s: %s after %zu octets of the answer\n", what,
                    n == 0 ? "the server closed the connection" : strerror(errno), used);
            return -1;
        }
        used += (size_t)n;
    }
    const char *end = strstr(answer, "\r\n\r\n");
    if (strncmp(answer, "HTTP/1.1 200 ", 13) != 0 || memcmp(end + 4, body, sizeof body - 1) != 0) {
        fprintf(stderr, "forks: %s: not a 200 with the body: %s\n", what, answer);
        return -1;
    }
    return 0;
}

/* ask: one request and its answer on a keep-alive connection.
 *   fd  the socket; what  the check's name.
 * Returns 0, or -1 (printed). */
static int ask(int fd, const char *what)
{
    return send_request(fd, "/") != 0 ? -1 : read_answer(fd, what);
}

/* hold: forks a child that holds a copy of every descriptor the process has until released. The
 * child closes its copy of the gate's write end, blocks reading the read end, and _exits: only
 * async-signal-safe calls, as a fork of a process with threads must (the server's worker runs).
 *   gate  receives the gate's write end: closing it releases the child.
 * Returns the child's pid, or -1 (printed). */
static pid_t hold(int *gate)
{
    int pipe_fds[2];
    if (pipe(pipe_fds) != 0) {
        perror("forks: pipe");
        return -1;
    }
    pid_t child = fork();
    if (child < 0) {
        perror("forks: fork");
        close(pipe_fds[0]);
        close(pipe_fds[1]);
        return -1;
    }
    if (child == 0) {
        char octet;
        close(pipe_fds[1]);
        while (read(pipe_fds[0], &octet, 1) < 0 && errno == EINTR) {
        }
        _exit(0);
    }
    close(pipe_fds[0]);
    *gate = pipe_fds[1];
    return child;
}

/* release: lets the child go (its gate closed: its read sees the end) and reaps it.
 *   child  hold's pid; gate  hold's write end.
 * Returns 0, or -1 (printed) when the child could not be reaped or did not exit with 0. */
static int release(pid_t child, int gate)
{
    close(gate);
    int status = 0;
    pid_t reaped;
    while ((reaped = waitpid(child, &status, 0)) < 0 && errno == EINTR) {
    }
    if (reaped != child || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr, "forks: the child did not end as it should (status %d)\n", status);
        return -1;
    }
    return 0;
}

/* start_server: a server of one worker (every connection on the one epoll instance or ring the
 * scenario looks at) on 127.0.0.1 and ::1 (M4 step 6a: a listener per family), any port, on
 * HTTPASM_TEST_IO's backend.
 *   uring  nonzero: io_uring, checked to be what the server runs on.
 * Returns the started server, or NULL (printed). */
static httpasm_server *start_server(int uring)
{
    httpasm_server_options options;
    memset(&options, 0, sizeof options);
    options.handler = handler;
    options.workers = 1;
    options.address4 = htonl(INADDR_LOOPBACK);
    options.address6[15] = 1;                       /* ::1: both addresses, both families */
    options.flags = uring ? HTTPASM_SERVER_URING : 0;
    int error = 0;
    httpasm_server *server = httpasm_server_create(&options, &error);
    if (server == NULL || httpasm_server_start(server) != 0) {
        fprintf(stderr, "forks: the server did not start (error %d)\n", error);
        if (server != NULL)
            httpasm_server_destroy(server);
        return NULL;
    }
    if (httpasm_server_io(server) != (uring ? HTTPASM_SERVER_IO_URING : HTTPASM_SERVER_IO_EPOLL)) {
        fprintf(stderr, "forks: the server runs on another backend than asked (io %u)\n", httpasm_server_io(server));
        httpasm_server_destroy(server);
        return NULL;
    }
    return server;
}

/* quiet_cpu: the process' CPU time over QUIET_MS of sleep, against QUIET_CPU_MS.
 *   what  the moment measured, for the message.
 * Returns 0 when under the bound; 1 (printed) when over: a worker spinning. */
static int quiet_cpu(const char *what)
{
    double before = cpu_ms();
    sleep_ms(QUIET_MS);
    double used = cpu_ms() - before;
    if (used > QUIET_CPU_MS) {
        fprintf(stderr, "forks: %s: the process ran %.1f ms of a %d ms quiet window (a worker spinning on events "
                "for a descriptor it closed)\n", what, used, QUIET_MS);
        return 1;
    }
    return 0;
}

/* A stop on its own thread (scenario 2): httpasm_server_stop blocks until the deferred answer
 * leaves, and main must answer it meanwhile. */
typedef struct stopper {
    httpasm_server *server;     /* in */
    atomic_int done;            /* set when httpasm_server_stop returned */
} stopper;

/* stop_thread: stops the server and says so.
 *   argument  the stopper. Returns NULL. */
static void *stop_thread(void *argument)
{
    stopper *s = argument;
    httpasm_server_stop(s->server);
    atomic_store(&s->done, 1);
    return NULL;
}

/* scenario_connection: scenario 1 (the file's header).
 *   uring  the backend.
 * Returns 0, 1 when a check failed (printed), 2 when the setup failed. */
static int scenario_connection(int uring)
{
    httpasm_server *server = start_server(uring);
    if (server == NULL)
        return 2;
    uint16_t port = httpasm_server_port(server);
    int a = dial(port);
    if (a < 0 || ask(a, "connection A's request") != 0) {
        httpasm_server_destroy(server);
        return 2;
    }
    int gate = -1;
    pid_t child = hold(&gate);
    int before = descriptors();                     /* (the gate's write end counted) */
    if (before < 0 || child < 0) {
        httpasm_server_destroy(server);
        return 2;
    }

    int failed = 0;
    /* the child holds our end of A too, so a close alone would send nothing: shutdown ends the
       socket itself (its FIN goes whoever holds copies), then our descriptor goes */
    shutdown(a, SHUT_WR);
    close(a);
    /* our end of A, then the server's (it reads the end and closes its descriptor; the child's
       copy keeps the file description, and with it any registration close() left behind) */
    if (!wait_descriptors(before - 2)) {
        fprintf(stderr, "forks: connection: the server never closed its end of connection A (%d descriptors open, "
                "%d before A closed)\n", descriptors(), before);
        failed = 1;
    }
    int kept[3] = { -1, -1, -1 };
    for (int i = 0; i < 3; i++) {
        char what[64];
        snprintf(what, sizeof what, "connection %d after A closed", i + 1);
        kept[i] = dial(port);
        if (kept[i] < 0 || ask(kept[i], what) != 0 || ask(kept[i], what) != 0)
            failed = 1;
    }
    failed |= quiet_cpu("connection: after A closed, a child holding the server's end of it");
    if (release(child, gate) != 0)
        failed = 1;
    for (int i = 0; i < 3; i++)
        if (kept[i] >= 0)
            close(kept[i]);
    int last = dial(port);
    if (last < 0 || ask(last, "a connection after the child ended") != 0)
        failed = 1;
    if (last >= 0)
        close(last);
    httpasm_server_destroy(server);
    if (!failed)
        printf("forks: connection (%s): a closed connection's end held by a child: no more events, the next connections served\n",
               uring ? "io_uring" : "epoll");
    return failed;
}

/* scenario_listener: scenario 2 (the file's header).
 *   uring  the backend.
 * Returns 0, 1 when a check failed (printed), 2 when the setup failed. */
static int scenario_listener(int uring)
{
    httpasm_server *server = start_server(uring);
    if (server == NULL)
        return 2;
    uint16_t port = httpasm_server_port(server);
    atomic_store(&deferred, NULL);
    int d = dial(port);
    if (d < 0 || send_request(d, "/defer") != 0) {
        httpasm_server_destroy(server);
        return 2;
    }
    double deadline = monotonic_ms() + WAIT_MS;
    while (atomic_load(&deferred) == NULL && monotonic_ms() < deadline)
        sleep_ms(1);
    if (atomic_load(&deferred) == NULL) {
        fprintf(stderr, "forks: listener: the request was never deferred\n");
        httpasm_server_destroy(server);
        return 2;
    }
    int gate = -1;
    pid_t child = hold(&gate);
    int before = descriptors();                     /* (the gate's write end counted) */
    if (before < 0 || child < 0) {
        httpasm_exchange_respond(atomic_load(&deferred), 200, NULL, 0, (const uint8_t *)body, sizeof body - 1);
        httpasm_server_destroy(server);
        return 2;
    }

    int failed = 0;
    stopper s = { .server = server };
    atomic_init(&s.done, 0);
    pthread_t thread;
    if (pthread_create(&thread, NULL, stop_thread, &s) != 0) {
        fprintf(stderr, "forks: listener: no thread for the stop\n");
        httpasm_exchange_respond(atomic_load(&deferred), 200, NULL, 0, (const uint8_t *)body, sizeof body - 1);
        release(child, gate);
        httpasm_server_destroy(server);
        return 2;
    }
    /* the stop closes the listeners, both families' (the deferred connection is busy: it stays) */
    if (!wait_descriptors(before - 2)) {
        fprintf(stderr, "forks: listener: the stopping server never closed its two listeners (%d descriptors open, "
                "%d before the stop)\n", descriptors(), before);
        failed = 1;
    }
    /* the listener was shut before its close: the child's copy keeps a socket that no longer
       listens, so a connection is refused - never queued where nobody accepts (before the shut, the
       copy kept the socket listening and the kernel queued this connection on it) */
    failed |= refused(port, "listener: a stopping server's listener held by a child");
    /* the shut socket reports EPOLLHUP: a registration the child's copy kept would spin the
       worker through the grace (its interest leaves before the shut: begin_stop) */
    failed |= quiet_cpu("listener: a stopping server's listener held by a child, shut");
    httpasm_exchange_respond(atomic_load(&deferred), 200, NULL, 0, (const uint8_t *)body, sizeof body - 1);
    if (read_answer(d, "listener: the deferred answer") != 0)
        failed = 1;
    deadline = monotonic_ms() + 10000;              /* the stop's grace is 5 s */
    while (!atomic_load(&s.done) && monotonic_ms() < deadline)
        sleep_ms(1);
    if (!atomic_load(&s.done)) {
        /* a stuck worker would keep the thread forever: report and leave without joining */
        fprintf(stderr, "forks: listener: the stop never finished\n");
        return 1;
    }
    pthread_join(thread, NULL);
    if (release(child, gate) != 0)
        failed = 1;
    close(d);
    httpasm_server_destroy(server);
    if (!failed)
        printf("forks: listener (%s): a stopping server's listener held by a child: refusing, no more events, the stop "
               "finished\n", uring ? "io_uring" : "epoll");
    return failed;
}

/* scenario_restart: scenario 3 (the file's header).
 *   uring  the backend.
 * Returns 0, 1 when a check failed (printed), 2 when the setup failed. */
static int scenario_restart(int uring)
{
    httpasm_server *server = start_server(uring);
    if (server == NULL)
        return 2;
    uint16_t port = httpasm_server_port(server);
    int gate = -1;
    pid_t child = hold(&gate);
    if (child < 0) {
        httpasm_server_destroy(server);
        return 2;
    }

    int failed = 0;
    httpasm_server_stop(server);
    failed |= refused(port, "restart: a stopped server's listener held by a child");
    int started = httpasm_server_start(server);
    if (started != 0 || httpasm_server_port(server) != port) {
        fprintf(stderr, "forks: restart: the server did not start again on its port (%d, port %u, was %u)\n", started,
                httpasm_server_port(server), port);
        release(child, gate);
        httpasm_server_destroy(server);
        return 2;
    }
    /* every connection reaches the new listener: one that reached a listener the child's copy
       kept would wait for an answer until ANSWER_TIMEOUT_MS, so the first such ends the loop */
    for (int i = 0; i < RESTART_CONNECTIONS && !failed; i++) {
        char what[64];
        snprintf(what, sizeof what, "restart: connection %d after the restart", i + 1);
        int fd = dial_at(i & 1, port);              /* (6a) the families in turn */
        if (fd < 0 || ask(fd, what) != 0)
            failed = 1;
        if (fd >= 0)
            close(fd);
    }
    if (release(child, gate) != 0)
        failed = 1;
    httpasm_server_destroy(server);
    if (!failed)
        printf("forks: restart (%s): a server stopped while a child held its listener: refusing, then all %d connections "
               "to its restart served\n", uring ? "io_uring" : "epoll", RESTART_CONNECTIONS);
    return failed;
}

/* The C library's pthread_create, found by main (dlsym's RTLD_NEXT: the definition after this
 * program's own), which the interposed one below calls for every thread it lets be made. */
static int (*real_pthread_create)(pthread_t *, const pthread_attr_t *, void *(*)(void *), void *);

/* Scenario 4's fault: set, the next pthread_create - the start's first worker thread, made only
 * once every worker opened its listener - forks the holder into failed_start_child and
 * failed_start_gate, and fails with EAGAIN (as a process out of threads would see it), once. */
static atomic_int fail_next_thread;
static pid_t failed_start_child = -1;
static int failed_start_gate = -1;

/* pthread_create: interposed on the C library's for the whole process - libhttpasm.so's calls
 * through its PLT included, as faults.c's allocator is - passing every call through, but the one
 * fail_next_thread arms (above). Called before main has found the real one (it is not: nothing
 * here starts a thread before main), it fails with EAGAIN rather than jump through NULL.
 *   thread, attributes, start, argument  pthread_create's.
 * Returns the C library's answer, or EAGAIN for the armed call (no thread made). */
int pthread_create(pthread_t *thread, const pthread_attr_t *attributes, void *(*start)(void *), void *argument)
{
    if (atomic_exchange(&fail_next_thread, 0)) {
        failed_start_child = hold(&failed_start_gate);
        return EAGAIN;
    }
    if (real_pthread_create == NULL)
        return EAGAIN;
    return real_pthread_create(thread, attributes, start, argument);
}

/* scenario_failed_start: scenario 4 (the file's header).
 *   uring  the backend.
 * Returns 0, 1 when a check failed (printed), 2 when the setup failed. */
static int scenario_failed_start(int uring)
{
    httpasm_server_options options;
    memset(&options, 0, sizeof options);
    options.handler = handler;
    options.workers = 1;
    options.address4 = htonl(INADDR_LOOPBACK);
    options.address6[15] = 1;                       /* ::1: both addresses, both families */
    options.flags = uring ? HTTPASM_SERVER_URING : 0;
    int error = 0;
    httpasm_server *server = httpasm_server_create(&options, &error);
    if (server == NULL) {
        fprintf(stderr, "forks: failed start: no server (error %d)\n", error);
        return 2;
    }
    failed_start_child = -1;
    atomic_store(&fail_next_thread, 1);
    int started = httpasm_server_start(server);
    atomic_store(&fail_next_thread, 0);             /* (consumed by the start, unless it never got there) */
    uint16_t port = httpasm_server_port(server);    /* the kernel's choice, learned by the worker's open */
    if (started != -EAGAIN || failed_start_child < 0 || port == 0) {
        fprintf(stderr, "forks: failed start: the start did not fail where the interposed pthread_create failed it "
                "(%d, port %u)\n", started, port);
        if (failed_start_child >= 0)
            release(failed_start_child, failed_start_gate);
        httpasm_server_destroy(server);
        return 2;
    }

    /* the start's listeners were listening when the child forked: shut by close_worker before
       their close, the child's copies hold sockets that no longer listen */
    int failed = refused(port, "failed start: a failed start's listener held by a child");
    if (release(failed_start_child, failed_start_gate) != 0)
        failed = 1;
    /* nothing of the failed start stays in the way: the next start serves */
    started = httpasm_server_start(server);
    if (started != 0) {
        fprintf(stderr, "forks: failed start: the next start failed (%d)\n", started);
        failed = 1;
    } else {
        int fd = dial(httpasm_server_port(server));
        if (fd < 0 || ask(fd, "failed start: a connection to the next start") != 0)
            failed = 1;
        if (fd >= 0)
            close(fd);
    }
    httpasm_server_destroy(server);
    if (!failed)
        printf("forks: failed start (%s): a failed start's listener held by a child: refusing; the next start served\n",
               uring ? "io_uring" : "epoll");
    return failed;
}

/* scenario_quic_restart: scenario 5 (the file's header): (M4 step 6b) a QUIC server of QUIC_WORKERS workers (each a UDP
 * socket per family in the port's SO_REUSEPORT groups, the steering program on them), a request served; the child forked
 * (it holds every UDP socket); the stop, and the start again on the same port; then QUIC_RESTART_CONNECTIONS connections,
 * one after another, each a handshake and a request answered within QUIC_RESTART_MS. With the stopped start's sockets
 * kept in the groups by the child's copies, the new sockets would join those groups behind them, and the steering
 * program - which names a worker by its index in the group - would send every datagram to the old sockets: no handshake
 * would complete. The server takes each UDP socket out of its group before the close (close_worker's detach), so the
 * child's copies take nothing.
 *   uring  the backend.
 * Returns 0, 1 when a check failed (printed), 2 when the setup failed. */
#define QUIC_WORKERS 2
#define QUIC_RESTART_CONNECTIONS 16
#define QUIC_RESTART_MS 3000

static int scenario_quic_restart(int uring)
{
    if (qp_setup() != 0) {
        fprintf(stderr, "forks: quic restart: the QUIC configurations were refused\n");
        return 2;
    }
    httpasm_server_options options;
    memset(&options, 0, sizeof options);
    options.handler = handler;
    options.workers = QUIC_WORKERS;
    options.address4 = htonl(INADDR_LOOPBACK);
    options.address6[15] = 1;                       /* ::1: both families' groups */
    options.flags = uring ? HTTPASM_SERVER_URING : 0;
    options.quic = qp_server_config();
    int error = 0;
    httpasm_server *server = httpasm_server_create(&options, &error);
    if (server == NULL || httpasm_server_start(server) != 0) {
        fprintf(stderr, "forks: quic restart: the server did not start (error %d)\n", error);
        if (server != NULL)
            httpasm_server_destroy(server);
        return 2;
    }
    uint16_t port = httpasm_server_port(server);
    uint8_t answer[64];
    if (qp_get(0, port, "/", answer, sizeof answer, QUIC_RESTART_MS, NULL) != (long)(sizeof body - 1)) {
        fprintf(stderr, "forks: quic restart: the first request was not answered\n");
        httpasm_server_destroy(server);
        return 2;
    }
    int gate = -1;
    pid_t child = hold(&gate);
    if (child < 0) {
        httpasm_server_destroy(server);
        return 2;
    }

    int failed = 0;
    httpasm_server_stop(server);
    int started = httpasm_server_start(server);
    if (started != 0 || httpasm_server_port(server) != port) {
        fprintf(stderr, "forks: quic restart: the server did not start again on its port (%d, port %u, was %u)\n", started,
                httpasm_server_port(server), port);
        release(child, gate);
        httpasm_server_destroy(server);
        return 2;
    }
    for (int i = 0; i < QUIC_RESTART_CONNECTIONS && !failed; i++) {
        double start = monotonic_ms();
        long got = qp_get(i & 1, port, "/", answer, sizeof answer, QUIC_RESTART_MS, NULL);   /* the families in turn */
        if (got != (long)(sizeof body - 1) || memcmp(answer, body, sizeof body - 1) != 0) {
            fprintf(stderr, "forks: quic restart: connection %d after the restart (IPv%d) got %ld after %.0f ms: its "
                    "datagrams went to a socket the child kept\n", i + 1, i & 1 ? 6 : 4, got, monotonic_ms() - start);
            failed = 1;
        }
    }
    if (release(child, gate) != 0)
        failed = 1;
    httpasm_server_destroy(server);
    if (!failed)
        printf("forks: quic restart (%s): a QUIC server of %d workers stopped while a child held its UDP sockets: all %d "
               "connections to its restart served\n", uring ? "io_uring" : "epoll", QUIC_WORKERS, QUIC_RESTART_CONNECTIONS);
    return failed;
}

/* main: the five scenarios on HTTPASM_TEST_IO's backend, after finding the C library's
 * pthread_create for the interposed one. Returns 0, 1 when a check failed, 2 when the setup
 * failed (the worst of the five). */
int main(void)
{
    /* POSIX's way of taking a function's address from dlsym (a void * cast to a function pointer
       is not C's) */
    *(void **)&real_pthread_create = dlsym(RTLD_NEXT, "pthread_create");
    if (real_pthread_create == NULL) {
        fprintf(stderr, "forks: the C library's pthread_create was not found (%s)\n", dlerror());
        return 2;
    }
    const char *io = getenv("HTTPASM_TEST_IO");
    int uring = io != NULL && strcmp(io, "uring") == 0;
    int results[5] = { scenario_connection(uring), scenario_listener(uring), scenario_restart(uring),
                       scenario_failed_start(uring), scenario_quic_restart(uring) };
    int worst = 0;
    for (int i = 0; i < 5; i++)
        if (results[i] > worst)
            worst = results[i];
    return worst;
}
