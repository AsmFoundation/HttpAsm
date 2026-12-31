/*
 * whose.c - httpasm_exchange_local (src/HttpAsm/exchange.asm) at the moment in which a descriptor's number changes hands.
 *
 * A program's thread may ask at which of the server's addresses a request came for as long as it has the request, and the
 * kernel is asked then, by the descriptor of the request's connection. The connection's worker may close that descriptor in
 * the same moment, its client gone, and accept another client, who gets the lowest number that is free: the same one. A call
 * that has read the number and has not come to the kernel yet would then be told the other client's address.
 *
 * No test that runs both at once meets a moment of some nanoseconds. Here the asking thread is held in getsockname() until the
 * worker is through with its part: a seccomp filter on that thread hands the call to a supervisor thread (SECCOMP_RET_USER_NOTIF,
 * as cancel.c has it), which lets it go on as if no filter were there (SECCOMP_USER_NOTIF_FLAG_CONTINUE, Linux 5.5).
 *
 *   1. Nothing happens meanwhile: the address is the one that the client called, 127.0.0.2 of a server on every address.
 *   2. The client resets its connection, and the number is nobody's: -ENOTCONN.
 *   3. The client resets its connection, and another one, who called 127.0.0.3, has the number: -ENOTCONN too, and nothing written.
 *      The supervisor has asked by itself what the kernel says of the number by then: 127.0.0.3.
 *   4. The program asks while the worker is in its close() of the connection, held there in its turn: -ENOTCONN again, for the connection has let go of
 *      the number before. One that let go of it behind the close would have it in between, where another client may have it already.
 *
 * Each run is a child process of its own (a filter stays for its thread's life), given 20 s, once on epoll and once on io_uring
 * where the kernel gives one.
 *
 * Usage: whose
 * Exit status: 0 when all held; 1 with the failing ones named.
 * Build: tests/native/build.sh.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include "httpasm.h"

/* RUN_SECONDS: a run that has not ended by then hangs (SIGALRM ends it). */
#define RUN_SECONDS 20

/* What becomes of the connection while the call is held; or, for the last, that the call comes while the connection's close is held. */
enum { STAYS, CLOSES, CHANGES_HANDS, CLOSES_NOW };

static const char *running;                     /* the run's name, for its sentences */
static int becomes;                             /* the run's STAYS, CLOSES or CHANGES_HANDS */
static uint16_t port;                           /* the server's */
static int first, second;                       /* the two clients' sockets */
static _Atomic(httpasm_exchange *) waiting[2];  /* their requests, deferred, in the order in which they came */
static _Atomic int came;                        /* how many came */
static _Atomic int asked;                       /* CLOSES_NOW: 1 once the question was asked inside the close, and its answer is right */

/* fail: ends the run with a sentence on stderr. exit, not _exit: the Coverage build writes its marks as a process exits. */
static void fail(const char *format, ...)
{
    va_list list;
    va_start(list, format);
    fprintf(stderr, "    %s: ", running);
    vfprintf(stderr, format, list);
    fputc('\n', stderr);
    va_end(list);
    exit(1);
}

/* handler: keeps every request for the run to answer.
 *   context  unused; exchange  the request. */
static void handler(void *context, httpasm_exchange *exchange)
{
    (void)context;
    httpasm_exchange_defer(exchange);
    int at = atomic_load(&came);
    atomic_store(&waiting[at], exchange);
    atomic_store(&came, at + 1);
}

/* call_at: a client's request to 127.0.0.last. s: its socket; last: the address's last octet. Waits until the program has it. */
static void call_at(int s, int last)
{
    static const char request[] = "GET / HTTP/1.1\r\nHost: t\r\n\r\n";
    struct sockaddr_in at = { .sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(0x7F000000u | (unsigned)last) };
    int before = atomic_load(&came);
    if (connect(s, (struct sockaddr *)&at, sizeof at) != 0 || send(s, request, sizeof request - 1, MSG_NOSIGNAL) != (ssize_t)sizeof request - 1)
        fail("no request to 127.0.0.%d: %s", last, strerror(errno));
    while (atomic_load(&came) == before)
        usleep(100);
}

/* ---- The supervisor and the filter. */

static _Atomic int notify_fd = -1;              /* the filter's listener, once installed */

/* reset_first: the first client resets its connection: closed with nothing lingering. The client's own number stays taken, by a descriptor of
 * /dev/null, or the next one that the kernel gives would be that. */
static void reset_first(void)
{
    struct linger none = { .l_onoff = 1, .l_linger = 0 };
    int nothing = open("/dev/null", O_RDONLY | O_CLOEXEC);
    if (setsockopt(first, SOL_SOCKET, SO_LINGER, &none, sizeof none) != 0 || nothing < 0 || dup2(nothing, first) != first)
        fail("the first client could not reset its connection: %s", strerror(errno));
}

/* gone: what httpasm_exchange_local has to say of a connection without a descriptor: -ENOTCONN, and nothing written.
 *   answer  what it said; told  what it wrote, over 0xA5 in every octet. */
static void gone(int answer, const httpasm_address *told)
{
    httpasm_address untouched;
    memset(&untouched, 0xA5, sizeof untouched);
    if (answer != -ENOTCONN || memcmp(told, &untouched, sizeof untouched) != 0)
        fail("answered %d, %u.%u.%u.%u", answer, told->address[0], told->address[1], told->address[2], told->address[3]);
}

/* meanwhile: what happens while the call is held. number: the descriptor's number that it has in its hand. */
static void meanwhile(int number)
{
    if (becomes == STAYS)
        return;
    if (becomes == CLOSES_NOW) {
        /* (The worker's other descriptors close here too. The connection's is the one at 127.0.0.2.) */
        struct sockaddr_in at;
        socklen_t size = sizeof at;
        if (getsockname(number, (struct sockaddr *)&at, &size) != 0 || at.sin_family != AF_INET || at.sin_addr.s_addr != htonl(0x7F000002u))
            return;
        httpasm_address told;
        memset(&told, 0xA5, sizeof told);
        gone(httpasm_exchange_local(atomic_load(&waiting[0]), &told), &told);
        atomic_store(&asked, 1);
        return;
    }
    reset_first();
    while (fcntl(number, F_GETFD) >= 0)
        usleep(100);                            /* (the worker hears of it, and closes its side) */
    if (becomes == CLOSES)
        return;
    call_at(second, 3);
    struct sockaddr_in whose;
    socklen_t length = sizeof whose;
    if (getsockname(number, (struct sockaddr *)&whose, &length) != 0 || whose.sin_family != AF_INET || whose.sin_addr.s_addr != htonl(0x7F000003u))
        fail("the second client did not get descriptor %d", number);
}

/* supervise: the supervisor thread: the one call that the asking thread makes is held until meanwhile is through. (A second one would find nobody here, and
 * wait until RUN_SECONDS are over.) With CLOSES_NOW it is every close() of the worker's, one after the other, for as long as the process lives.
 *   unused  pthread's argument. Returns NULL. */
static void *supervise(void *unused)
{
    (void)unused;
    int fd;
    while ((fd = atomic_load(&notify_fd)) < 0)
        usleep(50);
    struct seccomp_notif_sizes sizes;
    _Alignas(16) unsigned char request_space[512], response_space[128];
    if (syscall(SYS_seccomp, SECCOMP_GET_NOTIF_SIZES, 0, &sizes) != 0 || sizes.seccomp_notif > sizeof request_space
        || sizes.seccomp_notif_resp > sizeof response_space)
        fail("the kernel has no user notifications: %s", strerror(errno));
    struct seccomp_notif *request = (struct seccomp_notif *)request_space;
    struct seccomp_notif_resp *response = (struct seccomp_notif_resp *)response_space;
    do {
        int error;
        do {
            memset(request, 0, sizes.seccomp_notif);    /* RECV requires a zeroed record */
            error = ioctl(fd, SECCOMP_IOCTL_NOTIF_RECV, request) == 0 ? 0 : errno;
        } while (error == EINTR);
        if (error == ENOENT && becomes == CLOSES_NOW)
            return NULL;                                /* (a newer kernel says so where nobody is under the filter any more: the worker has ended) */
        if (error != 0)
            fail("no call came: %s", strerror(error));
        meanwhile((int)request->data.args[0]);
        memset(response, 0, sizes.seccomp_notif_resp);
        response->id = request->id;
        response->flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
        if (ioctl(fd, SECCOMP_IOCTL_NOTIF_SEND, response) != 0)
            fail("the held call could not go on: %s", strerror(errno));
    } while (becomes == CLOSES_NOW);
    return NULL;
}

/* install_filter: the filter on this thread, and on those that it makes from now on, which hands one system call to the supervisor. call: its number. */
static void install_filter(unsigned call)
{
    struct sock_filter filter[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, call, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog program = { .len = sizeof filter / sizeof filter[0], .filter = filter };
    int fd = prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 ? -1
             : (int)syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_NEW_LISTENER, &program);
    if (fd < 0)
        fail("the kernel refused the filter: %s", strerror(errno));
    atomic_store(&notify_fd, fd);
}

/* ---- The runs. */

/* ask: the asking thread: one call under the filter, and what it has to say.
 *   unused  pthread's argument. Returns NULL. */
static void *ask(void *unused)
{
    (void)unused;
    httpasm_address told;
    memset(&told, 0xA5, sizeof told);
    install_filter(SYS_getsockname);
    int answer = httpasm_exchange_local(atomic_load(&waiting[0]), &told);
    if (becomes == STAYS) {
        static const uint8_t called[16] = { 127, 0, 0, 2 };
        if (answer != 0 || told.family != AF_INET || told.port != port || told.scope_id != 0 || memcmp(told.address, called, 16) != 0)
            fail("answered %d, family %u, port %u, %u.%u.%u.%u", answer, told.family, told.port, told.address[0], told.address[1], told.address[2], told.address[3]);
    } else {
        gone(answer, &told);
    }
    return NULL;
}

/* start: the server's start, on a thread of its own: with CLOSES_NOW under the filter, which the worker that it makes has from it.
 *   server  the server. Returns NULL. */
static void *start(void *server)
{
    if (becomes == CLOSES_NOW)
        install_filter(SYS_close);
    int error = httpasm_server_start(server);
    if (error != 0)
        fail("the server did not start (%d)", error);
    return NULL;
}

/* body: a run, in its child process. flags: the server's (0, or HTTPASM_SERVER_URING). */
static void body(uint16_t flags)
{
    httpasm_server_options options;
    memset(&options, 0, sizeof options);
    options.handler = handler;
    options.workers = 1;
    options.flags = (uint16_t)(flags | HTTPASM_SERVER_IPV4);
    int error = 0;
    httpasm_server *server = httpasm_server_create(&options, &error);
    if (server == NULL)
        fail("no server (%d)", error);
    pthread_t supervisor, asker, starter;
    if (pthread_create(&supervisor, NULL, supervise, NULL) != 0 || pthread_create(&starter, NULL, start, server) != 0)
        fail("no threads");
    pthread_join(starter, NULL);
    port = httpasm_server_port(server);
    /* The second client's socket is there before the first one's connection is: its own number is not the one that is freed. */
    second = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    first = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (first < 0 || second < 0)
        fail("no sockets: %s", strerror(errno));
    call_at(first, 2);
    if (becomes == CLOSES_NOW) {
        reset_first();
        while (!atomic_load(&asked))
            usleep(100);                                /* (or RUN_SECONDS end it) */
    } else {
        if (pthread_create(&asker, NULL, ask, NULL) != 0)
            fail("no threads");
        pthread_join(asker, NULL);
        pthread_join(supervisor, NULL);
    }
    for (int i = 0; i < atomic_load(&came); i++)
        httpasm_exchange_respond(atomic_load(&waiting[i]), 200, NULL, 0, NULL, 0);
    httpasm_server_stop(server);
    httpasm_server_destroy(server);
}

/* run: one of them in a child process, waited for.
 *   name  its name, printed with the outcome; what  what becomes of the connection; flags  the server's.
 * Returns 0 when it held, 1 otherwise. */
static int run(const char *name, int what, uint16_t flags)
{
    fflush(stdout);                                     /* a child must not inherit unwritten output */
    pid_t pid = fork();
    if (pid == 0) {
        alarm(RUN_SECONDS);
        running = name;
        becomes = what;
        body(flags);
        exit(0);
    }
    int status = 0;
    while (pid > 0 && waitpid(pid, &status, 0) < 0 && errno == EINTR)
        ;
    int good = pid > 0 && WIFEXITED(status) && WEXITSTATUS(status) == 0;
    printf("  %s: %s\n", name, good ? "held" : pid > 0 && WIFSIGNALED(status) ? strsignal(WTERMSIG(status)) : "FAILED");
    return !good;
}

/* main: the four runs on each backend. (Where the kernel refuses io_uring the server runs on epoll twice.) Returns 0 when all held. */
int main(void)
{
    printf("whose: a descriptor's number that changes hands under httpasm_exchange_local\n");
    int failed = run("a connection that stays, epoll", STAYS, 0);
    failed += run("one that closes, epoll", CLOSES, 0);
    failed += run("one whose number another gets, epoll", CHANGES_HANDS, 0);
    failed += run("one that is being closed, epoll", CLOSES_NOW, 0);
    failed += run("a connection that stays, io_uring", STAYS, HTTPASM_SERVER_URING);
    failed += run("one that closes, io_uring", CLOSES, HTTPASM_SERVER_URING);
    failed += run("one whose number another gets, io_uring", CHANGES_HANDS, HTTPASM_SERVER_URING);
    failed += run("one that is being closed, io_uring", CLOSES_NOW, HTTPASM_SERVER_URING);
    if (failed != 0)
        printf("whose: %d of 8 FAILED\n", failed);
    else
        printf("whose: all held\n");
    return failed != 0;
}
