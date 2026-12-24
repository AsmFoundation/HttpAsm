/*
 * cancel.c - httpasm_client_cancel (src/HttpAsm/client.asm; M5's client, C5) at the moments where its two threads meet
 * within nanoseconds. Here one of them is held in the system call that matters while the other goes on, so each moment
 * comes on every run, where a test that only runs both at once waits for luck. (ClientCancelTests has everything that
 * can be timed from outside, and the third of these by the hundred.)
 *
 * How a thread is held: a seccomp filter on it hands the calls of one or two system calls to a supervisor thread
 * (SECCOMP_RET_USER_NOTIF, as deadline.c and faults.c use it), which does what the run is about and then lets the call go
 * on as if no filter were there (SECCOMP_USER_NOTIF_FLAG_CONTINUE, Linux 5.5).
 *
 *   1. There is no socket yet. The opening thread is held in socket(), and the supervisor cancels: there is nothing to
 *      shut down, only the mark to leave. Let go, the opening must answer -ECANCELED, and the listener must have heard of
 *      nobody: the mark is looked at before the connect.
 *   2. The connect has not begun. The opening thread is held in connect(), its socket known, and a third thread cancels:
 *      the kernel answers ENOTCONN to a shutdown now, and a connect that begins afterwards waits its whole time all the
 *      same. So the cancel must still be at it 50 ms later, and once the connect is let go - to a listener whose queue is
 *      full, where nobody answers for the client's 10 s - both must be back at once.
 *   3. The socket is being closed. The cancelling thread is held in shutdown(), the socket's number in its hand, while the
 *      client's thread sends a request whose answer closes the connection. For 100 ms after that answer the number must
 *      stay open, and the client's thread wait: once closed, the number is the next socket's of this process, and the
 *      shutdown would fall on that one. Let go, the request answers -ECANCELED, and the number is closed.
 *   4. The same with an answer that keeps the connection: the request must not come back as cancelled with a connection
 *      that still works, for the client's next request would go out on it. So here too it waits; the next is not sent.
 *   5. The same with an opening: its thread is held in connect() until the cancelling thread is in shutdown(), and then
 *      let go, to a server that takes it. The opening waits, answers -ECANCELED, and no request goes out afterwards.
 *
 * Each run is a child process of its own (a filter stays for its thread's life), given 20 s: a thread that waits for good
 * is a failure, not a hang.
 *
 * Usage: cancel
 * Exit status: 0 when all five held; 1 with the failing ones named.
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
#include <poll.h>
#include <pthread.h>
#include <signal.h>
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
#include <time.h>
#include <unistd.h>

#include "httpasm.h"

/* RUN_SECONDS: a run that has not ended by then hangs (SIGALRM ends it). TIMEOUT_MS: the client's own, which a wait that
 * nobody ends takes. PROMPT_MS: how soon a cancelled call must be back: far under it, far over a busy machine's delays. */
#define RUN_SECONDS 20
#define TIMEOUT_MS 10000
#define PROMPT_MS 3000

static const char *running;             /* the run's name, for its sentences */
static httpasm_client *client;          /* the run's, which its threads share */
static httpasm_address address;         /* where it goes */
static int listening;                   /* the listener there */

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

/* now_ms: the monotonic clock in milliseconds. */
static long now_ms(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

/* listen_here: a listener on 127.0.0.1, which address then names.
 *   full  fills its queue with connections that nobody accepts: the next one's SYN is dropped, and its connect waits. */
static void listen_here(int full)
{
    struct sockaddr_in at = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    socklen_t length = sizeof at;
    listening = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (listening < 0 || bind(listening, (struct sockaddr *)&at, sizeof at) != 0 || listen(listening, full ? 0 : 16) != 0
        || getsockname(listening, (struct sockaddr *)&at, &length) != 0)
        fail("no listener: %s", strerror(errno));
    memset(&address, 0, sizeof address);
    address.family = AF_INET;
    address.port = ntohs(at.sin_port);
    memcpy(address.address, &at.sin_addr, sizeof at.sin_addr);
    for (int i = 0; full; i++) {
        if (i == 64)
            fail("the listener's queue does not fill");
        int s = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        connect(s, (struct sockaddr *)&at, sizeof at);
        /* Over loopback a connect that is taken is done at once: one that is not has met a full queue. */
        struct pollfd p = { .fd = s, .events = POLLOUT };
        if (poll(&p, 1, 200) == 0)
            break;
    }
}

/* ---- The supervisor and the filter. */

static _Atomic int notify_fd = -1;      /* the filter's listener, once installed */

/* held: a thread that waits in a system call: the call, its first argument, and the notification to answer. */
typedef struct held {
    int nr;
    int first;
    uint64_t id;
} held;

/* hear: waits for the next filtered call; its thread is held until let_go. Returns 0 once there will be none (the
 * filter's threads have ended), 1 otherwise. */
static int hear(held *call)
{
    int fd;
    while ((fd = atomic_load(&notify_fd)) < 0)
        usleep(50);
    struct seccomp_notif_sizes sizes;
    _Alignas(16) unsigned char space[512];
    if (syscall(SYS_seccomp, SECCOMP_GET_NOTIF_SIZES, 0, &sizes) != 0 || sizes.seccomp_notif > sizeof space
        || sizes.seccomp_notif_resp > 128)
        fail("the kernel has no user notifications: %s", strerror(errno));
    struct seccomp_notif *request = (struct seccomp_notif *)space;
    for (;;) {
        memset(request, 0, sizes.seccomp_notif);        /* RECV requires a zeroed record */
        if (ioctl(fd, SECCOMP_IOCTL_NOTIF_RECV, request) == 0)
            break;
        if (errno != EINTR && errno != ENOENT)
            return 0;
    }
    call->nr = request->data.nr;
    call->first = (int)request->data.args[0];
    call->id = request->id;
    return 1;
}

/* let_go: the call that hear held runs now, as if no filter were there. */
static void let_go(const held *call)
{
    _Alignas(16) unsigned char space[128] = { 0 };
    struct seccomp_notif_resp *response = (struct seccomp_notif_resp *)space;
    response->id = call->id;
    response->flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
    ioctl(atomic_load(&notify_fd), SECCOMP_IOCTL_NOTIF_SEND, response);
}

/* let_all_go: the rest of the run's filtered calls, none held up. Returns NULL, as a supervisor does. */
static void *let_all_go(void)
{
    held call;
    while (hear(&call))
        let_go(&call);
    return NULL;
}

/* install_filter: the filter on this thread and those it makes from now on (no TSYNC: none of the others), handing two
 * system calls to the supervisor, which must be running already: under the filter it would wait for itself.
 *   one, two  the system calls (the same twice: one alone). */
static void install_filter(int one, int two)
{
    struct sock_filter filter[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (unsigned)one, 1, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (unsigned)two, 0, 1),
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

/* ---- What the runs share. */

static _Atomic int go;                  /* the cancelling thread may begin */
static _Atomic int cancel_returned;     /* the cancel is through */
static _Atomic int came_back;           /* the call that it ends is through */
static _Atomic int in_hand = -1;        /* the socket's number while the cancelling thread is held with it */

/* thread: one more of the run's.
 *   body  its code. Returns the thread. */
static pthread_t thread(void *(*body)(void *))
{
    pthread_t made;
    if (pthread_create(&made, NULL, body, NULL) != 0)
        fail("no thread");
    return made;
}

/* cancel_client: one cancel, which must succeed. */
static void cancel_client(void)
{
    int result = httpasm_client_cancel(client);
    if (result != 0)
        fail("httpasm_client_cancel: %d", result);
    atomic_store(&cancel_returned, 1);
}

/* cancelling: a thread that cancels, once it may.
 *   unused  pthread's argument. Returns NULL. */
static void *cancelling(void *unused)
{
    (void)unused;
    while (!atomic_load(&go))
        usleep(50);
    cancel_client();
    return NULL;
}

/* open_cancelled: the opening on this thread: it must answer -ECANCELED, and promptly. */
static void open_cancelled(void)
{
    long began = now_ms();
    int result = httpasm_client_open(client, &address, TIMEOUT_MS, NULL, NULL);
    atomic_store(&came_back, 1);
    long took = now_ms() - began;
    if (result != -ECANCELED)
        fail("the opening answered %d after %ld ms, not -ECANCELED", result, took);
    if (took > PROMPT_MS)
        fail("the opening came back after %ld ms", took);
}

/* get: one request on the client. Returns what httpasm_client_send does. */
static int get(void)
{
    httpasm_request request;
    httpasm_client_response response;
    memset(&request, 0, sizeof request);
    request.method = (const uint8_t *)"GET";
    request.method_length = 3;
    request.target = (const uint8_t *)"/";
    request.target_length = 1;
    request.authority = (const uint8_t *)"127.0.0.1";
    request.authority_length = 9;
    return httpasm_client_send(client, &request, NULL, 0, &response);
}

/* wait_with_it: what a supervisor sees to while the cancelling thread is held in shutdown() with the socket in its hand:
 * for 100 ms the number stays the client's, and the call that is being cancelled does not come back. */
static void wait_with_it(void)
{
    usleep(100000);
    if (fcntl(atomic_load(&in_hand), F_GETFD) < 0)
        fail("the socket was closed under the cancel that is using its number");
    if (atomic_load(&came_back))
        fail("the call came back before the cancel had shut its connection down");
}

/* closed_now: the client's socket is closed once its call is back and its cancel through. */
static void closed_now(void)
{
    if (fcntl(atomic_load(&in_hand), F_GETFD) != -1 || errno != EBADF)
        fail("the socket stayed open");
}

/* ---- 1. There is no socket yet. */

/* hold_socket: the supervisor.
 *   unused  pthread's argument. Returns NULL. */
static void *hold_socket(void *unused)
{
    (void)unused;
    held call;
    if (hear(&call)) {
        cancel_client();
        let_go(&call);
    }
    return let_all_go();
}

/* no_socket: run 1. */
static void no_socket(void)
{
    listen_here(0);
    thread(hold_socket);
    install_filter(SYS_socket, SYS_socket);
    open_cancelled();
    /* A connection would stand in the listener's queue by now: over loopback connect() returns with it there. */
    struct pollfd p = { .fd = listening, .events = POLLIN };
    if (poll(&p, 1, 0) != 0)
        fail("the client connected all the same");
}

/* ---- 2. The connect has not begun. */

/* hold_connect: the supervisor.
 *   unused  pthread's argument. Returns NULL. */
static void *hold_connect(void *unused)
{
    (void)unused;
    held call;
    if (hear(&call)) {
        atomic_store(&go, 1);
        usleep(50000);
        if (atomic_load(&cancel_returned))
            fail("the cancel returned while there was nothing yet that it could end");
        let_go(&call);
    }
    return let_all_go();
}

/* no_connect: run 2. */
static void no_connect(void)
{
    listen_here(1);
    pthread_t canceller = thread(cancelling);
    thread(hold_connect);
    install_filter(SYS_connect, SYS_connect);
    open_cancelled();
    pthread_join(canceller, NULL);
}

/* ---- 3 and 4. A request that ends while the cancel has the socket in hand. */

static const char *answer;              /* the server's, to every request */
static _Atomic int answered;            /* the requests it answered */

/* serve: the server's thread: one connection's requests, each answered, until its end; its own side stays open.
 *   unused  pthread's argument. Returns NULL. */
static void *serve(void *unused)
{
    (void)unused;
    char head[4096];
    size_t length = 0;
    int s = accept(listening, NULL, NULL);
    for (;;) {
        ssize_t n = recv(s, head + length, sizeof head - length, 0);
        if (n <= 0)
            return NULL;
        length += (size_t)n;
        if (length >= 4 && memcmp(head + length - 4, "\r\n\r\n", 4) == 0) {
            length = 0;
            if (send(s, answer, strlen(answer), MSG_NOSIGNAL) != (ssize_t)strlen(answer))
                fail("the answer did not go: %s", strerror(errno));
            atomic_fetch_add(&answered, 1);
        }
    }
}

/* hold_shutdown: the supervisor.
 *   unused  pthread's argument. Returns NULL. */
static void *hold_shutdown(void *unused)
{
    (void)unused;
    held call;
    if (hear(&call)) {
        atomic_store(&in_hand, call.first);             /* the client's thread sends now */
        while (atomic_load(&answered) == 0)
            usleep(100);
        wait_with_it();
        let_go(&call);
    }
    return let_all_go();
}

/* cancel_held: the cancelling thread, the filter on it alone.
 *   unused  pthread's argument. Returns NULL. */
static void *cancel_held(void *unused)
{
    (void)unused;
    install_filter(SYS_shutdown, SYS_shutdown);
    cancel_client();
    return NULL;
}

/* end_a_request: runs 3 and 4, which differ in the answer alone. */
static void end_a_request(void)
{
    listen_here(0);
    int result = httpasm_client_open(client, &address, TIMEOUT_MS, NULL, NULL);
    if (result != 0)
        fail("no connection: %d", result);
    pthread_t server = thread(serve);
    thread(hold_shutdown);
    pthread_t canceller = thread(cancel_held);
    while (atomic_load(&in_hand) < 0)
        usleep(100);
    result = get();
    atomic_store(&came_back, 1);
    if (result != -ECANCELED)
        fail("the request answered %d, not -ECANCELED", result);
    result = get();
    if (result != -ECANCELED)
        fail("the request after it answered %d, not -ECANCELED", result);
    pthread_join(canceller, NULL);
    closed_now();
    pthread_join(server, NULL);                         /* (at the connection's end: whatever was sent has been read) */
    if (atomic_load(&answered) != 1)
        fail("%d requests went out, not the first alone", atomic_load(&answered));
}

/* closing: run 3. */
static void closing(void)
{
    answer = "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok";
    end_a_request();
}

/* keeping: run 4. */
static void keeping(void)
{
    answer = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    end_a_request();
}

/* ---- 5. An opening that succeeds while the cancel has the socket in hand. */

/* hold_both: the supervisor: the connect waits until the cancel is in its shutdown().
 *   unused  pthread's argument. Returns NULL. */
static void *hold_both(void *unused)
{
    (void)unused;
    held connect_call, shutdown_call;
    if (!hear(&connect_call))
        return NULL;
    atomic_store(&go, 1);
    if (!hear(&shutdown_call) || shutdown_call.nr != SYS_shutdown)
        fail("the cancel has not come to its shutdown()");
    atomic_store(&in_hand, shutdown_call.first);
    let_go(&connect_call);
    wait_with_it();
    let_go(&shutdown_call);
    return let_all_go();
}

/* opening: run 5. */
static void opening(void)
{
    answer = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    listen_here(0);
    pthread_t server = thread(serve);
    thread(hold_both);
    install_filter(SYS_connect, SYS_shutdown);
    pthread_t canceller = thread(cancelling);           /* (under the filter: made after it) */
    open_cancelled();
    int result = get();
    if (result != -ECANCELED)
        fail("a request after it answered %d, not -ECANCELED", result);
    pthread_join(canceller, NULL);
    closed_now();
    pthread_join(server, NULL);
    if (atomic_load(&answered) != 0)
        fail("a request went out");
}

/* ---- The runs. */

/* run: one of them in a child process, waited for.
 *   name  its name, printed with the outcome.
 *   body  its code; it ends by fail, or returns.
 * Returns 0 when it held, 1 otherwise. */
static int run(const char *name, void (*body)(void))
{
    fflush(stdout);                                     /* a child must not inherit unwritten output */
    pid_t pid = fork();
    if (pid == 0) {
        alarm(RUN_SECONDS);
        running = name;
        /* A client that was made and never opened has no descriptor to close; descriptor 0 is this process's own. */
        if (fcntl(0, F_GETFD) < 0 && open("/dev/null", O_RDONLY) != 0)
            fail("no descriptor 0 to look at");
        httpasm_client_close(httpasm_client_create());
        if (fcntl(0, F_GETFD) < 0)
            fail("a client that was never opened closed descriptor 0");
        client = httpasm_client_create();
        if (client == NULL)
            fail("httpasm_client_create: no memory");
        body();
        int late = httpasm_client_open(client, &address, TIMEOUT_MS, NULL, NULL);
        if (late != -EISCONN)
            fail("opened again it answered %d, not -EISCONN", late);
        httpasm_client_close(client);
        exit(0);
    }
    int status = 0;
    while (pid > 0 && waitpid(pid, &status, 0) < 0 && errno == EINTR)
        ;
    int good = pid > 0 && WIFEXITED(status) && WEXITSTATUS(status) == 0;
    printf("  %s: %s\n", name, good ? "held" : pid > 0 && WIFSIGNALED(status) ? strsignal(WTERMSIG(status)) : "FAILED");
    return !good;
}

/* main: the five runs. Returns 0 when all held. */
int main(void)
{
    printf("cancel: a client cancelled\n");
    int failed = run("before its socket is there", no_socket);
    failed += run("before its connect has begun", no_connect);
    failed += run("while its connection is closed", closing);
    failed += run("while its connection is kept", keeping);
    failed += run("while its opening succeeds", opening);
    if (failed != 0)
        printf("cancel: %d of 5 FAILED\n", failed);
    else
        printf("cancel: all held\n");
    return failed != 0;
}
