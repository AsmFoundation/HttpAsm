/*
 * cuts.c - a socket that takes a part of what it is offered, cut wherever that can matter (src/HttpAsm/h2.asm: ha_h2_loans_send; connection.asm: loan_flush; loan.asm: ha_loan_sent).
 *
 * An answer whose content is lent (httpasm_exchange_respond_borrowed) leaves in a message of many pieces: what the output holds, and behind it the content where it lies, over HTTP/2 in DATA frames
 * whose heads lie elsewhere. The kernel takes as much of a message as its buffers have room for, and the server goes on from there: from the middle of a frame's head as well. But Linux ends where the
 * memory of a segment does, so that on a test's connection nearly every cut lies somewhere in a content, and a fault at any of the other places would show once in some thousand connections.
 *
 * So here this program is the kernel. A seccomp filter hands each send of the server's worker to a supervisor thread (SECCOMP_RET_USER_NOTIF, as deadline.c and faults.c use it), which sends as many
 * of its octets as the case at hand says, itself, and tells the worker that so many went; or that the socket is full (EAGAIN), or that a signal came (EINTR). A case names its cuts by where they lie in
 * what the client reads. That has to be the same, octet by octet, as on a connection whose sends were all taken whole: a frame that was cut is ended, nothing goes twice, nothing is left out, and the streams
 * keep their turns. And that connection's octets are read strictly themselves: every frame whole, every content the one that was lent.
 *
 *   1. One cut, within 12 octets of every place where a piece ends, and now and then in between.
 *   2. A cut behind each octet from a little before a piece's end to a little behind it, at all of them on one connection, and with every other one a refusal or a signal.
 *   3. Up to 40 such places drawn by lot, each a cut, a refusal or a signal.
 *   4. A frame of lent content is cut, or was about to go, and in that moment the client wants no more of its stream (RST_STREAM): the frame that began is ended, no other one of that stream comes, the other
 *      answers come whole, and the content is this program's again although the connection goes on.
 *   5. A send that fails (EPIPE), and a cut frame for whose rest there is no memory: the connection ends, every content is this program's again, and the next connection finds the server as it was.
 *   6. A turn's share. The socket of a client that takes everything at once is never full, and a content that lies in the program's memory may be a large file: however much more the socket would take, the worker looks at
 *      its other connections behind each MiB of it, over HTTP/1.1, over HTTP/2 and over TLS. (The filter hands the worker's waits for events over as well, which the kernel then carries out itself: what is sent between
 *      two of them is a turn's.)
 *   7. (io_uring alone) A kernel without memory for what the worker asks of its ring: it takes nothing of it and says EAGAIN, or takes one thing of several and says 1. What was written there names a socket by its number,
 *      a buffer of the worker's and content that was lent, so all of it has to be taken before anything else happens on that worker. Here the first refusal lasts until the connection's time is over, and the number of a
 *      socket that the server has closed goes to a stranger at once, as it goes to whichever thread opens one next. Nothing may come to the stranger, nothing that others wrote to it may be read, and the client has its answers
 *      whole. At last the kernel refuses every call (EPERM), as behind a filter that a program puts on itself later: no answer leaves any more, but the connection ends with its time, the content is this program's again, and
 *      the server stops when it is told to.
 *
 * Each content is a block of its own, written over when done() says that it is the program's again: an octet that the server reads after that arrives wrong. At the end done() must have come once for each.
 * And some cut must have fallen into the output, into a frame's head, into a content and between two pieces, or nothing was shown.
 *
 * On io_uring the library sends lent content over HTTP/2 in the clear by the same system call, and the rest by the ring, which no filter sees: so there the cases of that run alone (and the seventh part, whose filter sees the call
 * that hands the ring over), and where a cut lies is known from the socket's own count of what it was given.
 *
 * Usage: cuts [both|epoll|uring [SEED]]
 *   both    the server on epoll, then on io_uring: what it does unless said
 *   SEED    of the third part's lots, 1 unless said
 * Exit status: 0; 1 when a rule was broken (printed: the case, and the first octet that is another); 2 on a setup error, such as a kernel without user notifications.
 * Build: tests/native/build.sh.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <linux/tcp.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <semaphore.h>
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
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#include "httpasm.h"
#include "quic_peer.h"          /* the tests' certificate and its key */

enum {
    NEAR = 12,                  /* octets on either side of a piece's end: more than a frame's head has */
    BETWEEN = 1999,             /* and one place in so many everywhere else */
    MARKS = 1024,               /* the most cuts of a case */
    PIECES = 1024,              /* the most pieces' ends of a scene */
    STEPS = 8,                  /* the most steps of one */
    ROOM = 4 << 20,             /* what a scene brings at the most */
    PARTS = 130,                /* the most parts of the library's messages */
    LARGE = 16384,              /* an allocation of so many octets is one of the worker's buffers */
    LENT = 4096,                /* content that is shorter is copied, whoever lends it (httpasm.h) */
    LONG = 3500000,             /* the octets of the content that takes several turns, */
    SHARE = 1 << 20,            /* what one has of it, */
    TURNS = 100,                /* and the most turns that are counted */
    HASTE = 500,                /* ms: the time that the seventh part's server gives a connection which does nothing, */
    HELD = 2 * HASTE,           /* how long the call is held that finds no memory first: that time is over then, */
    REFUSED = 3,                /* and how many calls find none, one behind the other */
    WAIT = 10,                  /* s: a server that says nothing for so long hangs */
    ALARM = 600,                /* s: and a run that takes longer */
};

/* ---- What failed. */

static char running[300] = "the beginning";     /* the case, as it is printed when it breaks a rule */

/* broken: a rule was broken; the end, with a sentence. */
static _Noreturn void __attribute__((format(printf, 1, 2))) broken(const char *format, ...)
{
    va_list list;
    va_start(list, format);
    fprintf(stderr, "cuts: FAILED: %s: ", running);
    vfprintf(stderr, format, list);
    fprintf(stderr, "\n");
    va_end(list);
    exit(1);
}

/* unready: what this program needs is not there. */
static _Noreturn void unready(const char *what)
{
    fprintf(stderr, "cuts: %s: %s (errno %d)\n", running, what, errno);
    exit(2);
}

/* ---- Memory: the library's malloc is this one. */

extern void *__libc_malloc(size_t);
static _Thread_local int worker;        /* 1 on the server's worker, as its handler finds */
static _Atomic int no_memory;           /* the worker gets no buffer while this is set */

void *malloc(size_t n)
{
    if (n >= LARGE && worker && no_memory) {
        errno = ENOMEM;
        return NULL;
    }
    return __libc_malloc(n);
}

/* ---- The server's side. A request's target is /L or /C and a number: an answer of so many octets, lent or copied. Or /D and one: the seventh part gives that answer, on its own thread. */

/* A content that is lent: on the worker's list while it is the program's. */
typedef struct block {
    struct block *next;
    size_t length;
    uint8_t octets[];
} block;

static block *spare;                    /* those that were given back, for the next requests (the handler and done() run on the one worker) */
static _Atomic long lent, over;         /* how many were lent, and how often done() came (on the one worker, or the other server's, never both at once) */

/* octet_of: what stands at a place of the answer that has so many octets. */
static uint8_t octet_of(size_t length, size_t at)
{
    return (uint8_t)(at * 7 + at / 251 + length * 31);
}

/* done: a content is the program's again. It must be one that was lent, and not told of before. */
static void done(void *context)
{
    block *one = context;
    if (one->next != one)
        broken("done() came for a content that nobody had, or a second time");
    memset(one->octets, 0xee, one->length);
    one->next = spare;
    spare = one;
    atomic_fetch_add(&over, 1);
}

static void scarce_here(void);          /* (the seventh part's) */
static _Atomic(httpasm_exchange *) later;       /* a request that waits for that part's answer */

static void handler(void *context, httpasm_exchange *exchange)
{
    (void)context;
    worker = 1;
    scarce_here();
    const httpasm_request *request = httpasm_exchange_request(exchange);
    if (request->target[1] == 'D') {
        if (httpasm_exchange_defer(exchange) != 0)
            broken("a request cannot be answered later");
        atomic_store(&later, exchange);
        return;
    }
    size_t length = 0;
    for (uint32_t i = 2; i < request->target_length; i++)
        length = length * 10 + (size_t)(request->target[i] - '0');
    /* (a Date of the program's own: the server's changes with the second, and the same request would bring other octets) */
    static const char date[] = "Wed, 30 Dec 2026 12:00:00 GMT";
    const httpasm_field field = { .name = (const uint8_t *)"date", .value = (const uint8_t *)date, .name_length = 4, .value_length = sizeof date - 1 };
    int result;
    if (request->target[1] == 'L') {
        block *one = spare, **place = &spare;
        while (one != NULL && one->length != length) {
            place = &one->next;
            one = one->next;
        }
        if (one != NULL)
            *place = one->next;
        else if ((one = __libc_malloc(sizeof *one + length)) == NULL)
            unready("no memory for a content");
        one->next = one;                /* (lent) */
        one->length = length;
        for (size_t i = 0; i < length; i++)
            one->octets[i] = octet_of(length, i);
        atomic_fetch_add(&lent, 1);
        result = httpasm_exchange_respond_borrowed(exchange, 200, &field, 1, one->octets, length, done, one);
    } else {
        static uint8_t small[1000];
        if (length > sizeof small)
            broken("a target of nobody's");
        for (size_t i = 0; i < length; i++)
            small[i] = octet_of(length, i);
        result = httpasm_exchange_respond(exchange, 200, &field, 1, small, length);
    }
    if (result != 0)
        broken("an answer was refused: %d", result);
}

/* ---- The case at hand, and the supervisor that carries it out. */

/* What happens at a place of what the client reads. */
typedef enum { CUT, FULL, SIGNAL, RESET, FAIL, NO_MEMORY } what;
static const char *const what_names[] = { "a cut", "a full socket", "a signal", "a reset", "a failure", "a cut without memory" };

typedef struct mark {
    size_t at;                          /* behind so many octets of the connection's */
    what does;
    int stream;                         /* RESET: this one */
} mark;

static mark marks[MARKS];               /* in the order of their places */
static int mark_count;
static _Atomic uint64_t planned;        /* the connection that they are for: a number of its own above the client's port, or 0 */
static uint16_t port, port_tls, port_hasty;     /* the servers': in the clear, over TLS, and the seventh part's */
static int client_fd;                   /* and its socket */

static int notify = -1;                 /* the filter's listener */
static _Atomic long fell[4];            /* where the cuts fell: in the output, in a frame's head, in a content, between two pieces */
static const char *const fell_names[4] = { "in the output", "in a frame's head", "in a content", "between two pieces" };
static _Atomic long refusals, signals;
static _Atomic int sends;               /* how many the worker made on the connection at hand */

/* The sixth part's: while at_once is not 0 the socket of the connection at hand takes so many octets of a send at the most, and what each turn sent on it is counted. */
static pthread_mutex_t counting = PTHREAD_MUTEX_INITIALIZER;    /* held over the four */
static size_t at_once;
static size_t turn[TURNS];              /* by turns, the last one still under way */
static int turn_count;                  /* how many are over */
static __u32 turning;                   /* the worker whose turns they are (there may be another server's) */

/* The seventh part's: the kernel has no memory for what a worker asks of its ring. */
static _Atomic int scarce_case;         /* 0: nothing of this; 1: the next request's worker and socket are noted; 2: and that one's answer finds no memory */
static _Atomic __u32 scarce_worker;     /* the worker, */
static _Atomic int scarce_socket = -1;  /* its end of the connection at hand, by its number, until that was closed and the stranger has it, */
static _Atomic int scarce_left;         /* how many more of its calls that bring something are refused, */
static _Atomic int scarce_times;        /* of so many, */
static _Atomic int scarce_error;        /* with this errno; */
static _Atomic int scarce_part;         /* 1: but the second of them takes one thing of several. */
static _Atomic long scarce_calls;       /* How many calls it made, */
static _Atomic long scarce_refused;     /* how many of them were not carried out whole, */
static _Atomic long scarce_parted;      /* and how many of these in part */
static int stranger[2];                 /* a socket of somebody else's, and the end that sees what comes to it */

/* given: how many octets a socket was given since it was connected, whoever gave them. */
static size_t given(int fd)
{
    struct tcp_info info;
    socklen_t length = sizeof info;
    if (getsockopt(fd, IPPROTO_TCP, TCP_INFO, &info, &length) != 0 || length < offsetof(struct tcp_info, tcpi_bytes_retrans) + sizeof info.tcpi_bytes_retrans)
        unready("the kernel does not say what a socket was given");
    return (size_t)(info.tcpi_bytes_sent - info.tcpi_bytes_retrans + info.tcpi_notsent_bytes);
}

/* send_part: the first n octets of a message, all of them, on a socket that does not block. Returns 0, or an errno. */
static int send_part(int fd, const struct iovec *parts, size_t count, size_t n)
{
    struct iovec own[PARTS];
    size_t used = 0;
    for (size_t i = 0, left = n; i < count && left > 0; i++) {
        own[used] = parts[i];
        if (own[used].iov_len > left)
            own[used].iov_len = left;
        left -= own[used].iov_len;
        used += own[used].iov_len > 0;
    }
    struct msghdr message = { .msg_iov = own, .msg_iovlen = used };
    while (n > 0) {
        ssize_t went = sendmsg(fd, &message, MSG_NOSIGNAL | MSG_DONTWAIT);
        if (went < 0 && errno == EAGAIN) {
            struct pollfd p = { .fd = fd, .events = POLLOUT };
            poll(&p, 1, 100);
            continue;
        }
        if (went < 0 && errno != EINTR)
            return errno;
        if (went < 0)
            continue;
        n -= (size_t)went;
        while (went > 0) {
            struct iovec *first = message.msg_iov;
            size_t of_it = first->iov_len < (size_t)went ? first->iov_len : (size_t)went;
            first->iov_base = (uint8_t *)first->iov_base + of_it;
            first->iov_len -= of_it;
            went -= (ssize_t)of_it;
            if (first->iov_len == 0) {
                message.msg_iov++;
                message.msg_iovlen--;
            }
        }
    }
    return 0;
}

/* where: which kind of place the n-th octet of a message is: what fell counts. (A lent message is the output's part, and behind it pairs of a head and a content; HTTP/1.1's has one content and no head.) */
static int where(const struct iovec *parts, size_t count, size_t n)
{
    for (size_t i = 0; i < count; i++) {
        if (n < parts[i].iov_len)
            return n == 0 ? 3 : i == 0 ? 0 : count > 2 && i % 2 == 1 ? 1 : 2;
        n -= parts[i].iov_len;
    }
    return 3;
}

/* wants_no_more: the client resets a stream (CANCEL), and its word is there before the worker goes on. */
static void wants_no_more(int fd, int stream)
{
    const uint8_t frame[13] = { 0, 0, 4, 3, 0, 0, 0, 0, (uint8_t)stream, 0, 0, 0, 8 };
    int there = 0;
    if (send(client_fd, frame, sizeof frame, MSG_NOSIGNAL) != (ssize_t)sizeof frame)
        broken("the client's reset did not go");
    while (ioctl(fd, FIONREAD, &there) != 0 || there < (int)sizeof frame)
        usleep(20);
}

/* at_hand: whether a socket of the worker's is that of the connection which the client has now: by the client's port; or, where the library's own client has it (turns_tls, nothing is planned then), by the port of the server over TLS, which has no
 * other. (The one before may still be ending: its GOAWAY goes out while the next one's turns are counted already.)
 *   plan    what was planned when the send came */
static int at_hand(int fd, uint64_t plan)
{
    struct sockaddr_in end = { 0 };     /* (a local socket's end has no port, and the kernel leaves its place as it is) */
    socklen_t length = sizeof end;
    if (plan != 0)
        return getpeername(fd, (struct sockaddr *)&end, &length) == 0 && ntohs(end.sin_port) == (uint16_t)plan;
    return getsockname(fd, (struct sockaddr *)&end, &length) == 0 && ntohs(end.sin_port) == port_tls;
}

/* scarce_here: on a worker, in its handler: a request of the seventh part's connection. Who this worker is and which socket it has are noted, and a case that is about the answer begins. */
static void scarce_here(void)
{
    int how = atomic_load(&scarce_case);
    if (how == 0)
        return;
    uint64_t plan = atomic_load(&planned);
    for (int fd = 3; fd < 1024; fd++)
        if (at_hand(fd, plan))
            atomic_store(&scarce_socket, fd);
    atomic_store(&scarce_worker, (__u32)syscall(SYS_gettid));
    if (how == 2) {
        atomic_store(&scarce_case, 1);
        atomic_store(&scarce_left, atomic_load(&scarce_times));
    }
}

/* The waits' numbers, which older headers may not have. */
enum { EPOLL_PWAIT2 = 441, IO_URING_ENTER = 426 };

/* scarce: a call of a worker's, which it is held in: is it one that hands over what the kernel has no memory for? And where that worker has closed its socket, its number is the stranger's from here on.
 *   error  out: the errno that the worker is told,
 *   value  out: or how much of what it brought was taken
 * Returns 1 when the worker is to be told that; 0: the kernel carries the call out. */
static int scarce(const struct seccomp_notif *request, int *error, long *value)
{
    if (request->data.nr != IO_URING_ENTER || request->pid != atomic_load(&scarce_worker))
        return 0;
    atomic_fetch_add(&scarce_calls, 1);
    const __u64 *a = request->data.args;        /* the ring, and how much there is in it */
    if (a[1] > 0 && atomic_load(&scarce_left) > 0) {
        int left = atomic_fetch_sub(&scarce_left, 1);
        if (left == REFUSED)
            usleep(HELD * 1000);        /* (the first of several) */
        atomic_fetch_add(&scarce_refused, 1);
        if (left == REFUSED - 1 && a[1] > 1 && atomic_load(&scarce_part)) {
            /* There is memory for one: this thread, whom no filter sees, hands that one over in the worker's place. */
            *value = syscall(IO_URING_ENTER, (int)a[0], 1, 0, 0, NULL, 0);
            if (*value != 1)
                unready("the kernel does not take one thing of several");
            atomic_fetch_add(&scarce_parted, 1);
        } else
            *error = atomic_load(&scarce_error);
        return 1;
    }
    int number = atomic_load(&scarce_socket);
    if (number >= 0 && fcntl(number, F_GETFD) < 0) {
        if (dup2(stranger[0], number) != number)
            unready("no descriptor for the stranger");
        atomic_store(&scarce_socket, -1);
    }
    return 0;
}

/* carry_out: one send of the worker's, as the case has it.
 *   worker  its thread
 *   fd      its socket
 *   parts   what it is offered, in so many parts
 *   error   out: what the worker is told instead of a number, or 0
 * Returns how many octets it is told went. */
static ssize_t carry_out(__u32 worker, int fd, const struct iovec *parts, size_t count, int *error)
{
    static int next;                    /* the first mark that is still to come, */
    static uint64_t of;                 /* on this connection (its number tells it from an earlier one with the same port) */
    size_t offered = 0;
    for (size_t i = 0; i < count; i++)
        offered += parts[i].iov_len;
    *error = 0;
    uint64_t plan = atomic_load(&planned);
    int own = at_hand(fd, plan);
    pthread_mutex_lock(&counting);
    int counts = own && at_once > 0;
    size_t takes = counts && offered > at_once ? at_once : offered;
    if (counts) {
        /* (Before they go: behind them the client has the whole content, and asks how many turns it took while this thread may still be on its way back.) */
        turning = worker;
        turn[turn_count] += takes;
    }
    pthread_mutex_unlock(&counting);
    if (counts) {
        *error = send_part(fd, parts, count, takes);
        return (ssize_t)takes;
    }
    if (plan == 0 || !own) {
        *error = send_part(fd, parts, count, offered);  /* another connection's: the end of the last one */
        return (ssize_t)offered;
    }
    if (of != plan) {
        of = plan;
        next = 0;
    }
    atomic_fetch_add(&sends, 1);
    size_t at = given(fd);
    while (next < mark_count && marks[next].at < at)
        next++;                         /* (passed by what the ring sent) */
    if (next < mark_count && marks[next].at == at) {
        what does = marks[next].does;
        if (does == FULL || does == SIGNAL || does == RESET) {
            if (does == RESET)
                wants_no_more(fd, marks[next].stream);
            next++;
            atomic_fetch_add(does == SIGNAL ? &signals : &refusals, 1);
            *error = does == SIGNAL ? EINTR : EAGAIN;
            return 0;
        }
        if (does == FAIL) {
            next++;
            *error = EPIPE;
            return 0;
        }
        while (next < mark_count && marks[next].at == at)
            next++;                     /* (a cut where the last send ended already) */
    }
    size_t n = offered;
    mark *cut = next < mark_count && marks[next].at < at + offered ? &marks[next] : NULL;
    if (cut != NULL)
        n = cut->at - at;
    *error = send_part(fd, parts, count, n);
    if (*error != 0 || cut == NULL)
        return (ssize_t)n;
    atomic_fetch_add(&fell[where(parts, count, n)], 1);
    if (cut->does == CUT || cut->does == RESET || cut->does == NO_MEMORY)
        next++;
    if (cut->does == RESET)
        wants_no_more(fd, cut->stream);
    if (cut->does == NO_MEMORY)
        atomic_store(&no_memory, 1);
    return (ssize_t)n;
}

/* supervisor: every send and every wait of the worker's, for the program's life. */
static void *supervisor(void *installed)
{
    struct seccomp_notif_sizes sizes;
    _Alignas(16) unsigned char request_space[512], response_space[128];
    if (syscall(SYS_seccomp, SECCOMP_GET_NOTIF_SIZES, 0, &sizes) != 0 || sizes.seccomp_notif > sizeof request_space || sizes.seccomp_notif_resp > sizeof response_space)
        unready("the kernel has no user notifications");
    sem_wait(installed);
    struct seccomp_notif *request = (struct seccomp_notif *)request_space;
    struct seccomp_notif_resp *response = (struct seccomp_notif_resp *)response_space;
    for (;;) {
        memset(request, 0, sizes.seccomp_notif);        /* RECV requires a zeroed record */
        if (ioctl(notify, SECCOMP_IOCTL_NOTIF_RECV, request) != 0) {
            if (errno == EINTR || errno == ENOENT)
                continue;
            unready("no notification");
        }
        memset(response, 0, sizes.seccomp_notif_resp);
        response->id = request->id;
        if (request->data.nr != SYS_sendmsg && request->data.nr != SYS_sendto) {
            /* It waits for events: a turn is over, if there was one. */
            pthread_mutex_lock(&counting);
            if (request->pid == turning && turn[turn_count] > 0 && turn_count < TURNS - 1)
                turn_count++;
            pthread_mutex_unlock(&counting);
            int refusal = 0;
            long taken = 0;
            if (scarce(request, &refusal, &taken)) {
                response->error = -refusal;
                response->val = taken;
            } else
                response->flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
            ioctl(notify, SECCOMP_IOCTL_NOTIF_SEND, response);
            continue;
        }
        /* The worker is a thread of this process, held in its call: its message can be read where it lies. */
        const __u64 *a = request->data.args;
        struct iovec whole = { .iov_base = (void *)(uintptr_t)a[1], .iov_len = (size_t)a[2] };
        const struct msghdr *message = request->data.nr == SYS_sendmsg ? (const struct msghdr *)(uintptr_t)a[1] : NULL;
        int error = 0;
        if (message != NULL && message->msg_iovlen > PARTS)
            broken("a message of %zu parts", (size_t)message->msg_iovlen);
        ssize_t went = message != NULL ? carry_out(request->pid, (int)a[0], message->msg_iov, message->msg_iovlen, &error) : carry_out(request->pid, (int)a[0], &whole, 1, &error);
        response->error = -error;
        response->val = error == 0 ? went : 0;
        ioctl(notify, SECCOMP_IOCTL_NOTIF_SEND, response);
    }
    return NULL;
}

/* install_filter: on this thread and those that it makes from now on: a server's worker is one. */
static void install_filter(void)
{
    struct sock_filter filter[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_sendmsg, 4, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_sendto, 3, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_epoll_wait, 2, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, EPOLL_PWAIT2, 1, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, IO_URING_ENTER, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog program = { .len = sizeof filter / sizeof filter[0], .filter = filter };
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 || (notify = (int)syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_NEW_LISTENER, &program)) < 0)
        unready("the kernel refused the filter");
}

/* ---- The client's side. */

/* A scene: what a client says, a step at a time, each behind all that the ones before brought. */
typedef struct scene {
    const char *name;
    int http2;
    int step_count;
    struct {
        uint8_t octets[512];
        size_t length;
        size_t content;                 /* how many octets of content have come once all came that it brings, in all; 0: it brings the answer to a PING */
        size_t brings;                  /* and how many octets */
    } step[STEPS];
    uint8_t *brought;                   /* what came on the connection whose sends were all taken whole */
    size_t length;
    size_t piece[PIECES];               /* where a piece of it ends: an answer's head, a content, a frame's head, a frame */
    int piece_count;
    int sends[2];                       /* how many sends that takes, by the backend: epoll, io_uring (without the ring's own, which no filter sees) */
    size_t from, to;                    /* where it is cut: what lies before and behind is cut in other scenes. (0 for to: up to its end) */
    int lots;                           /* and how many lots are drawn for it */
} scene;

static scene three, many, windows, pipeline, longer, longer2;       /* (scenes says what they are) */

static uint8_t in[ROOM];                /* what came on the connection at hand, */
static size_t have;                     /* so much of it */
static int ended;                       /* 1: the server closed */

/* say: octets behind what a scene's step has already. */
static void say(scene *s, const void *octets, size_t n)
{
    size_t *length = &s->step[s->step_count - 1].length;
    if (*length + n > sizeof s->step[0].octets)
        unready("a step is too long");
    memcpy(s->step[s->step_count - 1].octets + *length, octets, n);
    *length += n;
}

/* frame: one of HTTP/2's in a step. */
static void frame(scene *s, int type, int flags, int stream, const void *payload, size_t length)
{
    const uint8_t head[9] = { 0, 0, (uint8_t)length, (uint8_t)type, (uint8_t)flags, 0, 0, 0, (uint8_t)stream };
    say(s, head, sizeof head);
    say(s, payload, length);
}

/* number: a frame's 32 bits. */
static void number(scene *s, int type, int stream, uint32_t value)
{
    const uint8_t octets[4] = { (uint8_t)(value >> 24), (uint8_t)(value >> 16), (uint8_t)(value >> 8), (uint8_t)value };
    frame(s, type, 0, stream, octets, sizeof octets);
}

/* ask: a request. GET, the scheme, and :path and :authority as literals; or HTTP/1.1's. */
static void ask(scene *s, int stream, const char *target)
{
    char text[100];
    size_t n = strlen(target);
    if (!s->http2) {
        say(s, text, (size_t)snprintf(text, sizeof text, "GET %s HTTP/1.1\r\nHost: t\r\n\r\n", target));
        return;
    }
    size_t k = 0;
    text[k++] = (char)0x82;
    text[k++] = (char)0x86;
    text[k++] = 0x04;
    text[k++] = (char)n;
    memcpy(text + k, target, n);
    k += n;
    text[k++] = 0x01;
    text[k++] = 0x01;
    text[k++] = 't';
    frame(s, 1, 5, stream, text, k);
}

/* step: a scene's next one begins, behind which so many octets of content have come (0: an answer to the PING that it has). */
static void step(scene *s, size_t content)
{
    if (s->step_count == STEPS)
        unready("a scene has too many steps");
    s->step[s->step_count++].content = content;
}

/* opened: the scene's first step for HTTP/2: the preface, SETTINGS with this window for each stream, and so much for the connection's. */
static void opened(scene *s, uint32_t window, uint32_t connection, size_t content)
{
    static const char preface[] = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    const uint8_t setting[6] = { 0, 4, (uint8_t)(window >> 24), (uint8_t)(window >> 16), (uint8_t)(window >> 8), (uint8_t)window };
    s->http2 = 1;
    step(s, content);
    say(s, preface, sizeof preface - 1);
    frame(s, 4, 0, 0, setting, sizeof setting);
    if (connection > 65535)
        number(s, 8, 0, connection - 65535);
}

/* connected_to: a connection to a server's port, with a case: its cuts begin with the first octet that the server sends on it, which is not before the client's first. */
static void connected_to(uint16_t server)
{
    struct sockaddr_in to = { .sin_family = AF_INET, .sin_port = htons(server), .sin_addr.s_addr = htonl(INADDR_LOOPBACK) }, own;
    struct timeval patience = { WAIT, 0 };
    struct linger none = { 1, 0 };      /* a close is a reset: thousands of connections leave no port behind that waits a minute to be used again */
    socklen_t length = sizeof own;
    int one = 1;
    client_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (client_fd < 0 || setsockopt(client_fd, SOL_SOCKET, SO_RCVTIMEO, &patience, sizeof patience) != 0 || setsockopt(client_fd, SOL_SOCKET, SO_LINGER, &none, sizeof none) != 0
        || setsockopt(client_fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one) != 0 || connect(client_fd, (struct sockaddr *)&to, sizeof to) != 0
        || getsockname(client_fd, (struct sockaddr *)&own, &length) != 0)
        unready("no connection to the server");
    static uint64_t number_of;
    have = 0;
    ended = 0;
    atomic_store(&sends, 0);
    atomic_store(&planned, ++number_of << 16 | ntohs(own.sin_port));
}

/* connected: one to the server in the clear. */
static void connected(void)
{
    connected_to(port);
}

/* closed: the connection's end, by a reset. */
static void closed(void)
{
    atomic_store(&planned, 0);
    close(client_fd);
}

/* said: a step's octets, in one segment. */
static void said(const scene *s, int i)
{
    if (send(client_fd, s->step[i].octets, s->step[i].length, MSG_NOSIGNAL) != (ssize_t)s->step[i].length)
        broken("the client's step %d did not go", i);
}

/* content_came: how many octets of content are among those that came, in whole frames or, over HTTP/1.1, behind whole heads. */
static size_t content_came(const scene *s)
{
    size_t content = 0;
    for (size_t at = 0; at < have;) {
        size_t length, body;
        if (s->http2) {
            if (have - at < 9)
                break;
            length = (size_t)in[at] << 16 | (size_t)in[at + 1] << 8 | in[at + 2];
            body = at + 9;
            if (have - body < length)
                break;
            content += in[at + 3] == 0 ? length : 0;
        } else {
            const uint8_t *end = memmem(in + at, have - at, "\r\n\r\n", 4), *field = memmem(in + at, have - at, "ontent-", 7);
            if (end == NULL || field == NULL)
                break;
            length = (size_t)strtol((const char *)field + 15, NULL, 10);
            body = (size_t)(end - in) + 4;
            if (have - body < length)
                break;
            content += length;
        }
        at = body + length;
    }
    return content;
}

/* more: waits for more octets, ms at the most (0: as long as the server may take). Returns 0 when none came, or the server closed. */
static int more(int ms)
{
    if (have == sizeof in)
        broken("more than %zu octets came", have);
    if (ms > 0) {
        struct pollfd p = { .fd = client_fd, .events = POLLIN };
        if (poll(&p, 1, ms) == 0)
            return 0;
    }
    ssize_t n;
    do
        n = recv(client_fd, in + have, sizeof in - have, 0);
    while (n < 0 && errno == EINTR);
    if (n < 0 && errno == EAGAIN)
        broken("nothing came for %d s behind %zu octets", WAIT, have);
    if (n <= 0) {
        ended = 1;
        return 0;
    }
    have += (size_t)n;
    return 1;
}

/* What a stream, or HTTP/1.1's connection, brought. */
typedef struct answer {
    size_t length;                      /* what was asked for */
    size_t came;                        /* what came of it */
    int whole;                          /* END_STREAM */
    size_t last;                        /* where its last frame begins */
} answer;

/* read_frames: what came is whole frames, and each content is a part, from the beginning, of what its request asked for.
 *   answers  out: by stream; each one's length is given
 *   note     called for each frame, with where it begins and ends; or NULL */
static void read_frames(answer *answers, void (*note)(void *context, size_t begins, size_t ends, int type, int stream), void *context)
{
    for (size_t at = 0; at < have;) {
        if (have - at < 9)
            broken("%zu octets are left of a frame's head", have - at);
        const uint8_t *f = in + at;
        size_t length = (size_t)f[0] << 16 | (size_t)f[1] << 8 | f[2];
        int type = f[3], flags = f[4], stream = f[8];
        if (type > 9 || f[5] != 0 || f[6] != 0 || f[7] != 0 || stream > 15 || length > 16384)
            broken("no frame of ours begins behind %zu octets: %02x %02x %02x %02x %02x %02x %02x %02x %02x", at, f[0], f[1], f[2], f[3], f[4], f[5], f[6], f[7], f[8]);
        if (have - at - 9 < length)
            broken("a frame of %zu octets is cut for good behind %zu", length, have - at - 9);
        if (type == 3 || type == 7)
            broken("the server sent a frame of type %d behind %zu octets", type, at);
        if (type == 0) {
            answer *a = &answers[stream];
            for (size_t i = 0; i < length; i++)
                if (f[9 + i] != octet_of(a->length, a->came + i))
                    broken("stream %d: another octet behind %zu of %zu", stream, a->came + i, a->length);
            a->came += length;
            if (a->whole || a->came > a->length || ((flags & 1) != 0) != (a->came == a->length))
                broken("stream %d ends behind %zu octets of %zu", stream, a->came, a->length);
            a->whole = flags & 1;
            a->last = at;
        }
        if (note != NULL)
            note(context, at, at + 9 + length, type, stream);
        at += 9 + length;
    }
}

/* pieces: a frame's three places, in a scene. */
static void pieces(void *context, size_t begins, size_t ends, int type, int stream)
{
    scene *s = context;
    (void)type;
    (void)stream;
    if (s->piece_count + 2 > PIECES)
        unready("a scene has too many pieces");
    s->piece[s->piece_count++] = begins + 9;
    s->piece[s->piece_count++] = ends;
}

/* lengths: what each stream of a scene asked for, from its steps' own octets. */
static void lengths(const scene *s, answer *answers)
{
    memset(answers, 0, 16 * sizeof *answers);
    for (int i = 0; i < s->step_count; i++)
        for (size_t at = i == 0 ? 24 : 0; at < s->step[i].length; at += 9 + (size_t)s->step[i].octets[at + 2]) {
            const uint8_t *f = s->step[i].octets + at;
            if (f[3] == 1)
                answers[f[8]].length = (size_t)strtol((const char *)f + 9 + 6, NULL, 10);       /* (behind the four octets before the target, and its two) */
        }
}

/* recorded: the scene on a connection whose sends are all taken whole. What comes is read strictly, and is what the scene brings from then on. It takes as many sends as it has to, for
 * they are the larger part of what an answer costs: what goes at once goes together. */
static void recorded(scene *s, int uring)
{
    snprintf(running, sizeof running, "%s, uncut", s->name);
    mark_count = 0;
    connected();
    for (int i = 0; i < s->step_count; i++) {
        size_t before = have;
        said(s, i);
        while (s->step[i].content != 0 ? content_came(s) < s->step[i].content : have < before + 17)
            if (!more(0))
                broken("the server closed behind %zu octets", have);
        s->step[i].brings = have;
    }
    if (atomic_load(&sends) != s->sends[uring])
        broken("%d sends, not %d", atomic_load(&sends), s->sends[uring]);
    closed();
    if ((s->brought = __libc_malloc(have)) == NULL)
        unready("no memory for a scene");
    memcpy(s->brought, in, have);
    s->length = have;
    if (s->http2) {
        answer answers[16];
        lengths(s, answers);
        read_frames(answers, pieces, s);
        for (int i = 0; i < 16; i++)
            if (answers[i].length > 0 && !answers[i].whole)
                broken("stream %d is not whole: %zu octets of %zu", i, answers[i].came, answers[i].length);
        return;
    }
    for (size_t at = 0; at < have;) {
        const uint8_t *end = memmem(in + at, have - at, "\r\n\r\n", 4), *field = memmem(in + at, have - at, "ontent-", 7);
        if (memcmp(in + at, "HTTP/1.1 200 ", 13) != 0 || end == NULL || field == NULL || field > end)
            broken("no answer begins behind %zu octets", at);
        size_t length = (size_t)strtol((const char *)field + 15, NULL, 10), body = (size_t)(end - in) + 4;
        if (have - body < length)
            broken("an answer of %zu octets is cut for good behind %zu", length, have - body);
        for (size_t i = 0; i < length; i++)
            if (in[body + i] != octet_of(length, i))
                broken("another octet behind %zu of %zu", i, length);
        s->piece[s->piece_count++] = body;
        s->piece[s->piece_count++] = at = body + length;
    }
}

/* marked: one more place of the case. */
static void marked(size_t at, what does)
{
    if (mark_count == MARKS)
        unready("a case has too many cuts");
    marks[mark_count++] = (mark){ .at = at, .does = does };
}

/* named: the case, for a report. */
static void named(const scene *s, const char *part)
{
    int n = snprintf(running, sizeof running, "%s, %s:", s->name, part);
    for (int i = 0; i < mark_count && n < (int)sizeof running - 60; i++)
        n += snprintf(running + n, sizeof running - (size_t)n, "%s %s behind %zu", i == 0 ? "" : ",", what_names[marks[i].does], marks[i].at);
}

/* same: the scene with the case's cuts: what comes is what came uncut. */
static void same(const scene *s, const char *part)
{
    named(s, part);
    connected();
    for (int i = 0; i < s->step_count; i++) {
        said(s, i);
        while (have < s->step[i].brings && more(0)) { }
        size_t shorter = have < s->length ? have : s->length;
        if (memcmp(in, s->brought, shorter) != 0) {
            size_t at = 0;
            while (in[at] == s->brought[at])
                at++;
            broken("another octet behind %zu of %zu: %02x for %02x", at, s->length, in[at], s->brought[at]);
        }
        if (have != s->step[i].brings)
            broken("%zu octets came by the end of step %d, not %zu%s", have, i, s->step[i].brings, ended ? ": the server closed" : "");
    }
    closed();
    mark_count = 0;
}

/* The lots: a generator of its own, so that a seed names the same ones everywhere. */
static uint64_t lot = 1;

/* drawn: a number below n. */
static size_t drawn(size_t n)
{
    lot ^= lot << 13;
    lot ^= lot >> 7;
    lot ^= lot << 17;
    return (size_t)(lot % n);
}

/* by_place: qsort's order of marks. */
static int by_place(const void *a, const void *b)
{
    size_t left = ((const mark *)a)->at, right = ((const mark *)b)->at;
    return (left > right) - (left < right);
}

/* everywhere: the first three parts on a scene. Returns how many connections they took. */
static long everywhere(const scene *s)
{
    long connections = 0;
    int first = 0;                      /* the first piece that ends behind s->from */
    while (s->piece[first] < s->from)
        first++;
    int behind = first;                 /* the first one that ends behind s->to */
    while (behind < s->piece_count && (s->to == 0 || s->piece[behind] < s->to))
        behind++;
    size_t next = s->from + 1;
    for (int i = first; i < behind; i++)
        while (next < s->piece[i] + NEAR && next < s->length) {
            marked(next, CUT);
            same(s, "one cut");
            connections++;
            size_t far = s->piece[i] > NEAR ? s->piece[i] - NEAR : 0;   /* (from here to there one place in BETWEEN will do) */
            next = next >= far ? next + 1 : next + BETWEEN < far ? next + BETWEEN : far;
        }
    for (int kind = 0; kind < 3; kind++, connections++) {
        size_t before = s->from;
        for (int i = first; i < behind && mark_count < MARKS - 2 * 2 * NEAR; i++)
            for (size_t at = s->piece[i] > 3 ? s->piece[i] - 3 : 1; at < s->piece[i] + NEAR && at < s->length; at++)
                if (at > before) {
                    marked(at, CUT);
                    if (kind > 0 && at % 2 == 0)
                        marked(at, kind == 1 ? FULL : SIGNAL);
                    before = at;
                }
        same(s, "a cut at every octet around every end");
    }
    for (int i = 0; i < s->lots; i++, connections++) {
        for (size_t k = 1 + drawn(40); k > 0; k--) {
            size_t at = drawn(8) == 0 ? drawn(s->length) : s->piece[(size_t)first + drawn((size_t)(behind - first))] + drawn(2 * NEAR) - NEAR;
            if (at > s->from && at < s->length)
                marked(at, drawn(4) == 0 ? (drawn(2) == 0 ? FULL : SIGNAL) : CUT);
        }
        qsort(marks, (size_t)mark_count, sizeof marks[0], by_place);
        same(s, "a lot");
    }
    return connections;
}

/* back: waits until done() came for everything that was lent. */
static void back(const char *when)
{
    for (int i = 0; atomic_load(&over) != atomic_load(&lent); i++) {
        if (i == 5000)
            broken("%ld contents are the server's still %s", atomic_load(&lent) - atomic_load(&over), when);
        usleep(1000);
    }
}

/* What resets looks for: the frames of lent content, in the scene's octets. */
typedef struct frames {
    int count;
    struct { size_t begins, ends; int stream; } frame[PIECES];
} frames;

/* lent_frames: a DATA frame, noted. */
static void lent_frames(void *context, size_t begins, size_t ends, int type, int stream)
{
    frames *f = context;
    if (type == 0)
        f->frame[f->count++] = (__typeof__(f->frame[0])){ begins, ends, stream };
}

/* resets: the fourth part. Returns how many connections it took. */
static long resets(const scene *s)
{
    static frames all;
    long connections = 0;
    answer asked[16], answers[16];
    all.count = 0;
    memcpy(in, s->brought, have = s->length);
    lengths(s, answers);
    memcpy(asked, answers, sizeof asked);
    read_frames(answers, lent_frames, &all);
    for (int i = 0; i < all.count; i++) {
        int stream = all.frame[i].stream;
        size_t begins = all.frame[i].begins, ends = all.frame[i].ends;
        if (asked[stream].length < LENT || begins < s->from || (s->to != 0 && begins > s->to))
            continue;                   /* (copied: it is in the output as a whole) */
        const size_t cuts[] = { begins, begins + 1, begins + 4, begins + 8, begins + 9, begins + 10, (begins + 9 + ends) / 2, ends - 1 };
        for (size_t k = 0; k < sizeof cuts / sizeof cuts[0]; k++) {
            if (k > 0 && (cuts[k] <= cuts[k - 1] || cuts[k] >= ends))
                continue;
            marks[0] = (mark){ .at = cuts[k], .does = RESET, .stream = stream };
            mark_count = 1;
            named(s, "a client that wants no more");
            long before = atomic_load(&lent);
            connected();
            said(s, 0);
            /* Of this one there has to come what went before, and the frame that had begun. */
            size_t wanted = 0;
            for (int j = 0; j < i + (cuts[k] > begins); j++)
                wanted += all.frame[j].stream == stream ? all.frame[j].ends - all.frame[j].begins - 9 : 0;
            /* All that comes: until that is there and the other streams are whole, and nothing more behind it. */
            size_t due = 0, came, came_of_it;
            for (int other = 0; other < 16; other++)
                due += other == stream ? 0 : asked[other].length;
            do {
                more(0);
                came = came_of_it = 0;
                for (size_t at = 0; at + 9 <= have;) {
                    size_t length = (size_t)in[at] << 16 | (size_t)in[at + 1] << 8 | in[at + 2];
                    if (in[at + 3] == 0 && have - at - 9 >= length)
                        *(in[at + 8] == stream ? &came_of_it : &came) += length;
                    at += 9 + length;
                }
            } while ((came < due || came_of_it < wanted) && !ended);
            while (more(connections % 16 == 0 ? 50 : 1)) { }
            if (ended)
                broken("the server closed behind %zu octets", have);
            memcpy(answers, asked, sizeof answers);
            read_frames(answers, NULL, NULL);
            for (int other = 0; other < 16; other++)
                if (other != stream && answers[other].length > 0 && !answers[other].whole)
                    broken("stream %d is not whole: %zu octets of %zu", other, answers[other].came, answers[other].length);
            if (answers[stream].came != wanted)
                broken("stream %d brought %zu octets, not %zu", stream, answers[stream].came, wanted);
            if (atomic_load(&lent) == before)
                broken("nothing was lent");
            back("with the connection open");
            closed();
            mark_count = 0;
            connections++;
        }
    }
    return connections;
}

/* ends: the fifth part: at a place in one of its frames, the connection has to end. A send that fails there leaves what the server held of that frame, and its GOAWAY: it says goodbye on a socket whose end it does not
 * know. (On one that is gone neither goes anywhere.) Where the frame's rest found no memory nothing at all may come: the client would read it as that frame's content.
 *   rest_ms  a pause before the scene's last step: so long that the worker has given up the buffers that it kept (buffers.asm) */
static void ends(const scene *s, size_t at, what does, int rest_ms)
{
    marks[0] = (mark){ .at = at, .does = does };
    mark_count = 1;
    named(s, "the connection's end");
    connected();
    size_t to = at;                     /* so much of the scene has to come */
    for (int i = 0; does == FAIL && i < s->piece_count; i += 2)
        if (s->piece[i] - 9 < at && s->piece[i + 1] >= at)
            to = s->piece[i + 1];
    for (int i = 0; i < s->step_count && !ended; i++) {
        if (i == s->step_count - 1)
            usleep((useconds_t)rest_ms * 1000);
        if (send(client_fd, s->step[i].octets, s->step[i].length, MSG_NOSIGNAL) < 0)
            break;
        while ((have < s->step[i].brings || i == s->step_count - 1) && more(0)) { }
    }
    static const uint8_t goodbye[17] = { 0, 0, 8, 7, 0, 0, 0, 0, 0, 0, 0, 0, 11, 0, 0, 0, 0 };      /* (GOAWAY, the last stream 11, no error) */
    if (!ended || have != to + (does == FAIL ? sizeof goodbye : 0))
        broken("%zu octets came, not %zu, and %s", have, to, ended ? "then the end" : "no end");
    if (memcmp(in, s->brought, to) != 0 || memcmp(in + to, goodbye, have - to) != 0)
        broken("other octets came before the end");
    back("behind the connection's end");
    atomic_store(&no_memory, 0);
    closed();
    mark_count = 0;
    same(&three, "the connection behind one that ended");
}

/* ---- The scenes. */

/* scenes: what each asks for. The connection's window and the longest content's are exactly as large as they have to be, so that an octet that is counted wrong stops the answers. */
static void scenes(void)
{
    three.name = "HTTP/2, four lent answers and two copied ones";
    three.lots = 600;
    three.sends[0] = 2;
    three.sends[1] = 1;
    opened(&three, 49153, 32768 + 40001 + 49153 + 5000 + 5 + 300, 32768 + 40001 + 49153 + 5000 + 5 + 300);
    ask(&three, 1, "/L32768");
    ask(&three, 3, "/C5");
    ask(&three, 5, "/L40001");
    ask(&three, 7, "/L49153");
    ask(&three, 9, "/C300");
    ask(&three, 11, "/L5000");
    step(&three, 0);
    frame(&three, 6, 0, 0, "a word\r\n", 8);            /* a PING: its answer comes next, or something was too much */

    many.name = "HTTP/2, more frames than one message has";
    many.from = 1030000;                                /* (a message has 64 frames at the most, 1 MiB) */
    many.to = 1085000;
    many.lots = 100;
    many.sends[0] = 3;
    many.sends[1] = 2;
    opened(&many, 1200000, 1200000 + 33000, 1200000 + 33000);
    ask(&many, 1, "/L1200000");
    ask(&many, 3, "/L33000");
    step(&many, 0);
    frame(&many, 6, 0, 0, "a word\r\n", 8);

    windows.name = "HTTP/2, windows that open by and by";
    windows.lots = 600;
    windows.sends[0] = windows.sends[1] = 5;
    opened(&windows, 20000, 65535, 40000);
    ask(&windows, 1, "/L40000");
    ask(&windows, 3, "/L50000");
    step(&windows, 40010);
    number(&windows, 8, 1, 9);                          /* a frame of 9 octets, */
    number(&windows, 8, 3, 1);                          /* and one of 1 */
    step(&windows, 65535);
    number(&windows, 8, 1, 30000);                      /* the stream's end; the connection has 25,525 */
    number(&windows, 8, 3, 30000);
    step(&windows, 65535 + 10);
    number(&windows, 8, 0, 10);
    step(&windows, 90000);
    number(&windows, 8, 0, 90000 - 65535 - 10);

    pipeline.name = "HTTP/1.1, a pipeline";
    pipeline.lots = 400;
    pipeline.sends[0] = 4;
    step(&pipeline, 131072 + 7 + 140001 + 33333);
    ask(&pipeline, 0, "/L131072");                      /* behind lent content nothing is answered before that has left: three sends */
    ask(&pipeline, 0, "/C7");
    ask(&pipeline, 0, "/L140001");
    ask(&pipeline, 0, "/L33333");
    step(&pipeline, 131072 + 7 + 140001 + 33333 + 131071 + 300 + 5000);
    ask(&pipeline, 0, "/L131071");                      /* and so shorter content is copied where more is asked for already: one */
    ask(&pipeline, 0, "/C300");
    ask(&pipeline, 0, "/L5000");

    longer.name = "HTTP/1.1, a content of several turns";
    step(&longer, LONG);
    ask(&longer, 0, "/L3500000");

    longer2.name = "HTTP/2, a content of several turns";
    opened(&longer2, LONG, LONG, LONG);
    ask(&longer2, 1, "/L3500000");
}

/* ---- The sixth part. */

/* shared: the turns that a content of LONG octets took: each but the last one has its share, and none has a whole send more than that.
 *   offered  how many octets one send is offered at the most */
static void shared(size_t offered)
{
    size_t took[TURNS];
    pthread_mutex_lock(&counting);
    int over_now = turn_count + (turn[turn_count] > 0);
    memcpy(took, turn, sizeof took);
    pthread_mutex_unlock(&counting);
    size_t sum = 0;
    for (int i = 0; i < over_now; i++) {
        size_t octets = took[i];
        if (octets >= SHARE + offered || (i < over_now - 1 && octets < SHARE))
            broken("turn %d of %d sent %zu octets, not %d to %zu", i + 1, over_now, octets, SHARE, SHARE + offered);
        sum += octets;
    }
    if (sum < LONG || over_now < 3)
        broken("%zu octets left in %d turns", sum, over_now);
}

/* counted: from here on each send takes so many octets at the most, and turns are counted; 0: no more. */
static void counted(size_t most)
{
    pthread_mutex_lock(&counting);
    if (most > 0) {
        memset(turn, 0, sizeof turn);
        turn_count = 0;
    }
    at_once = most;
    pthread_mutex_unlock(&counting);
}

/* turns: the sixth part in the clear.
 *   s        asks for the content in its one step
 *   most     how many octets of a send the socket takes
 *   offered  how many it is offered at the most, or takes */
static void turns(scene *s, size_t most, size_t offered)
{
    snprintf(running, sizeof running, "%s, its turns", s->name);
    mark_count = 0;
    connected();
    counted(most);
    said(s, 0);
    while (content_came(s) < LONG)
        if (!more(0))
            broken("the server closed behind %zu octets", have);
    counted(0);
    size_t body = 0;                    /* (over HTTP/2 read_frames looks at the content, frame by frame) */
    if (s->http2) {
        answer answers[16];
        lengths(s, answers);
        read_frames(answers, NULL, NULL);
    } else {
        body = have - LONG;
        for (size_t i = 0; i < LONG; i++)
            if (in[body + i] != octet_of(LONG, i))
                broken("another octet behind %zu", i);
    }
    shared(offered);
    closed();
    back("behind its last turn");
}

static httpasm_private_key key;
static httpasm_tls13_server_config server_tls;
static httpasm_tls13_client_config client_tls;
static uint8_t certificate[400];

/* build_tls: both ends' configurations, before the server is made. */
static void build_tls(void)
{
    static const uint8_t protocols[] = "\x08http/1.1";
    const uint8_t *chain[1] = { qp_cert_der };
    size_t length[1] = { sizeof qp_cert_der };
    if (httpasm_private_key_load(&key, qp_key_der, sizeof qp_key_der) != HTTPASM_KEY_ED25519)
        unready("the key");
    server_tls.key = &key;
    server_tls.random = client_tls.random = httpasm_tls_random;
    server_tls.time = client_tls.time = httpasm_tls_time;
    server_tls.alpn = client_tls.alpn = protocols;
    server_tls.alpn_length = client_tls.alpn_length = sizeof protocols - 1;
    if (httpasm_tls13_server_config_init(&server_tls, chain, length, 1, certificate, sizeof certificate) != 0
        || httpasm_tls13_client_config_init(&client_tls, NULL, NULL, 0, NULL, 0) != 0)
        unready("the TLS configurations");
}

/* turns_tls: the same over TLS, whose records the socket takes four at a time. The library's own client reads them, on this thread, which no filter sees. */
static void turns_tls(void)
{
    snprintf(running, sizeof running, "HTTPS, a content of several turns");
    httpasm_address at = { .family = AF_INET, .port = port_tls };
    memcpy(at.address, (const uint8_t[]){ 127, 0, 0, 1 }, 4);
    int error = 0;
    httpasm_client *client = httpasm_client_connect_tls(&at, WAIT * 1000, &client_tls, NULL, &error);
    if (client == NULL)
        broken("no connection over TLS: %d", error);
    httpasm_request request;
    memset(&request, 0, sizeof request);
    request.method = (const uint8_t *)"GET";
    request.method_length = 3;
    request.target = (const uint8_t *)"/L3500000";
    request.target_length = 9;
    request.authority = (const uint8_t *)"t";
    request.authority_length = 1;
    httpasm_client_response response;
    counted(SIZE_MAX);
    int result = httpasm_client_send(client, &request, NULL, 0, &response);
    counted(0);
    if (result != 0 || response.head.status != 200 || response.body_length != LONG)
        broken("the client's answer: %d", result);
    for (size_t i = 0; i < LONG; i++)
        if (response.body[i] != octet_of(LONG, i))
            broken("another octet behind %zu", i);
    shared(4 * (16384 + 22) + 1);
    httpasm_client_close(client);
    back("behind its last turn");
}

/* ---- The seventh part. */

/* Which call finds no memory. */
typedef enum { RECEIVES, ANSWERS, ANSWERS_LATER } which;

/* rests: waits until the seventh part's worker waits: it has made no call for a while. */
static void rests(void)
{
    long calls;
    do {
        calls = atomic_load(&scarce_calls);
        usleep(20000);
    } while (atomic_load(&scarce_calls) != calls);
}

/* scarcity: a connection's second request, and the kernel has no memory for the call that would receive it, or for the one that sends its answer. It says so REFUSED times, the first time when the connection's time is over.
 *   name    what is refused, for a report
 *   target  what the request asks for
 *   call    RECEIVES: the one that would receive it. ANSWERS: the one that sends the handler's answer. ANSWERS_LATER: the one that sends this thread's answer; it brings more than one thing, and the second time one of them is
 *           taken */
static void scarcity(const char *name, const char *target, which call)
{
    static const char word[] = "a word to somebody else";
    static scene s;
    static uint8_t body[1000];
    const size_t length = (size_t)strtol(target + 2, NULL, 10);
    snprintf(running, sizeof running, "the kernel has no memory for %s", name);
    memset(&s, 0, sizeof s);
    step(&s, 7);
    ask(&s, 0, "/C7");
    step(&s, 7 + length);
    ask(&s, 0, target);
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, stranger) != 0 || send(stranger[1], word, sizeof word, 0) != sizeof word)
        unready("no stranger");
    mark_count = 0;
    atomic_store(&scarce_times, REFUSED);
    atomic_store(&scarce_error, EAGAIN);
    atomic_store(&scarce_part, call == ANSWERS_LATER);
    const long refused = atomic_load(&scarce_refused), parted = atomic_load(&scarce_parted);
    int number = -1;
    for (int tries = 1;; tries++) {
        atomic_store(&scarce_case, 1);
        connected_to(port_hasty);
        said(&s, 0);
        while (content_came(&s) < 7)
            if (!more(0))
                broken("the first request has no answer");
        number = atomic_load(&scarce_socket);
        if (call == ANSWERS)
            atomic_store(&scarce_case, 2);
        else if (call == RECEIVES) {
            rests();                    /* what it asks for next is to receive the request */
            atomic_store(&scarce_left, REFUSED);
        }
        (void)!send(client_fd, s.step[1].octets, s.step[1].length, MSG_NOSIGNAL);
        if (call == ANSWERS_LATER) {
            httpasm_exchange *exchange = NULL;
            for (int i = 0; i < 2000 && (exchange = atomic_exchange(&later, NULL)) == NULL; i++)
                usleep(1000);
            if (exchange != NULL) {
                rests();
                for (size_t i = 0; i < length; i++)
                    body[i] = octet_of(length, i);
                atomic_store(&scarce_left, REFUSED);
                if (httpasm_exchange_respond(exchange, 200, NULL, 0, body, length) != 0)
                    broken("this thread's answer was refused");
            }
        }
        while (more(0)) { }             /* (the server closes once the connection's time is over, whatever became of the request) */
        for (int i = 0; atomic_load(&scarce_socket) >= 0; i++) {
            if (i == 5000)
                broken("the server's end is open 5 s after the client saw it close");
            usleep(1000);
        }
        if (atomic_load(&scarce_refused) > refused)
            break;
        /* Nothing was refused: on a busy machine the connection's time was over before the server had read the client's second word. Again. */
        if (tries == 10)
            broken("the case does not come about");
        atomic_store(&scarce_left, 0);
        closed();
        close(number);                  /* (the stranger's, by that number) */
    }
    const size_t content = content_came(&s);
    int whole = content == 7 + length;
    for (size_t i = 0; whole && i < length; i++)
        whole = in[have - length + i] == octet_of(length, i);
    closed();
    /* Another connection's answer: by then the kernel has whatever the worker had left in its ring. */
    atomic_store(&scarce_case, 0);
    connected_to(port_hasty);
    said(&s, 0);
    while (content_came(&s) < 7)
        if (!more(0))
            broken("the next connection has no answer");
    closed();
    char other[4096];
    ssize_t came = recv(stranger[1], other, sizeof other, MSG_DONTWAIT);
    if (came > 0)
        broken("%s%zd octets went to a stranger, who has the number of the socket that was closed", came == sizeof other ? "at least " : "", came);
    int unread = 0;
    if (ioctl(stranger[0], FIONREAD, &unread) != 0 || unread != sizeof word)
        broken("%d octets that somebody wrote to a stranger are gone: the server read them", (int)sizeof word - unread);
    if (!whole)
        broken("the client has %zu octets of content, not %zu, or others", content, 7 + length);
    if (call == ANSWERS_LATER && atomic_load(&scarce_parted) == parted)
        broken("nothing was taken in part: nothing was shown");
    close(number);
    close(stranger[0]);
    close(stranger[1]);
    back("when its connection is gone");
}

/* forbidden: the kernel refuses every call of that worker's from a lent answer on, for as long as it lives. (Its server is stopped next: serving.) */
static void forbidden(void)
{
    static scene s;
    snprintf(running, sizeof running, "the kernel refuses every call");
    memset(&s, 0, sizeof s);
    step(&s, 50000);
    ask(&s, 0, "/L50000");
    mark_count = 0;
    atomic_store(&scarce_times, INT_MAX);
    atomic_store(&scarce_error, EPERM);
    atomic_store(&scarce_part, 0);
    atomic_store(&scarce_case, 2);
    connected_to(port_hasty);
    said(&s, 0);
    while (more(0)) { }
    if (have != 0)
        broken("%zu octets came all the same", have);
    closed();
    back("behind an answer that cannot leave");
}

/* ---- The server's life: its thread has the filter, which its worker inherits. */

typedef struct life {
    int uring;
    sem_t started, over;
} life;

static void *serving(void *context)
{
    life *l = context;
    httpasm_server_options options = { .handler = handler, .workers = 1, .address4 = htonl(INADDR_LOOPBACK), .flags = l->uring ? HTTPASM_SERVER_URING : 0 };
    int error = 0;
    httpasm_server *server = httpasm_server_create(&options, &error);
    options.tls = &server_tls;
    httpasm_server *secure = httpasm_server_create(&options, &error);
    if (server == NULL || secure == NULL || httpasm_server_start(server) != 0 || httpasm_server_start(secure) != 0)
        unready("the servers");
    port = httpasm_server_port(server);
    port_tls = httpasm_server_port(secure);
    options.tls = NULL;
    options.idle_timeout_ms = HASTE;
    httpasm_server *hasty = httpasm_server_create(&options, &error);
    if (hasty == NULL || httpasm_server_start(hasty) != 0)
        unready("the third server");
    port_hasty = httpasm_server_port(hasty);
    sem_post(&l->started);
    while (sem_wait(&l->over) != 0) { }
    httpasm_server_stop(hasty);
    httpasm_server_destroy(hasty);
    httpasm_server_stop(secure);
    httpasm_server_destroy(secure);
    httpasm_server_stop(server);
    httpasm_server_destroy(server);
    return NULL;
}

/* The thread that makes the servers' threads: one filter, for both. */
static void *filtered(void *context)
{
    sem_t *installed = ((void **)context)[0];
    life *lives = ((void **)context)[1];
    install_filter();
    sem_post(installed);
    for (life *l = lives; l < lives + 2; l++)
        if (l->uring >= 0) {
            pthread_t one;
            if (pthread_create(&one, NULL, serving, l) != 0 || pthread_join(one, NULL) != 0)
                unready("a server's thread");
        }
    return NULL;
}

/* backend: every case, on one backend. */
static void backend(life *l)
{
    scene *all[] = { &three, &many, &windows, &pipeline };
    long connections = 0, started = atomic_load(&lent), scarce_most = 0;
    while (sem_wait(&l->started) != 0) { }
    for (int i = 0; i < 4 - l->uring; i++) {            /* (over HTTP/1.1 the ring sends them) */
        all[i]->piece_count = 0;
        recorded(all[i], l->uring);
        connections += everywhere(all[i]);
    }
    connections += resets(&three) + resets(&many);
    /* (In the last frame of lent content but one: what is left of it leaves with the last one, and that call the filter sees on either backend. What is left of the last one the ring sends.) */
    ends(&three, three.piece[three.piece_count - 7] + 3, FAIL, 0);                  /* in its head, */
    ends(&three, three.piece[three.piece_count - 6] + 5, FAIL, 0);                  /* and in its content */
    ends(&windows, windows.step[3].brings + 4, NO_MEMORY, 3500);
    turns(&longer2, SIZE_MAX, SHARE);                   /* (a message has 64 frames, a little more than the share) */
    if (!l->uring) {                                    /* (the rest the ring sends) */
        turns(&longer, 300000, 300000);
        turns_tls();
    } else {
        scarcity("the receipt of a request", "/C700", RECEIVES);
        scarcity("a copied answer", "/C700", ANSWERS);
        scarcity("a lent answer", "/L50000", ANSWERS);
        scarcity("another thread's answer, and then for a part", "/D700", ANSWERS_LATER);
        scarce_most = atomic_load(&scarce_refused);
        forbidden();
    }
    snprintf(running, sizeof running, "the end");
    sem_post(&l->over);
    back("when the server is gone");
    printf("cuts: %s: %ld connections, %ld contents lent and given back; cuts", l->uring ? "io_uring" : "epoll", connections, atomic_load(&lent) - started);
    for (int i = 0; i < 4; i++)
        printf("%s %s %ld", i == 0 ? "" : ",", fell_names[i], atomic_load(&fell[i]));
    printf("; %ld full sockets, %ld signals: the octets were the same everywhere, and no turn sent more than its share\n", atomic_load(&refusals), atomic_load(&signals));
    if (l->uring)
        printf("cuts: io_uring: %ld calls that the kernel did not carry out, or in part: what they brought went before anything else, and nothing to a stranger; and a server that may make none any more stopped\n", scarce_most);
    for (int i = 0; i < 4; i++)
        if (atomic_exchange(&fell[i], 0) == 0)
            broken("no cut fell %s: nothing was shown", fell_names[i]);
    if (atomic_exchange(&refusals, 0) == 0 || atomic_exchange(&signals, 0) == 0)
        broken("no send was refused, or none interrupted: nothing was shown");
}

int main(int argc, char **argv)
{
    const char *which = argc > 1 ? argv[1] : "both";
    int epoll = strcmp(which, "uring") != 0, uring = strcmp(which, "epoll") != 0;
    lot = argc > 2 ? strtoull(argv[2], NULL, 10) : 1;
    if ((epoll && uring && strcmp(which, "both") != 0) || lot == 0) {
        fprintf(stderr, "usage: cuts [both|epoll|uring [SEED]]\n");
        return 2;
    }
    alarm(ALARM);
    static sem_t installed;
    static life lives[2];
    lives[0].uring = epoll ? 0 : -1;
    lives[1].uring = uring ? 1 : -1;
    for (int i = 0; i < 2; i++)
        if (sem_init(&lives[i].started, 0, 0) != 0 || sem_init(&lives[i].over, 0, 0) != 0)
            unready("no semaphore");
    sem_init(&installed, 0, 0);
    scenes();
    build_tls();
    void *context[2] = { &installed, lives };
    pthread_t one, two;
    if (pthread_create(&one, NULL, supervisor, &installed) != 0 || pthread_create(&two, NULL, filtered, context) != 0)
        unready("no thread");
    for (int i = 0; i < 2; i++)
        if (lives[i].uring >= 0)
            backend(&lives[i]);
    return 0;
}
