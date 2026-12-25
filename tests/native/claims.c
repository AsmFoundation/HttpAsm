/*
 * claims.c - where a posted request goes (src/HttpAsm/idle.asm), in every order that the instructions of those who take part can have (M5's client, C5).
 *
 * Each worker of a server counts how many connections idle with it that no request has gone for. A post takes one off the first count that has any, and its request goes there; where none has, it takes
 * its turn, and dials. The workers add to their counts and take back. Nobody takes a lock, so what can be wrong with it lies between two instructions, and threads left to themselves come upon
 * it by chance or never. Here nothing is left to them: one is made to stand before an instruction, others do meanwhile what they do, and it goes on.
 *
 *   posts at once    a post stands before an instruction, a second one is made, whole; the first goes on, stands before a later one, and a third is made. For every two of its instructions from the
 *                    one on that takes its turn: what comes before is known to nobody else. With something idle for each of them, at one worker and at several, and with too little; the other requests
 *                    left on their way, or with the origin before the first goes on, so that their workers have told all there is to tell.
 *   a close          the origin closes an idle connection, and the worker that had told of it stands before an instruction of its handling of that, while two requests are posted for what is left;
 *                    or one is posted as the worker begins, which goes for the connection that is closed already, and the other while it stands, when it may have taken back what it had told.
 *   the first two    an upstream's counts are made by the first worker that a request comes to. That one stands before each instruction of its request's way until they are made, while another
 *                    worker's first request comes and is sent.
 *
 * For each order: every request is answered; there is a connection more for each request that found none idle, and no other; and then each count is what idles there, no less and no more. The counts are
 * read where they are: the library asks this program for their memory (posix_memalign).
 *
 * What a single instruction does without its lock prefix no order of instructions shows. So at last the CPUs are let loose: four workers that make an upstream's counts at the same time, over and
 * over; and storms, requests under way at all times on four workers, each next one posted from the callback that ends the one before: eight at a time; four at a time over eight connections, so that
 * any worker's count may be taken from while that worker adds to it; and eight again to an origin that closes its connections after some answers. Then the same must hold: never more connections than
 * requests, and in the end each count what idles there.
 *
 * How one is made to stand: its thread runs with the trap flag, SIGTRAP after every instruction, whose handler counts those of the library, and at the one that is meant does what the others do. A
 * post made there is another thread's as far as the library can tell: no call of it asks who calls, and before an instruction of the library's nobody is inside the C library. A post is stepped from
 * an int3 on, which this program puts where it takes its turn: the thousand instructions before that go at their own speed. A worker is reached by a signal of its own while it waits for events.
 * A control comes first, which must fail: something taken by a look, and a write that asks nobody whether it is still there. Some order takes it twice.
 *
 * Usage: claims [epoll|uring [STRIDE [REQUESTS]]]
 *   STRIDE    every STRIDE-th second stand, 3 unless said: no moment between a look at a count and what is made of it is shorter than three instructions, so none is passed over; 1: all of them
 *   REQUESTS  how many a chain of a storm's has, 10,000 unless said
 * Exit status: 0; 1 when an order failed (printed: which, and where one stood); 2 on a setup error.
 * Build: tests/native/build.sh.
 */
#define _GNU_SOURCE             /* REG_RIP */
#include <arpa/inet.h>
#include <cpuid.h>
#include <errno.h>
#include <limits.h>
#include <link.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <semaphore.h>
#include <signal.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <time.h>
#include <ucontext.h>
#include <unistd.h>

#include "httpasm.h"

enum {
    WORKERS = 4,
    REQUESTS = 8,               /* at once, at most: a digit names each */
    CONNECTIONS = 64,           /* at once, at most */
    COUNTS_SIZE = 64,           /* struc uidle for so few workers: a dword that says how many octets of counts there are, padding, and from COUNTS_AT on the counts */
    COUNTS_AT = 16,
    BLOCKS = 8,
    STANDS = 2,
    TRAP_FLAG = 0x100,
    INT3 = 0xCC,
    PAGE = 4096,
    TRACE_MOST = 1 << 14,
    LOOKS = 1000,               /* for what comes by itself after a request's end: so many times the others are let go on, */
    PATIENCE = 5000,            /* and then so many times a millisecond is slept */
    ANSWER_WITHIN = 5000,       /* ms */
    ALARM = 900,                /* s: a run that takes longer hangs */
    FIRSTS = 2000,              /* upstreams whose counts all workers make at the same time */
    CLOSES = 5,                 /* a storm's origin that closes connections does so behind every so many-th answer */
};
#define NEVER LONG_MAX

/* ---- What failed. */

static char running[200] = "the beginning";    /* the order, as it is printed when it fails */
static uint8_t *text_begins, *text_ends;        /* the instructions that are counted: the library's, or the control's */
static uint8_t *library;                        /* where it was loaded, for a report */

/* Whose instructions are counted, and what happens at some of them. One thread at a time is stepped; the others only read. */
static struct {
    atomic_long at;                             /* instructions of the text's so far */
    atomic_long stand[STANDS];                  /* it stands before these, the first and the second; NEVER: before none */
    atomic_int stood;                           /* how many times it has */
    atomic_int gone_on;                         /* and how many of these are over: what the others do there is done */
    uint8_t *where[STANDS];                     /* and where, for a report */
    void (*meanwhile)(void);                    /* what others do then */
    uint8_t **trace;                            /* each instruction's address goes here, or NULL */
    uint8_t *begins, was;                       /* where a post takes its turn, and the octet that an int3 stands for there while one is to be stepped */
} steps;

/* failed: the end, with a sentence. exit, not _exit: a Coverage build writes its marks as the process exits. (In a trap's handler too: its thread was before an instruction of the library's,
 * and holds no lock of the C library's.) */
static _Noreturn void __attribute__((format(printf, 1, 2))) failed(const char *format, ...)
{
    va_list list;
    va_start(list, format);
    fprintf(stderr, "claims: FAILED: %s: ", running);
    vfprintf(stderr, format, list);
    va_end(list);
    for (int i = 0; i < steps.stood; i++)
        fprintf(stderr, "%s +0x%lx", i == 0 ? ". It stood before" : " and", (unsigned long)(steps.where[i] - library));
    fprintf(stderr, " (in libhttpasm.so)\n");
    exit(1);
}

/* unready: what this program needs is not there. */
static _Noreturn void unready(const char *what, long long said)
{
    fprintf(stderr, "claims: %s: %s: %lld (errno %d)\n", running, what, said, errno);
    exit(2);
}

/* patient: a moment for the others, whose work is waited for; 0 when there were enough of them. They are counted, not timed: a machine that stood still for three seconds has not let the others go on
 * either, and it is the one that waits who wakes first. */
static int patient(int *moments)
{
    static const struct timespec millisecond = { 0, 1000000 };
    if (++*moments <= LOOKS)
        sched_yield();
    else
        nanosleep(&millisecond, NULL);
    return *moments < LOOKS + PATIENCE;
}

static int64_t milliseconds(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (int64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

/* ---- The counts' memory. */

/* The blocks the library asked for that may be an upstream's counts, and has not given back. */
static _Atomic(uint8_t *) blocks[BLOCKS];

extern void __libc_free(void *);

/* posix_memalign, free: the C library's own, with a look at what has the size and the alignment of the counts. */
int posix_memalign(void **p, size_t alignment, size_t size)
{
    uint8_t *q = aligned_alloc(alignment, size);
    if (q == NULL)
        return ENOMEM;
    for (int i = 0; alignment == 64 && size == COUNTS_SIZE && i < BLOCKS; i++) {
        uint8_t *none = NULL;
        if (atomic_compare_exchange_strong(&blocks[i], &none, q))
            break;
    }
    *p = q;
    return 0;
}

void free(void *p)
{
    for (int i = 0; p != NULL && i < BLOCKS; i++) {
        uint8_t *it = p;
        if (atomic_load_explicit(&blocks[i], memory_order_relaxed) == p && atomic_compare_exchange_strong(&blocks[i], &it, NULL))
            break;
    }
    __libc_free(p);
}

/* counts: the upstream's, one a worker; NULL while there is none, or more than one block that would be it: one of two workers has just made its own, and gives it back, or keeps it by mistake. */
static const volatile uint8_t *counts(void)
{
    const volatile uint8_t *it = NULL;
    for (int i = 0; i < BLOCKS; i++) {
        const volatile uint8_t *block = atomic_load(&blocks[i]);
        if (block == NULL)
            continue;
        if (it != NULL)
            return NULL;
        it = block;
    }
    return it != NULL && *(const volatile uint32_t *)it == COUNTS_SIZE - COUNTS_AT ? it + COUNTS_AT : NULL;
}

/* ---- The origin: one thread, which answers requests as many at a time as it is told to. */

static struct connection {
    atomic_int socket;          /* -1: none */
    atomic_int shut;            /* the origin closed it, and waits for the client to do so too */
    int asked;                  /* 1 + the number of the request that waits there for its answer; 0: none does */
    pthread_t thread;           /* the worker that has it on the client's side, as the last answer over it told */
} connections[CONNECTIONS];

static int listener;
static uint16_t port;
static atomic_int gate = 1;     /* requests are answered when so many wait */
static atomic_long accepted;    /* connections so far */
static atomic_long gone;        /* of these, closed on both sides */
static atomic_int over[REQUESTS];   /* 1 + the connection the request of that number came over; 0: it has not come */
static atomic_int closing;      /* the origin closes a connection behind every so many-th answer; 0: behind none */

/* shut: the origin closes a connection. (Its socket stays until the client has closed it too: then that is seen.) */
static void shut(struct connection *c)
{
    atomic_store(&c->shut, 1);
    shutdown(c->socket, SHUT_WR);
}

/* serve: the origin's thread. */
static void *serve(void *unused)
{
    static const char answer[] = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    struct pollfd wait[1 + CONNECTIONS];
    int which[1 + CONNECTIONS], waiting = 0;
    unsigned long answers = 0;
    char request[1024];
    (void)unused;
    for (;;) {
        nfds_t n = 1;
        wait[0] = (struct pollfd){ .fd = listener, .events = POLLIN };
        for (int i = 0; i < CONNECTIONS; i++)
            if (connections[i].socket >= 0) {
                wait[n] = (struct pollfd){ .fd = connections[i].socket, .events = POLLIN };
                which[n++] = i;
            }
        if (poll(wait, n, -1) < 0)
            continue;
        for (nfds_t i = 1; i < n; i++) {
            struct connection *c = &connections[which[i]];
            if (wait[i].revents == 0)
                continue;
            ssize_t got = recv(c->socket, request, sizeof request, 0);
            if (got <= 0) {                     /* the client has done with it */
                close(atomic_exchange(&c->socket, -1));
                atomic_fetch_add(&gone, 1);
                waiting -= c->asked != 0;
                c->asked = 0;
                continue;
            }
            if (c->shut)                        /* nobody reads it any more: the client will find that out, and ask again */
                continue;
            int number = request[5] - '0';      /* "GET /3 HTTP/1.1": a request comes in one piece, one at a time */
            if (got < 20 || memcmp(request, "GET /", 5) != 0 || memcmp(request + got - 4, "\r\n\r\n", 4) != 0 || number < 0 || number >= REQUESTS || c->asked != 0)
                failed("the origin read %zd octets that are no request of this program's", got);
            c->asked = 1 + number;
            waiting++;
            atomic_store(&over[number], 1 + which[i]);
        }
        if (waiting >= gate) {
            waiting = 0;                        /* (before an answer: the next requests, and their gate, come after one) */
            for (int i = 0; i < CONNECTIONS; i++) {
                struct connection *c = &connections[i];
                if (c->asked == 0)
                    continue;
                c->asked = 0;
                int last = closing != 0 && ++answers % (unsigned long)closing == 0;
                send(c->socket, answer, sizeof answer - 1, MSG_NOSIGNAL);
                if (last)
                    shut(c);
            }
        }
        if (wait[0].revents != 0) {
            int s = accept4(listener, NULL, NULL, SOCK_CLOEXEC), i = 0;
            while (i < CONNECTIONS && connections[i].socket >= 0)
                i++;
            if (s < 0 || i == CONNECTIONS)
                unready("the origin's accept", s);
            connections[i].thread = pthread_self();         /* (nobody's yet: no worker) */
            connections[i].shut = 0;
            atomic_fetch_add(&accepted, 1);
            atomic_store(&connections[i].socket, s);
        }
    }
    return NULL;
}

/* ---- The client: a server that listens nowhere, whose workers send. */

static httpasm_server *server;
static httpasm_upstream *upstream, *nowhere;    /* the origin, and a port where nothing listens */
static pthread_t thread_of[WORKERS];            /* each worker's */
static char state_of_stepped[64];               /* where the kernel tells what the thread of worker 0 does: it is the one that is stepped */
static long posts;                              /* so far: the next one's turn */

/* The requests under way, each with what its end told. */
static struct request {
    int error, status;                          /* status: 0 when it was answered as it should be */
    long left;                                  /* its chain's requests after it; a storm's */
    pthread_t thread;                           /* its worker's */
    pid_t tid;                                  /* and as the kernel names it */
} requests[REQUESTS];
static sem_t ended;                             /* one for each request that is over, or chain */

/* httpasm_upstream_done_fn. A chain's next request is posted here, on the worker, which is the first moment at which there can be one. */
static void done(void *context, httpasm_exchange *exchange, const httpasm_client_response *response, int error);

/* post_for: request number i, to an upstream, whose end answers. */
static void post_for(httpasm_upstream *to, int i, httpasm_upstream_done answers)
{
    static const char targets[] = "/0/1/2/3/4/5/6/7";
    httpasm_request request;
    memset(&request, 0, sizeof request);
    request.method = (const uint8_t *)"GET";
    request.method_length = 3;
    request.target = (const uint8_t *)targets + 2 * i;
    request.target_length = 2;
    request.authority = (const uint8_t *)"origin.test";
    request.authority_length = 11;
    int r = httpasm_upstream_post(server, to, &request, NULL, 0, answers, &requests[i]);
    if (r != 0)
        failed("a post was refused: %d", r);
}

/* post: the same, and done() hears of its end. Whoever is stepped may be made to call this. */
static void post(httpasm_upstream *to, int i) { post_for(to, i, done); }

static void done(void *context, httpasm_exchange *exchange, const httpasm_client_response *response, int error)
{
    struct request *r = context;
    int i = (int)(r - requests), connection = atomic_load(&over[i]);
    (void)exchange;
    if (error != 0 || response->head.status != 200) {
        r->error = error;
        r->status = error == 0 ? response->head.status : 0;
        r->left = 0;
    }
    r->thread = pthread_self();
    r->tid = (pid_t)syscall(SYS_gettid);
    if (connection != 0)                        /* (0: it went nowhere) */
        connections[connection - 1].thread = r->thread;
    if (r->left > 0) {
        r->left--;
        post(upstream, i);
        return;
    }
    sem_post(&ended);
}

/* prepare: numbers 0 to n - 1 are about to be posted, once each, or once and left times more. */
static void prepare(int n, long left)
{
    for (int i = 0; i < n; i++) {
        requests[i] = (struct request){ .left = left };
        atomic_store(&over[i], 0);
    }
}

/* finish: waits until those are over, and were answered. */
static void finish(int n)
{
    for (int i = 0; i < n; i++)
        while (sem_wait(&ended) != 0)
            ;
    for (int i = 0; i < n; i++)
        if (requests[i].error != 0 || requests[i].status != 0)
            failed("request %d of %d: error %d, status %d", i, n, requests[i].error, requests[i].status);
}

/* make_upstream: one member on 127.0.0.1. Its idle connections stay for as long as this program runs. */
static httpasm_upstream *make_upstream(uint16_t to, uint32_t flags)
{
    httpasm_upstream_member member;
    memset(&member, 0, sizeof member);
    member.address.family = AF_INET;
    member.address.port = to;
    member.address.address[0] = 127;
    member.address.address[3] = 1;
    httpasm_upstream_options options;
    memset(&options, 0, sizeof options);
    options.members = &member;
    options.member_count = 1;
    options.response_timeout_ms = ANSWER_WITHIN;
    options.keepalive_ms = 1000 * ALARM;
    options.flags = flags;
    int error = 0;
    httpasm_upstream *it = httpasm_upstream_create(&options, &error);
    if (it == NULL)
        unready("httpasm_upstream_create", error);
    return it;
}

/* skip_turn: one turn goes by, for a request to where nothing listens. Returns the thread of the worker whose turn it was. */
static pthread_t skip_turn(void)
{
    prepare(1, 0);
    post(nowhere, 0);
    posts++;
    while (sem_wait(&ended) != 0)
        ;
    if (requests[0].error == 0)
        unready("something answers where nothing should listen", requests[0].status);
    return requests[0].thread;
}

/* turn_to: the next post's turn is worker w's. */
static void turn_to(long w)
{
    while (posts % WORKERS != w)
        skip_turn();
}

/* state_of_the_stepped: what worker 0 does now, as the kernel says it: 'S', it sleeps. */
static char state_of_the_stepped(void)
{
    char line[256];
    FILE *state = fopen(state_of_stepped, "r");                 /* "TID (name) S ..." */
    const char *end = state != NULL && fgets(line, sizeof line, state) != NULL ? strrchr(line, ')') : NULL;
    if (state != NULL)
        fclose(state);
    if (end == NULL)
        unready(state_of_stepped, 0);
    return end[2];
}

/* idle_at: how many connections worker w has; between orders all of them idle. */
static int idle_at(int w)
{
    int n = 0;
    for (int i = 0; i < CONNECTIONS; i++)
        n += connections[i].socket >= 0 && pthread_equal(connections[i].thread, thread_of[w]);
    return n;
}
static int idle_in_all(void)
{
    int n = 0;
    for (int w = 0; w < WORKERS; w++)
        n += idle_at(w);
    return n;
}

/* settled: once all is quiet each count is what idles there, and there were so many connections in all. */
static void settled(long expected)
{
    for (int moments = 0;;) {
        const volatile uint8_t *c = counts();
        int right = c != NULL, idle[WORKERS];
        for (int w = 0; w < WORKERS; w++) {
            idle[w] = idle_at(w);
            right = right && c[w] == idle[w];
        }
        if (right)
            break;
        if (!patient(&moments)) {
            if (c == NULL)
                failed("there are no counts, or two workers' own");
            failed("the counts are %d %d %d %d, and %d %d %d %d connections idle there", c[0], c[1], c[2], c[3], idle[0], idle[1], idle[2], idle[3]);
        }
    }
    if (accepted != expected)
        failed("%+ld connections more or fewer than there had to be", accepted - expected);
}

/* close_one: the origin closes an idle connection of worker w's, and then the client does. */
static void close_one(int w)
{
    long before = gone;
    int i = 0;
    while (i < CONNECTIONS && (connections[i].socket < 0 || !pthread_equal(connections[i].thread, thread_of[w])))
        i++;
    if (i == CONNECTIONS)
        failed("no connection idles at worker %d", w);
    shut(&connections[i]);
    for (int moments = 0; gone == before;)
        if (!patient(&moments))
            failed("the client never closed a connection that the origin had closed (its worker: %ld instructions, state %c)", (long)steps.at, state_of_the_stepped());
}

/* arrange: so many connections idle at each worker. One more at a worker: as many requests at once as idle in all, and one that finds none, in that worker's turn. */
static void arrange(const int *idle)
{
    for (int tries = 0; tries < 100; tries++) {
        int w = 0, n = idle_in_all();
        while (w < WORKERS && idle_at(w) == idle[w])
            w++;
        if (w == WORKERS)
            return;
        if (idle_at(w) > idle[w]) {
            close_one(w);
            settled(accepted);
            continue;
        }
        turn_to((w + (long)WORKERS * REQUESTS - n) % WORKERS);
        long before = accepted;
        prepare(n + 1, 0);
        atomic_store(&gate, n + 1);
        for (int i = 0; i <= n; i++) {
            post(upstream, i);
            posts++;
        }
        finish(n + 1);
        settled(before + 1);
    }
    failed("connections do not come to idle where they were dialed");
}

/* ---- One that stands. */

/* on_trap: SIGTRAP, after an instruction of the stepped thread's: the next one is at RIP; or at the int3, where a post begins to be stepped. */
static void on_trap(int signal, siginfo_t *info, void *context)
{
    (void)signal;
    (void)info;
    greg_t *registers = ((ucontext_t *)context)->uc_mcontext.gregs;
    uint8_t *at = (uint8_t *)registers[REG_RIP];
    if (at - 1 == steps.begins && *(volatile uint8_t *)steps.begins == INT3) {
        *(volatile uint8_t *)steps.begins = steps.was;          /* (the instruction as it is; returning from here, the CPU reads it anew) */
        at = steps.begins;
        registers[REG_RIP]--;
        registers[REG_EFL] |= TRAP_FLAG;
    }
    if (at < text_begins || at >= text_ends)
        return;
    long now = atomic_load(&steps.at);
    if (steps.trace != NULL) {
        if (now < TRACE_MOST)
            steps.trace[now] = at;
    } else {
        int stood = atomic_load(&steps.stood);
        if (stood < STANDS && now == atomic_load(&steps.stand[stood])) {
            int saved = errno;
            steps.where[stood] = at;
            atomic_store(&steps.stood, ++stood);
            steps.meanwhile();
            atomic_store(&steps.gone_on, stood);
            errno = saved;
            if (stood == STANDS || atomic_load(&steps.stand[stood]) == NEVER)
                registers[REG_EFL] &= ~(greg_t)TRAP_FLAG;       /* the rest at its own speed */
        }
    }
    atomic_store(&steps.at, now + 1);
}

/* step_on, step_off: this thread is stepped from here on, or no more. (Past the red zone, which a function without calls may use.) */
static inline __attribute__((always_inline)) void step_on(void)
{
    __asm__ volatile("leaq -128(%%rsp), %%rsp\n\tpushfq\n\torq $0x100, (%%rsp)\n\tpopfq\n\tleaq 128(%%rsp), %%rsp" ::: "cc", "memory");
}
static inline __attribute__((always_inline)) void step_off(void)
{
    __asm__ volatile("leaq -128(%%rsp), %%rsp\n\tpushfq\n\tandq $~0x100, (%%rsp)\n\tpopfq\n\tleaq 128(%%rsp), %%rsp" ::: "cc", "memory");
}

/* on_step_on, on_step_off: SIGUSR1 and SIGUSR2: the same for the worker they are sent to. */
static void on_step_on(int signal, siginfo_t *info, void *context)
{
    (void)signal;
    (void)info;
    ((ucontext_t *)context)->uc_mcontext.gregs[REG_EFL] |= TRAP_FLAG;
}
static void on_step_off(int signal, siginfo_t *info, void *context)
{
    (void)signal;
    (void)info;
    ((ucontext_t *)context)->uc_mcontext.gregs[REG_EFL] &= ~(greg_t)TRAP_FLAG;
}

/* stand_before: whoever is stepped next stands before these two instructions of its, and meanwhile is called there. */
static void stand_before(long first, long second, void (*meanwhile)(void))
{
    atomic_store(&steps.at, 0);
    atomic_store(&steps.stood, 0);
    atomic_store(&steps.gone_on, 0);
    atomic_store(&steps.stand[0], first);
    atomic_store(&steps.stand[1], second);
    steps.meanwhile = meanwhile;
}

/* still: waits until the stepped worker waits for events: the kernel says that it sleeps, and its count is the same before and after. (That it stands still for a while says nothing on a machine that
 * is busy. Nor is it at rest while it stands: what is done there may wait for something, too.) Returns the count. */
static long still(void)
{
    static const struct timespec moment = { 0, 20000 };
    for (;; nanosleep(&moment, NULL)) {
        long at = atomic_load(&steps.at);
        if (state_of_the_stepped() == 'S' && atomic_load(&steps.at) == at && atomic_load(&steps.gone_on) == atomic_load(&steps.stood))
            return at;
    }
}

/* stood_in_the_end: whether the stepped worker came to its stand, or its last one, now that it has done what it had to do; if not, it is stepped no longer. What the others do there is done when this
 * returns: the rest is this thread's to do then. (Until 2026-12-25 it returned as the worker came to its stand, and the post that was being made there was made once more here, now and then, on a machine
 * that was busy: a request more, and a connection for it, that no rule of the library's had asked for.) */
static int stood_in_the_end(int last)
{
    if (steps.stood <= last && still() <= steps.stand[last]) {  /* (the same: it would stand before the first thing it does next) */
        atomic_store(&steps.stand[last], NEVER);
        if (steps.stood <= last)
            pthread_kill(thread_of[0], SIGUSR2);
    }
    while (atomic_load(&steps.gone_on) < atomic_load(&steps.stood))
        sched_yield();
    return steps.stood > last;
}

/* ---- Posts at once. */

struct together {
    const char *name;
    int idle[WORKERS];          /* what idles when the first one is posted */
    int posts;                  /* requests, all under way before one is answered */
    int turn;                   /* the first one's */
    int arrive;                 /* each other one is with the origin before the first goes on */
};
static const struct together at_once[] = {
    { "three posts for one connection each of three workers", { 1, 0, 1, 1 }, 3, 1, 0 },
    { "three posts for one connection each of three workers, the others sent first", { 1, 0, 1, 1 }, 3, 1, 1 },
    { "three posts for three connections of one worker", { 0, 3, 0, 0 }, 3, 2, 0 },
    { "three posts for three connections of one worker, the others sent first", { 0, 3, 0, 0 }, 3, 2, 1 },
    { "three posts for two connections", { 0, 1, 1, 0 }, 3, 1, 1 },
    { "two posts for one connection", { 0, 0, 1, 0 }, 2, 1, 0 },
    { "two posts for one connection, the other sent first", { 0, 0, 1, 0 }, 2, 2, 1 },
};
static const struct together *playing;
static int next;                /* the number of the next request that is posted meanwhile */

/* another_post: what others do while the first post stands: one more, and, where the scenario says so, its request on its way until the origin has it. */
static void another_post(void)
{
    int i = next++;
    if (i >= playing->posts)
        return;
    post(upstream, i);
    while (playing->arrive && atomic_load(&over[i]) == 0)
        sched_yield();
}

/* posts_order: the first one stands before its instructions first and second. Returns how many times it stood: its call may have been over before. */
static int posts_order(long first, long second)
{
    int idle = 0;
    snprintf(running, sizeof running, "%s, the first standing before its instructions %ld and %ld", playing->name, first, second == NEVER ? -1 : second);
    arrange(playing->idle);
    turn_to(playing->turn);
    for (int w = 0; w < WORKERS; w++)
        idle += playing->idle[w];
    long before = accepted;
    prepare(playing->posts, 0);
    atomic_store(&gate, playing->posts);
    next = 1;
    stand_before(first, second, another_post);
    if (steps.begins != NULL) {
        unsigned a, b, c, d;
        *(volatile uint8_t *)steps.begins = INT3;
        __cpuid(0, a, b, c, d);                                 /* (none of it was read before that) */
    } else {
        step_on();
    }
    post(upstream, 0);
    step_off();
    int stood = steps.stood;
    while (next < playing->posts)
        another_post();
    posts += playing->posts;
    finish(playing->posts);
    settled(before + (playing->posts > idle ? playing->posts - idle : 0));
    return stood;
}

/* find_turn: where a post takes its turn: the first lock xadd on its way. */
static void find_turn(void)
{
    static uint8_t *trace[TRACE_MOST];
    static const uint8_t lock_xadd[3] = { 0xF0, 0x0F, 0xC1 };
    playing = &at_once[0];
    steps.trace = trace;
    posts_order(NEVER, NEVER);
    steps.trace = NULL;
    long i = 0;
    while (i < steps.at && i < TRACE_MOST && memcmp(trace[i], lock_xadd, sizeof lock_xadd) != 0)
        i++;
    if (i == steps.at || i == TRACE_MOST)
        unready("a post takes its turn by an instruction that this program does not know", steps.at);
    uint8_t *pages = (uint8_t *)((uintptr_t)trace[i] & ~(uintptr_t)(PAGE - 1));
    if (mprotect(pages, 2 * PAGE, PROT_READ | PROT_WRITE | PROT_EXEC) != 0)
        unready("the library's code cannot be made writable", 0);
    steps.was = trace[i][0];
    steps.begins = trace[i];
    printf("claims: a post has %ld instructions, and takes its turn by the %ld-th\n", (long)steps.at, i + 1);
}

/* posts_at_once: all orders of playing, but of the second stands every stride-th. (Two posts have no second one.) */
static void posts_at_once(long stride)
{
    long orders = 0, first = 0;
    int64_t begun = milliseconds();
    for (int stood = 1; stood != 0; first++) {
        stood = STANDS;
        for (long second = first + 1 + first % stride; stood == STANDS && playing->posts > STANDS; second += stride, orders++)
            stood = posts_order(first, second);
        if (playing->posts == STANDS) {
            stood = posts_order(first, NEVER);
            orders++;
        }
    }
    if (first < 50)
        unready("a post's instructions from its turn on", first);
    printf("claims: %s: %ld orders of the first one's %ld instructions with the others, in %ld ms\n", playing->name, orders, first - 1, (long)(milliseconds() - begun));
}

/* ---- A close, and the first two workers. */

struct closing {
    const char *name;
    int idle[WORKERS];          /* what idles before; one of worker 0's closes */
    int turn;                   /* the first post's */
    int apart;                  /* it is made as the worker hears of the close, and the second one where it stands; else both are made there */
    int dials;                  /* how many of the two find nothing, whatever the order */
};
static const struct closing closing_ways[] = {
    { "one of three connections closes, two posts together", { 3, 0, 0, 0 }, 1, 0, 0 },
    { "the only connection closes, two posts together", { 1, 0, 0, 0 }, 1, 0, 2 },
    { "one connection of two workers' closes, a post for it, and another", { 1, 1, 0, 0 }, 2, 1, 1 },
};

/* rest_of_two, one_of_two: what others do while a worker stands that closes a connection. */
static void rest_of_two(void)
{
    while (next < 2)
        post(upstream, next++);
}
static void one_of_two(void)
{
    if (next < 2)
        post(upstream, next++);
}

/* close_order: the worker stands before the instruction-th of what it does about its connection's close. Returns whether it stood. */
static int close_order(const struct closing *way, long instruction)
{
    snprintf(running, sizeof running, "%s, before the worker's instruction %ld", way->name, instruction);
    arrange(way->idle);
    turn_to(way->turn);
    long before = accepted;
    prepare(2, 0);
    atomic_store(&gate, 2);
    next = 0;
    stand_before(NEVER, NEVER, way->apart ? one_of_two : rest_of_two);
    pthread_kill(thread_of[0], SIGUSR1);
    while (steps.at == 0)                                       /* (the signal woke it) */
        sched_yield();
    long begins = still();                                      /* it waits for events again: its count goes on with this one */
    if (way->apart)
        atomic_store(&steps.stand[1], begins + 1 + instruction);
    atomic_store(&steps.stand[0], way->apart ? begins : begins + instruction);
    close_one(0);
    int stood = stood_in_the_end(way->apart);
    rest_of_two();
    posts += 2;
    finish(2);
    settled(before + way->dials);
    return stood;
}

/* closes: that worker before each of its instructions, from its wait for events to its next one, or before so many of them. Returns how many there were. */
static long closes(const struct closing *way, long most)
{
    int64_t begun = milliseconds();
    long orders = 0;
    while (orders < most && close_order(way, orders))
        orders++;
    if (orders < 50)
        unready("a worker's instructions for a close", orders);
    printf("claims: %s: %ld orders of its worker's instructions, in %ld ms\n", way->name, orders, (long)(milliseconds() - begun));
    return orders;
}

static int made;                /* the counts were there before the other worker's first request was posted */

/* another_workers_first: what others do while the first worker stands: worker 1's first request, until the origin has it: its worker made the counts before it sent it, or found them. */
static void another_workers_first(void)
{
    made = counts() != NULL;
    post(upstream, 1);
    next = 2;
    while (atomic_load(&over[1]) == 0)
        sched_yield();
}

/* renew: another upstream for the one there is, whose connections and counts must be gone with it: each worker lets go of its own at the end of its next turn. */
static void renew(void)
{
    if (upstream != NULL) {
        httpasm_upstream_destroy(upstream);
        for (int w = 0; w < WORKERS; w++)
            skip_turn();
        int moments = 0;
        for (int i = 0; i < CONNECTIONS; i++)
            while (connections[i].socket >= 0)
                if (!patient(&moments))
                    failed("a connection outlived its upstream");
        for (int i = 0; i < BLOCKS; i++)
            while (atomic_load(&blocks[i]) != NULL)
                if (!patient(&moments))
                    failed("the counts outlived their upstream");
    }
    upstream = make_upstream(port, 0);
}

/* first_order: an upstream's first two requests, to two workers; worker 0 stands before the instruction-th of what it does about its own. Returns whether it stood. */
static int first_order(long instruction)
{
    snprintf(running, sizeof running, "an upstream's first two requests, the second one sent before the first worker's instruction %ld", instruction);
    renew();
    turn_to(0);
    long before = accepted;
    prepare(2, 0);
    atomic_store(&gate, 2);
    next = 1;
    stand_before(NEVER, NEVER, another_workers_first);
    pthread_kill(thread_of[0], SIGUSR1);
    while (steps.at == 0)
        sched_yield();
    atomic_store(&steps.stand[0], still() + instruction);
    post(upstream, 0);
    while (steps.stood == 0 && atomic_load(&over[0]) == 0)
        sched_yield();
    int stood = stood_in_the_end(0);                            /* (its request went out: what it does until the answer is the last that is looked at) */
    if (stood == 0)
        post(upstream, 1);
    posts += 2;
    finish(2);
    settled(before + 2);
    return stood;
}

/* together: a request that went nowhere is over, one on each worker: here they wait for each other, and then each posts one to the new upstream, whose turns are one for each worker again. So all of
 * them are awake as their first request comes, and make its counts within a moment. */
static atomic_int met;
static void together(void *context, httpasm_exchange *exchange, const httpasm_client_response *response, int error)
{
    (void)exchange;
    (void)response;
    (void)error;
    atomic_fetch_add(&met, 1);
    while (atomic_load(&met) < WORKERS)
        sched_yield();
    post(upstream, (int)((struct request *)context - requests));
}

/* firsts: the first worker before each of its instructions until it has made the counts; and then all of them at their own speed, many times. */
static void firsts(void)
{
    int64_t begun = milliseconds();
    long orders = 0;
    while (first_order(orders) && !made)
        orders++;
    if (orders < 50 || !made)
        unready("a worker's instructions until the counts are made", orders);
    printf("claims: an upstream's first two requests: %ld orders of the first worker's instructions with the second's, in %ld ms\n", orders, (long)(milliseconds() - begun));
    begun = milliseconds();
    for (long i = 0; i < FIRSTS; i++) {
        snprintf(running, sizeof running, "an upstream's first requests at the same time, the %ld-th", i);
        renew();
        turn_to(0);
        long before = accepted;
        prepare(WORKERS, 0);
        atomic_store(&gate, WORKERS);
        atomic_store(&met, 0);
        for (int w = 0; w < WORKERS; w++)
            post_for(nowhere, w, together);
        posts += 2 * WORKERS;
        finish(WORKERS);
        settled(before + WORKERS);
    }
    printf("claims: an upstream's first requests, one of each worker's, at the same time: %d times in %ld ms\n", FIRSTS, (long)(milliseconds() - begun));
}

/* ---- The storms. */

/* storm: so many chains of requests, all under way together, over at least so many connections, which idle at the beginning; the origin closes one behind every so many-th answer (0: behind none). */
static void storm(int chains, long each, int spread, int answers)
{
    snprintf(running, sizeof running, "a storm of %d chains over %d connections%s", chains, spread, answers != 0 ? ", which the origin closes now and then" : "");
    stand_before(NEVER, NEVER, NULL);
    renew();
    const int a_piece[WORKERS] = { spread / WORKERS, spread / WORKERS, spread / WORKERS, spread / WORKERS };
    arrange(a_piece);
    long before = accepted;
    int64_t begun = milliseconds();
    prepare(chains, each - 1);
    atomic_store(&gate, 1);
    atomic_store(&closing, answers);
    for (int i = 0; i < chains; i++)
        post(upstream, i);
    for (int i = 0; i < chains; i++)
        while (sem_wait(&ended) != 0)
            ;
    atomic_store(&closing, 0);
    for (int i = 0; i < chains; i++)
        if (requests[i].error != 0 || requests[i].status != 0)
            failed("a request of chain %d: error %d, status %d", i, requests[i].error, requests[i].status);
    posts += chains * each;
    long took = (long)(milliseconds() - begun);
    struct timespec moment = { 0, 50000000 };
    nanosleep(&moment, NULL);                                   /* (what the origin closed is closed on both sides) */
    settled(answers == 0 ? before : accepted);
    if (idle_in_all() > spread)
        failed("%d connections are left, for %d requests at a time", idle_in_all(), chains);
    printf("claims: %s: %ld requests in %ld ms, and %ld more connections\n", running, chains * each, took, accepted - before);
}

/* ---- The control. */

extern uint8_t __start_control_text[], __stop_control_text[];
static volatile int left, taken;

/* take: one, where there is one: a look, and a write that asks nobody whether it is still so. */
__attribute__((section("control_text"), noinline)) static int take(void)
{
    int n = left;
    if (n == 0)
        return 0;
    left = n - 1;
    return 1;
}
static void take_too(void) { taken += take(); }

/* control: whether some order gives the one there is to both. */
static int control(void)
{
    text_begins = __start_control_text;
    text_ends = __stop_control_text;
    int stood = 1, twice = 0;
    for (long i = 0; stood; i++) {
        left = 1;
        taken = 0;
        stand_before(i, NEVER, take_too);
        step_on();
        int one = take();
        step_off();
        stood = steps.stood;
        twice += one + taken == 2;
    }
    return twice > 0;
}

/* ---- The program. */

/* find_library: dl_iterate_phdr's: where the library's instructions lie. */
static int find_library(struct dl_phdr_info *info, size_t size, void *unused)
{
    (void)size;
    (void)unused;
    if (strstr(info->dlpi_name, "libhttpasm.so") == NULL)
        return 0;
    library = (uint8_t *)info->dlpi_addr;
    for (int i = 0; i < info->dlpi_phnum; i++)
        if (info->dlpi_phdr[i].p_type == PT_LOAD && (info->dlpi_phdr[i].p_flags & PF_X) != 0) {
            text_begins = library + info->dlpi_phdr[i].p_vaddr;
            text_ends = text_begins + info->dlpi_phdr[i].p_memsz;
        }
    return 1;
}

static void on_alarm(int signal)
{
    (void)signal;
    failed("no end after %d s", ALARM);
}

/* listen_on: a socket that listens on a port of its own, in *where; or one that is bound and does not listen: nobody else gets that port, and a connect to it is refused. */
static int listen_on(uint16_t *where, int listens)
{
    struct sockaddr_in at = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    socklen_t length = sizeof at;
    int s = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (bind(s, (struct sockaddr *)&at, sizeof at) != 0 || (listens && listen(s, 128) != 0) || getsockname(s, (struct sockaddr *)&at, &length) != 0)
        unready("a socket", s);
    *where = ntohs(at.sin_port);
    return s;
}

int main(int argc, char **argv)
{
    int uring = argc > 1 && strcmp(argv[1], "uring") == 0;
    long stride = argc > 2 ? atol(argv[2]) : 3, each = argc > 3 ? atol(argv[3]) : 10000;
    struct sigaction action = { .sa_sigaction = on_trap, .sa_flags = SA_SIGINFO };
    sigaddset(&action.sa_mask, SIGUSR1);                        /* (one of these inside a trap's handler would find the handler's flags, not the thread's) */
    sigaddset(&action.sa_mask, SIGUSR2);
    sigaction(SIGTRAP, &action, NULL);
    action.sa_sigaction = on_step_on;
    sigaction(SIGUSR1, &action, NULL);
    action.sa_sigaction = on_step_off;
    sigaction(SIGUSR2, &action, NULL);
    signal(SIGALRM, on_alarm);
    alarm(ALARM);
    setvbuf(stdout, NULL, _IOLBF, 0);           /* (a line is there when it is said, into a file too) */
    if (stride < 1 || each < 1)
        unready("the stride, or a chain's requests", stride);
    if (!control()) {
        fprintf(stderr, "claims: no order took the control's one twice: this check sees nothing\n");
        return 1;
    }
    if (dl_iterate_phdr(find_library, NULL) == 0 || text_begins == NULL)
        unready("libhttpasm.so is not there", 0);

    uint16_t silent;
    pthread_t origin;
    listener = listen_on(&port, 1);
    listen_on(&silent, 0);
    for (int i = 0; i < CONNECTIONS; i++)
        connections[i].socket = -1;
    httpasm_server_options options;
    memset(&options, 0, sizeof options);
    options.flags = HTTPASM_SERVER_NO_LISTEN | (uring ? HTTPASM_SERVER_URING : 0);
    options.workers = WORKERS;
    int error = 0;
    server = httpasm_server_create(&options, &error);
    if (sem_init(&ended, 0, 0) != 0 || pthread_create(&origin, NULL, serve, NULL) != 0 || server == NULL || (error = httpasm_server_start(server)) != 0)
        unready("the server", error);
    if (httpasm_server_io(server) != (uring ? HTTPASM_SERVER_IO_URING : HTTPASM_SERVER_IO_EPOLL))
        unready("the server runs on another backend than it was told", httpasm_server_io(server));
    nowhere = make_upstream(silent, HTTPASM_UPSTREAM_FAIL_FAST);
    for (int w = 0; w < WORKERS; w++)
        thread_of[w] = skip_turn();
    turn_to(0);
    skip_turn();
    snprintf(state_of_stepped, sizeof state_of_stepped, "/proc/self/task/%d/stat", (int)requests[0].tid);
    for (int i = 0; i < BLOCKS; i++)
        atomic_store(&blocks[i], NULL);         /* (that one's counts: nobody looks at them) */

    renew();
    find_turn();
    for (size_t i = 0; i < sizeof at_once / sizeof at_once[0]; i++) {
        playing = &at_once[i];
        posts_at_once(stride);
    }
    /* (Of the third way so many as the first has: a whole close. What the worker does then is the first post's dial.) */
    long whole = closes(&closing_ways[0], NEVER);
    closes(&closing_ways[1], NEVER);
    closes(&closing_ways[2], whole);
    firsts();
    storm(REQUESTS, each, REQUESTS, 0);
    storm(REQUESTS / 2, each * 2, REQUESTS, 0);
    storm(REQUESTS, each, REQUESTS, CLOSES);
    printf("claims: %s: no request but had its answer, no connection that was not needed, and each count what idles there\n", uring ? "io_uring" : "epoll");
    httpasm_server_stop(server);
    httpasm_server_destroy(server);
    httpasm_upstream_destroy(upstream);
    httpasm_upstream_destroy(nowhere);
    return 0;
}
