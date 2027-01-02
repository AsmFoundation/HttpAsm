/*
 * takers.c - whoever takes from a ring as its server stops (httpasm_ring_take in src/HttpAsm/server.asm), in every order that the taker's instructions allow.
 *
 * A worker publishes requests into its ring, and once the worker is gone the stop closes the ring. Its taker is told -ECANCELED when the ring is closed and empty, and ends. So it looks at two things,
 * and nothing keeps the other threads from doing both between its looks: a taker that finds the ring empty first and closed then has missed what came in between. It was so until 2027-01-02: that
 * request was never answered, and its connection's memory never freed. No run of ours had met it, for the moment is one instruction long.
 *
 * Here one is made to meet it. A taker stands before an instruction of its, sixteen requests are published and the server stops, all of it, and the taker goes on: it has to get the sixteen, and then
 * -ECANCELED. Once for each instruction that it comes to before it sleeps, without a deadline and with one. And once more with a server that stops without a request: then it has to be told so at once, and
 * not to sleep through it.
 *
 * Each order has a server of its own, and a hundred run at once: a stop waits five seconds (HA_STOP_GRACE_MS) for requests that nobody answers, and while the taker stands nobody does.
 * When are all sixteen in the ring? It has sixteen slots, so the worker refuses the next request itself (503): the first refusal says that the ring is full.
 * How the taker is made to stand: its thread runs with the trap flag, SIGTRAP after every instruction, whose handler counts those of the library (as claims.c does it).
 *
 * Usage: takers
 * Exit status: 0; 1 when an order failed (printed: which, and where the taker stood); 2 on a setup error.
 * Build: tests/native/build.sh.
 */
#define _GNU_SOURCE             /* REG_RIP, gettid */
#include <arpa/inet.h>
#include <errno.h>
#include <link.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <time.h>
#include <ucontext.h>
#include <unistd.h>

#include "httpasm.h"

enum {
    SLOTS = 16,                 /* the smallest ring */
    CLIENTS = SLOTS + 1,
    AT_ONCE = 100,              /* orders that run together */
    LEAST = 25,                 /* a taker has more instructions than that before it sleeps: fewer, and this program does not see what it is made to see */
    DEADLINE = 60000,           /* ms, for the takes with one: none ends by it */
    TRAP_FLAG = 0x100,
    ALARM = 120,                /* s, for the whole program */
};

static uint8_t *library, *text_begins, *text_ends;      /* where the library was loaded, and its instructions */

/* One order: a server, its taker, and the instruction that the taker stands before. */
struct order {
    long stand;                 /* which: 0 is httpasm_ring_take's first */
    int timeout;                /* the take's timeout_ms */
    int requests;               /* how many come while it stands: SLOTS, or none */
    httpasm_server *server;
    atomic_long at;             /* instructions so far */
    atomic_int standing;        /* the taker stands, */
    atomic_int go_on;           /* until this */
    atomic_int thread;          /* the taker's ID, once it runs */
    uint8_t *where;             /* where it stood */
    int slept;                  /* it slept before it came there: no such order */
    int first, last;            /* what the first take said, and the one behind it */
    int refused;                /* answers that the library did not take */
    const char *trouble;        /* what could not be set up; NULL: nothing */
};
static __thread struct order *stepped;  /* the one whose taker this thread is */

static const struct timespec moment = { 0, 100000 };

/* on_trap: SIGTRAP, after an instruction of a taker's: the next one is at RIP. */
static void on_trap(int signal, siginfo_t *info, void *context)
{
    (void)signal;
    (void)info;
    greg_t *registers = ((ucontext_t *)context)->uc_mcontext.gregs;
    uint8_t *at = (uint8_t *)registers[REG_RIP];
    struct order *o = stepped;
    if (o == NULL || at < text_begins || at >= text_ends)
        return;
    if (atomic_fetch_add(&o->at, 1) != o->stand)
        return;
    int saved = errno;
    o->where = at;
    atomic_store(&o->standing, 1);
    while (!atomic_load(&o->go_on))
        nanosleep(&moment, NULL);
    errno = saved;
    registers[REG_EFL] &= ~(greg_t)TRAP_FLAG;           /* the rest at its own speed */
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

/* take: the taker's thread: a take that stands on its way, the answers to what it got, and a take more, as any taker makes one until it hears that the server has stopped. */
static void *take(void *of)
{
    struct order *o = of;
    httpasm_ring_entry taken[2 * SLOTS];
    stepped = o;
    atomic_store(&o->thread, (int)syscall(SYS_gettid));
    step_on();
    o->first = httpasm_ring_take(o->server, 0, taken, 2 * SLOTS, o->timeout);
    step_off();
    for (int i = 0; i < o->first; i++)
        if (taken[i].exchange == NULL || httpasm_exchange_respond(taken[i].exchange, 200, NULL, 0, NULL, 0) != 0)
            o->refused++;
    o->last = httpasm_ring_take(o->server, 0, taken, 2 * SLOTS, o->timeout);
    return NULL;
}

/* sleeps: whether an order's taker waits in the kernel, where no step moves it: its thread's state says so, and its count is the same before and after that. */
static int sleeps(struct order *o)
{
    char path[64], line[256];
    long at = atomic_load(&o->at);
    int thread = atomic_load(&o->thread);
    if (thread == 0 || at == 0)
        return 0;               /* it has not begun */
    snprintf(path, sizeof path, "/proc/self/task/%d/stat", thread);
    FILE *stat = fopen(path, "r");
    size_t length = stat == NULL ? 0 : fread(line, 1, sizeof line - 1, stat);
    if (stat != NULL)
        fclose(stat);
    line[length] = '\0';
    const char *state = strrchr(line, ')');
    return state != NULL && state[1] == ' ' && state[2] == 'S' && atomic_load(&o->at) == at && !atomic_load(&o->standing);
}

/* fill: sixteen requests into the order's ring, each over a connection of its own, and one that the worker refuses: then they are there. Returns 0, or -1. */
static int fill(struct order *o, int *sockets)
{
    struct sockaddr_in to = { .sin_family = AF_INET, .sin_port = htons(httpasm_server_port(o->server)), .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    static const char request[] = "GET / HTTP/1.1\r\nHost: t\r\n\r\n";
    struct pollfd polls[CLIENTS];
    for (int i = 0; i < CLIENTS; i++) {
        sockets[i] = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (sockets[i] < 0 || connect(sockets[i], (struct sockaddr *)&to, sizeof to) != 0 || send(sockets[i], request, sizeof request - 1, MSG_NOSIGNAL) != (ssize_t)sizeof request - 1)
            return -1;
        polls[i] = (struct pollfd){ .fd = sockets[i], .events = POLLIN };
    }
    if (poll(polls, CLIENTS, 20000) <= 0)
        return -1;
    for (int i = 0; i < CLIENTS; i++) {
        char answer[16] = "";
        if (polls[i].revents != 0 && recv(sockets[i], answer, 12, MSG_WAITALL) == 12 && memcmp(answer, "HTTP/1.1 503", 12) == 0)
            return 0;
    }
    return -1;
}

/* play: one order, from its server's start to its end. */
static void *play(void *of)
{
    struct order *o = of;
    int sockets[CLIENTS];
    memset(sockets, -1, sizeof sockets);
    httpasm_server_options options = { .ring_slots = SLOTS, .workers = 1, .address4 = htonl(INADDR_LOOPBACK) };
    int error = 0;
    pthread_t taker;
    o->server = httpasm_server_create(&options, &error);
    if (o->server == NULL || httpasm_server_start(o->server) != 0 || pthread_create(&taker, NULL, take, o) != 0) {
        o->trouble = "no server, or no thread for its taker";
        return NULL;
    }
    while (!atomic_load(&o->standing) && !(o->slept = sleeps(o)))
        nanosleep(&moment, NULL);
    if (!o->slept && o->requests != 0 && fill(o, sockets) != 0)
        o->trouble = "the ring did not fill";
    httpasm_server_stop(o->server);
    atomic_store(&o->go_on, 1);
    pthread_join(taker, NULL);
    httpasm_server_destroy(o->server);
    for (int i = 0; i < CLIENTS; i++)
        if (sockets[i] >= 0)
            close(sockets[i]);
    return NULL;
}

/* judge: what came of an order. Returns 1 where it went wrong, which is printed. */
static int judge(const struct order *o)
{
    const char *kind = o->timeout < 0 ? "without a deadline" : "with a deadline";
    if (o->trouble != NULL) {
        printf("takers: %s, %d requests, before instruction %ld: %s\n", kind, o->requests, o->stand, o->trouble);
        return 1;
    }
    int first = o->slept || o->requests == 0 ? -ECANCELED : o->requests;    /* (one that sleeps is woken by the stop, of an empty ring) */
    if (o->first == first && o->last == -ECANCELED && o->refused == 0)
        return 0;
    printf("takers: %s, %d requests, %s %ld (libhttpasm.so+0x%lx): the take said %d, not %d, and the one behind it %d, not %d; %d answers were refused\n", kind, o->requests, o->slept ? "asleep before instruction" : "standing before instruction",
        o->stand, o->where == NULL ? 0L : (long)(o->where - library), o->first, first, o->last, -ECANCELED, o->refused);
    return 1;
}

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

int main(void)
{
    static const struct { int timeout, requests; } kinds[] = { { -1, SLOTS }, { DEADLINE, SLOTS }, { -1, 0 }, { DEADLINE, 0 } };
    struct sigaction trap = { .sa_sigaction = on_trap, .sa_flags = SA_SIGINFO | SA_RESTART };
    struct rlimit files;
    setvbuf(stdout, NULL, _IOLBF, 0);
    if (dl_iterate_phdr(find_library, NULL) == 0 || text_begins == NULL || sigaction(SIGTRAP, &trap, NULL) != 0 || getrlimit(RLIMIT_NOFILE, &files) != 0) {
        fprintf(stderr, "takers: no library to step through\n");
        return 2;
    }
    if (files.rlim_cur < 8192) {                        /* (each order has some forty) */
        files.rlim_cur = files.rlim_max < 8192 ? files.rlim_max : 8192;
        setrlimit(RLIMIT_NOFILE, &files);
    }
    signal(SIGPIPE, SIG_IGN);
    alarm(ALARM);

    int wrong = 0;
    for (size_t k = 0; k < sizeof kinds / sizeof *kinds; k++) {
        long stood = 0;
        for (long from = 0;; from += AT_ONCE) {         /* until a taker sleeps before it comes to the last of its lot */
            static struct order orders[AT_ONCE];
            pthread_t players[AT_ONCE];
            memset(orders, 0, sizeof orders);
            for (int i = 0; i < AT_ONCE; i++) {
                orders[i].stand = from + i;
                orders[i].timeout = kinds[k].timeout;
                orders[i].requests = kinds[k].requests;
                if (pthread_create(&players[i], NULL, play, &orders[i]) != 0) {
                    fprintf(stderr, "takers: no thread\n");
                    return 2;
                }
            }
            int asleep = 0;
            for (int i = 0; i < AT_ONCE; i++) {
                pthread_join(players[i], NULL);
                wrong += judge(&orders[i]);
                asleep += orders[i].slept;
                stood += !orders[i].slept;
            }
            if (asleep != 0)
                break;
        }
        printf("takers: %s: a taker stood before each of its %ld instructions, and its server stopped meanwhile, %s\n", kinds[k].timeout < 0 ? "without a deadline" : "with a deadline", stood,
            kinds[k].requests != 0 ? "sixteen requests in its ring" : "without a request");
        if (stood < LEAST) {
            printf("takers: that is fewer than %d: where are the others?\n", LEAST);
            wrong++;
        }
    }
    printf(wrong == 0 ? "takers: each time it got them all, and heard of the stop behind them\n" : "takers: %d orders failed\n", wrong);
    return wrong == 0 ? 0 : 1;
}
