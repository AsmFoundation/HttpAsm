/*
 * buffers.c - a worker's buffers (src/HttpAsm/buffers.asm): a server's connection holds one only while something is in it, and what one connection has in its own no other ever touches.
 *
 * A server's connections read into memory of their worker's and write from it, lent to each of them. Two things can go wrong with that, and a test of one connection at a time sees neither:
 *   - a buffer is given back too early. Half a request, a request that its handler still reads, an answer that waits for its client: it lies in memory by then that the next connection writes into.
 *     With one connection alone the same buffer comes back to it, all but its first eight octets as they were;
 *   - a buffer is not given back, by its connection or by the worker that has no use for it any more: then a connection that is idle costs as much as one that is not, which was the reason to lend them.
 *
 * So the library's malloc and free are this program's own here, and count the blocks that have a buffer's size, as long as a thread of the library's asks for them. Each ends at a page that nobody may
 * touch, and is gone from the address space once it is freed, so whoever writes past its end or uses it later faults. Then, over HTTP/1.1 and HTTP/2, in the clear and over TLS (this program's client
 * is the library's TLS engine alone, so that a record can be cut anywhere), on two servers of one worker each:
 *   idle       connections that were served and say nothing hold none; a few buffers served them all; soon no buffer is alive at all, and the workers sleep without waking up for what is not there;
 *   holding    half heads, half contents, half frames, half records, requests that are answered later and answers that nobody reads: each holds exactly what it has to while hundreds of others are served
 *              through the same workers, and then goes on as if nobody had been there;
 *   gathered   what another thread answered while the worker was busy with something else leaves in one segment a connection, however many answers it is and whether or not others are still owed, and those
 *              of a client that has gone meanwhile hurt nobody (src/HttpAsm/server.asm, handle_completions);
 *   rung       a worker that sleeps is woken twice at the most for all the answers that come until it runs again (ha_notify_worker), not once for each;
 *   together   requests that come to a worker at once, each over a connection of its own: under epoll it takes them in portions, each of which is read, then served, and sent only then (src/HttpAsm/server.asm, serve_read).
 *              How many make one follows from how long handlers took lately, by a clock of this program's, how many there are, and how long the worker has been busy: this program goes through the same rule beside it, and
 *              each handler looks what was read before it and what was sent. With few buffers the requests are served a few at a time, and none is lost; nor is one that is read in the turn in which the server is told to
 *              stop; and where a client is gone before the worker comes to it, or what it sent does not open, none of the others is hurt;
 *   lent       a short answer to a request that was held, over HTTP/1.1 or HTTP/2, takes nothing from the allocator: the request has the room for it. No case of its own, but asked of each such
 *              answer in all of them;
 *   crossed    clients over HTTP/2 whose requests are relayed to a third server: an answer of that one's may come between the moment in which a client's next octets reached the buffer and the one in which
 *              they are counted (io_uring), when the connection looks as if nothing were in it;
 *   overtaken  the same, made to happen: crossed meets that moment by luck, on some machines never. Here the worker stands still, twice, until both are there;
 *   steady     large answers and large contents, one after another over a connection: the worker makes its buffers once, not once a request;
 *   kept       what a worker needs again within a second it keeps, and keeps nothing else;
 *   frames     HTTP/2's frames of the largest size that is allowed fit the first buffer, so no content of a stream asks for a larger one;
 *   refused    every buffer that a connection asks for refused in its turn: it is answered or ended, never left waiting, and the next one is served; and where others have all the buffers that the
 *              worker keeps, those as well that a connection by itself always finds there: it may only want to promise a push, or to say goodbye. What it only discards it needs none for;
 *   cut short  two clients' pipelined requests, handed over together, of which the first one's answer finds no memory: the connection ends there. The answers to the others, which come later, go nowhere and
 *              give it no more time than it has behind any last answer; and what its client has sent and goes on sending is thrown away, not left for the kernel to answer with a reset;
 *   mixed      some tens of connections at once, their octets cut at any place and sent in any order, some of them gone in the middle: each answer is its own request's, to the last octet;
 *   folded     HTTP/2 connections that are quiet, whose states are packed away (src/HttpAsm/fold.asm): their clients, which use HPACK's tables in both directions, find both as they left them, and every
 *              late frame, window and end is answered as before; those that wait for something keep their states;
 *   crowded    more connections over HTTP/2 than a worker keeps states for: it has no more blocks than it may, and each is served, also where several folded ones come back at once;
 *   handshakes HTTP/3's connections: what the handshake of one needs is a buffer of the worker's, and it has that until the handshake is over and no longer: also where its last datagram comes behind
 *              the first request's, where it never ends, where there is no memory for it, and where the server ends before; and a connection goes on for as long as it likes without it. No buffer keeps
 *              anything of the handshakes that had it;
 *   routes     the table in which a worker finds whose a datagram of HTTP/3's is (src/HttpAsm/quic_driver.asm, qd_table_room). A server to which 65,536 connections may come holds next to nothing before
 *              the first has; a crowd gets a table of its size, and behind it that goes back; everybody is found in every size of it. Where there is no memory for a larger one those who are there are
 *              served, whoever comes is told to go, and not left to wait, and once there is memory again the next one gets in;
 *   stopped    a server that ends while its connections hold buffers leaves none behind; clients that are reading an answer when its grace is over get it cut there, and over TLS nothing that is no
 *              record: what is left of the answer never leaves in the clear, and no close_notify says that it was whole.
 *
 * Contents are made of their request's number, so one that has another's octets in it, or is a few octets off, is found.
 *
 * Usage: buffers [both|epoll|uring [ROUNDS [SEED]]]
 *   both     the servers on epoll and on io_uring at the same time: what it does unless said. On each backend HTTP/3's connections have a process of their own beside the one with all the other cases
 *   ROUNDS   so many times the mixed connections, each time others: 12 unless said
 *   SEED     where they start: a failure prints its own
 * Exit status: 0; 1 when a rule was broken (printed: the case, the connection, what came); 2 on a setup error.
 * Build: tests/native/build.sh.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "httpasm.h"
#include "quic_peer.h"

enum {
    FIRST = 16384,              /* a buffer of the smallest size holds so many octets, and each larger size four times as many, */
    EXTRA = 4096,               /* and so many more each (driver.inc: HA_BUFFER_INITIAL; HA_BUFFER_EXTRA, the room for a head's fields) */
    CLASSES = 5,                /* so many sizes are kept by a worker, */
    LARGER = CLASSES,           /* and this stands for all that are larger than those, made for one content each */
    REST = 1000,                /* ms: a worker looks so often at what it keeps (HA_BUFFER_REST_MS) */
    PAGE = 4096,
    STATE = LARGER + 1,         /* An HTTP/2 connection in use has its streams and HPACK's tables in a block of 21 KiB, lent to it like a buffer: the only blocks of a size between the first two. */
    QUIC = STATE + 1,           /* And a QUIC connection's own memory, for as long as it lives: a sort of block by itself, the only one of more than A_CONNECTION octets that has an alignment. */
    A_CONNECTION = 100000,
    SORTS = QUIC + 1,
    A_SLOT = 40,                /* A worker's table of connection IDs: the only block that is asked for as so many times this (driver.inc: QSLOT_SIZE), */
    FEWEST = 64,                /* and it has so many of them at the least (QD_TABLE_FIRST). */
    HOT = 1024,                 /* Of the connections that have no stream so many keep theirs, at the most (HA_H2_HOT). */
    BLOCKS = 4096,              /* buffers and states alive at once, at the most */
    BIGGEST = 16 << 20,         /* the largest answer: more than a client that does not read finds room for in the two kernels' sockets */
    MAX_BODY = 4 << 20,         /* the servers' max_body */
    ASKS = 600,                 /* requests of one connection, at the most */
    HELD = 256,                 /* requests that are answered later, at once */
    SHORT = 400,                /* an answer with so much content has room in its request's memory, whatever fields the request has here */
    PATIENCE = 20,              /* s: nothing here takes so long, on a busy machine either */
    ALARM = 600,                /* s: a run that takes longer hangs */
};

/* ---- What failed. */

static const char *running = "the beginning";   /* the case, as it is printed when a rule is broken */
static const char *backend = "";                /* and what the servers run on */
static uint64_t seed = 1;                       /* and where the mixed connections of this round started */

/* broken: a rule was broken: the end, with a sentence. */
static _Noreturn void __attribute__((format(printf, 1, 2))) broken(const char *format, ...)
{
    va_list list;
    va_start(list, format);
    fprintf(stderr, "buffers: FAILED: %s (%s, seed %llu): ", running, backend, (unsigned long long)seed);
    vfprintf(stderr, format, list);
    fprintf(stderr, "\n");
    va_end(list);
    _exit(1);                                   /* (the servers' threads still run) */
}

/* unready: what this program needs is not there. */
static _Noreturn void unready(const char *what)
{
    fprintf(stderr, "buffers: %s (%s): %s (errno %d)\n", running, backend, what, errno);
    _exit(2);
}

/* late: SIGALRM's: somebody waits for ever. */
static void late(int signal)
{
    (void)signal;
    static const char words[] = "buffers: FAILED: it hangs\n";
    if (write(2, words, sizeof words - 1) < 0) { }
    _exit(1);
}

/* ---- Memory. The library's malloc and free are these: libhttpasm.so binds them here, as every program's own come first. */

extern void *__libc_malloc(size_t);
extern void *__libc_calloc(size_t, size_t);
extern void *__libc_memalign(size_t, size_t);
extern void *__libc_realloc(void *, size_t);
extern void __libc_free(void *);

static _Thread_local int ours;                  /* 1 on this program's own threads: only what the servers' workers ask for is counted */
static _Thread_local long asked_here;           /* so many blocks this thread asked for, whoever's it is */
static struct { uint8_t *at; size_t size; int class; } blocks[BLOCKS];  /* the buffers that are alive */
static pthread_mutex_t blocks_lock = PTHREAD_MUTEX_INITIALIZER;
static _Atomic uint8_t begins[PAGE / 16];       /* where in a page one of them ever began, by 16 octets: a pointer to elsewhere is none of them, and most need not be looked for */
static _Atomic int alive_of[SORTS], made_of[SORTS];     /* by size: so many are alive, so many were made */
static _Atomic int left_alone, refusing;        /* the next buffers asked for: so many are given, and so many refused then; */
static _Atomic int with_states;                 /* 1: a state's block counts as one of them */
static _Atomic int refused;                     /* so many were refused */
static _Atomic int no_states;                   /* 1: no block for a state is given; */
static _Atomic int no_copies, copies_refused;   /* 1: none for anything smaller than a buffer, a folded state's copy among it; and how often one was asked for */
static _Atomic int watched, small_ones;         /* a worker's thread, and so many blocks smaller than a buffer it asked for since it is watched */
static _Atomic int no_connections;              /* so many QUIC connections are to get no memory of their own */
static _Atomic int no_tables;                   /* 1: there is no memory for a table of connection IDs; */
static _Atomic int tables, tables_refused;      /* so many were made, and so many were asked for in vain; */
static _Atomic int slots;                       /* and the last one has so many slots */
static const uint64_t MARK = 0x6d616c6c6f632d31;        /* Each of those has two words before it, this and its size, where an allocator's own notes are: who frees it is told by that. */
static _Atomic int small_alive;                 /* so many of them are not freed yet */

/* class_of: which size of buffer n octets are, or -1 when no buffer is so large. */
static int class_of(size_t n)
{
    for (int c = 0; c < CLASSES; c++)
        if (n == ((size_t)FIRST << (2 * c)) + EXTRA)
            return c;
    if (n > FIRST + EXTRA && n < FIRST + EXTRA + 2048)
        return STATE;
    return n > ((size_t)FIRST << (2 * (CLASSES - 1))) + EXTRA ? LARGER : -1;
}

/* refuses: whether the next buffer, of this class, is to be refused. */
static int refuses(int class)
{
    if (atomic_load(&refusing) == 0 || (class == STATE && !atomic_load(&with_states)))
        return 0;
    if (atomic_load(&left_alone) > 0) {
        atomic_fetch_sub(&left_alone, 1);
        return 0;
    }
    atomic_fetch_sub(&refusing, 1);
    atomic_fetch_add(&refused, 1);
    return 1;
}

/* whole: a buffer's pages. */
static size_t whole(size_t n)
{
    return (n + PAGE - 1) / PAGE * PAGE;
}

/* tells: where n octets hold something that is no number, or -1: sixteen in a row, none of them 0, of eight values at least. A secret of 32 octets does nearly always, and its keys do; times, packet
 * numbers, offsets, pointers and bit maps never do. */
static long tells(const uint8_t *at, size_t n)
{
    size_t row = 0;
    for (size_t i = 0; i < n; i++) {
        row = at[i] == 0 ? 0 : row + 1;
        if (row < 16)
            continue;
        uint8_t seen[32] = { 0 };
        int values = 0;
        for (size_t k = i - 15; k <= i; k++) {
            values += (seen[at[k] / 8] >> at[k] % 8 & 1) ^ 1;
            seen[at[k] / 8] |= (uint8_t)(1 << at[k] % 8);
        }
        if (values >= 8)
            return (long)(i - 15);
    }
    return -1;
}

/* block: n octets for a thread of the library's, counted as one of their class. They end where the page begins that nobody may touch: a buffer's size is a whole number of pages; any other may miss
 * it by less than its alignment. */
static void *block(size_t n, int class, size_t alignment)
{
    size_t pages = whole(n);
    uint8_t *from = mmap(NULL, pages + PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (from == MAP_FAILED || mprotect(from + pages, PAGE, PROT_NONE) != 0)
        unready("no pages for a buffer");
    uint8_t *at = from + (pages - n) / alignment * alignment;
    atomic_store(&begins[(uintptr_t)at % PAGE / 16], 1);
    pthread_mutex_lock(&blocks_lock);
    int i = 0;
    while (i < BLOCKS && blocks[i].at != NULL)
        i++;
    if (i < BLOCKS) {
        blocks[i].at = at;
        blocks[i].size = n;
        blocks[i].class = class;
    }
    pthread_mutex_unlock(&blocks_lock);
    if (i == BLOCKS)
        broken("more than %d buffers are alive", BLOCKS);
    atomic_fetch_add(&alive_of[class], 1);
    atomic_fetch_add(&made_of[class], 1);
    return at;
}

void *malloc(size_t n)
{
    static _Thread_local int self;
    int class = ours ? -1 : class_of(n);
    asked_here++;
    if (class < 0 && !ours && atomic_load(&watched) != 0) {
        if (self == 0)
            self = (int)syscall(SYS_gettid);
        if (self == atomic_load(&watched))
            atomic_fetch_add(&small_ones, 1);
    }
    if (class < 0 && !ours && atomic_load(&no_copies) != 0) {
        atomic_fetch_add(&copies_refused, 1);
        errno = ENOMEM;
        return NULL;
    }
    if (class < 0 && !ours) {
        uint64_t *marked = __libc_malloc(n + 16);
        if (marked == NULL)
            return NULL;
        marked[0] = MARK;
        marked[1] = n;
        atomic_fetch_add(&small_alive, 1);
        return marked + 2;
    }
    if (class < 0)
        return __libc_malloc(n);
    if (refuses(class) || (class == STATE && atomic_load(&no_states) != 0)) {
        errno = ENOMEM;
        return NULL;
    }
    return block(n, class, 16);
}

/* calloc: the C library's own, but for the tables of connection IDs, which are counted and refused here. */
void *calloc(size_t n, size_t size)
{
    if (size == A_SLOT && atomic_load(&no_tables) != 0) {
        atomic_fetch_add(&tables_refused, 1);
        errno = ENOMEM;
        return NULL;
    }
    if (size == A_SLOT) {
        atomic_fetch_add(&tables, 1);
        atomic_store(&slots, (int)n);
    }
    return __libc_calloc(n, size);
}

int posix_memalign(void **at, size_t alignment, size_t n)
{
    if (!ours && n >= A_CONNECTION && atomic_load(&no_connections) > 0) {
        atomic_fetch_sub(&no_connections, 1);
        atomic_fetch_add(&refused, 1);
        return ENOMEM;
    }
    *at = ours || n < A_CONNECTION ? __libc_memalign(alignment, n) : block(n, QUIC, alignment);
    return *at == NULL ? ENOMEM : 0;
}

void free(void *p)
{
    size_t n = 0;
    int class = 0;
    if (p != NULL && atomic_load(&begins[(uintptr_t)p % PAGE / 16]) != 0) {
        pthread_mutex_lock(&blocks_lock);
        for (int i = 0; i < BLOCKS; i++)
            if (blocks[i].at == p) {
                n = blocks[i].size;
                class = blocks[i].class;
                blocks[i].at = NULL;
                break;
            }
        pthread_mutex_unlock(&blocks_lock);
    }
    if (n == 0) {
        uint64_t *marked = p;
        if (p != NULL && marked[-2] == MARK) {
            marked[-2] = 0;
            atomic_fetch_sub(&small_alive, 1);
            p = marked - 2;
        }
        __libc_free(p);
        return;
    }
    atomic_fetch_sub(&alive_of[class], 1);
    munmap((void *)((uintptr_t)p / PAGE * PAGE), whole(n) + PAGE);      /* (it begins in its first page) */
}

void *realloc(void *p, size_t n)
{
    if (p == NULL)
        return malloc(n);
    if (atomic_load(&begins[(uintptr_t)p % PAGE / 16]) != 0) {
        pthread_mutex_lock(&blocks_lock);
        for (int i = 0; i < BLOCKS; i++)
            if (blocks[i].at == p)
                broken("a worker's buffer of %zu octets was reallocated, where it is given back and a larger one taken", blocks[i].size);
        pthread_mutex_unlock(&blocks_lock);
    }
    if (((uint64_t *)p)[-2] == MARK) {          /* (one of the workers': what becomes of it is counted as well) */
        size_t had = (size_t)((uint64_t *)p)[-1];
        void *larger = malloc(n);
        if (larger == NULL)
            return NULL;
        memcpy(larger, p, had < n ? had : n);
        free(p);
        return larger;
    }
    return __libc_realloc(p, n);                /* (a server's connection has no other memory of these sizes that grows) */
}

/* ---- The library's clock, likewise. The one that it times a worker's turn by (CLOCK_MONOTONIC) stands still as long as a test says so, and is as much later then as the handlers say that they took: so no busy machine
 * has a say in what fits a turn. This program's own threads always get the true time. */

static _Atomic long long stands_at;             /* ns: where it stands, or 0: it goes; */
static _Atomic long long took;                  /* ns: and so much the handlers have taken since */

int clock_gettime(clockid_t which, struct timespec *t)
{
    long long at = which == CLOCK_MONOTONIC && !ours ? atomic_load(&stands_at) : 0;
    if (at == 0)
        return (int)syscall(SYS_clock_gettime, which, t);
    at += atomic_load(&took);
    t->tv_sec = (time_t)(at / 1000000000);
    t->tv_nsec = (long)(at % 1000000000);
    return 0;
}

/* alive: how many buffers there are, held by a connection or kept by a worker. */
static int alive(void)
{
    int n = 0;
    for (int c = 0; c <= CLASSES; c++)
        n += atomic_load(&alive_of[c]);
    return n;
}

/* states: how many blocks for HTTP/2's states there are, held by a connection or kept by a worker. */
static int states(void)
{
    return atomic_load(&alive_of[STATE]);
}

/* made: how many buffers were made since the beginning. */
static int made(void)
{
    int n = 0;
    for (int c = 0; c <= CLASSES; c++)
        n += atomic_load(&made_of[c]);
    return n;
}

/* ---- Time and chance. */

/* now: ms on a clock that only goes on. */
static long now(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

/* pause_ms: so many ms without doing anything. (The end of a stopped server's ring may interrupt it, once: interrupted, below. Then it waits for the rest.) */
static void pause_ms(long ms)
{
    struct timespec t = { ms / 1000, ms % 1000 * 1000000 };
    while (nanosleep(&t, &t) != 0 && errno == EINTR) { }
}

/* chance: a number below n, the next one of the seed's. */
static uint32_t chance(uint32_t n)
{
    static uint64_t state, of = 0;
    if (of != seed) {
        of = seed;
        state = seed * 0x9e3779b97f4a7c15u + 1;
    }
    state ^= state << 13;
    state ^= state >> 7;
    state ^= state << 17;
    return (uint32_t)((state >> 11) % n);
}

/* octet: what stands at place i of the content that belongs to request `whose`. */
static uint8_t octet(uint32_t whose, size_t i)
{
    uint32_t x = (uint32_t)i * 2654435761u + whose * 40503u;
    return (uint8_t)(x >> 24 ^ x >> 11);
}

/* differs: the first place at which n octets are not `whose` content from its octet `from` on, or -1. */
static long differs(const uint8_t *octets, size_t n, uint32_t whose, size_t from)
{
    for (size_t i = 0; i < n; i++)
        if (octets[i] != octet(whose, from + i))
            return (long)i;
    return -1;
}

/* ---- The servers' side. A request's target is /KIND/WHOSE/N, and its field x-whose says WHOSE again:
 *   g  an answer of N octets
 *   e  a content of N octets, and the same as its answer
 *   h  the same, answered by another thread after the handler returned
 *   u  a content of N octets, and an answer without any
 *   w  as g, but the handler waits before: until the test lets it go on, and then until the other thread has answered all that it may (may_answer). Its worker does nothing else meanwhile
 *   p  as g, but the handler promises a push before, which it never answers: the server cancels it as the handler returns, if it was promised at all
 *   r  as e, but relayed: the handler asks a third server for it, whose answer is the answer
 *   s  as r, but over HTTP/2, one connection for all such requests, and the third server answers them as h's are answered: once the test lets it (may_answer). Behind the answer to one of them (stands_behind)
 *      the worker stands still, as it does in w's handler
 *   v  as g, but the handler looks round before (looks_round): what has become of the requests that came with its own?
 *   m  over HTTP/2: the request's own fields as text, and other fields with them (choice, below)
 * A handler holds the whole request to that: its target, its field and its content lie in the connection's buffer. */

static httpasm_server *servers[2];              /* in the clear, over TLS */
static uint16_t ports[2];
static httpasm_server *origin;                  /* and the third, to which requests are relayed */
static httpasm_upstream *relays[2];             /* over HTTP/1.1, a connection for each request at a time; over HTTP/2 */
static _Atomic int tids[2];                     /* their workers' threads */
static uint8_t *answers[2];                     /* room for an answer's content, one for each */
static struct { httpasm_exchange *exchange; uint32_t whose; } held[HELD];       /* what the thread that answers later has to answer, */
static int held_count;
static uint32_t may_answer = UINT32_MAX;        /* of which it answers the requests with numbers up to this one, */
static uint32_t may_answer_next;                /* and up to this one once w's handler says so */
static int answering;                           /* and is about to answer one (all of them under held_lock) */
static pthread_mutex_t held_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t held_some = PTHREAD_COND_INITIALIZER;
enum { OPEN, ENTERED, LET_GO };
static _Atomic int gate;                        /* where a worker stands still (stands): one that does (ENTERED) goes on once the test says so (LET_GO) */
static _Atomic uint32_t stands_behind;          /* a request of the kind s, or 0: the worker stands still behind its answer */
static _Atomic uint32_t nobodys;                /* a request whose client has gone before its turn came: no handler may see it */
static _Atomic uint32_t leaves_behind;          /* a request of the kind s, or 0: as its answer comes from the third server its client leaves, */
static _Atomic int leaving;                     /* whose socket this is */
static _Atomic int early_ones;                  /* so many came before their clients' handshakes were over (0-RTT) */
static _Atomic uint32_t handled;                /* the last request that came to a handler */
static _Atomic int short_ones[2];               /* so many held requests got a short answer, over HTTP/1.1 and over HTTP/2 */

/* bare: whether requests of a kind have no content (m's, which ask_fields makes, are not among them). */
static int bare(char kind)
{
    return kind == 'g' || kind == 'w' || kind == 'p' || kind == 'v';
}

/* Requests of the kind m carry some of 40 fields and get some of 40 others back, each request its own choice: names and values that come again, so that HPACK's tables have them, and together too long
 * for a table of 4,096 octets, so that it loses some. */

/* choice: which of its side's 40 ('f' a request's, 'g' its answer's) the j'th field of request `whose` is, or -1 when it has no j'th: there are none to five. */
static int choice(char side, uint32_t whose, int j)
{
    uint32_t x = (whose + (uint32_t)side * 1000003u) * 2654435761u;
    x ^= x >> 15;
    return j < (int)(x % 6) ? (int)((x >> 3) * (uint32_t)(2 * j + 1) % 40) : -1;
}

/* field_made: field `which` of a side, its name and its value of up to 150 octets written into room, which has 200. */
static httpasm_field field_made(char side, int which, char *room)
{
    int name = snprintf(room, 10, "x-%c%d", side, which % 10), value = which * 37 % 151;
    for (int i = 0; i < value; i++)
        room[name + i] = (char)('a' + (which + i * 7) % 26);
    return (httpasm_field) { .name = (const uint8_t *)room, .value = (const uint8_t *)room + name, .name_length = (uint32_t)name, .value_length = (uint32_t)value };
}

/* line_of: a field as text, behind the n octets that text (1,000) has. Returns how many it has then. */
static size_t line_of(const httpasm_field *field, char *text, size_t n)
{
    int k = snprintf(text + n, 1000 - n, "%.*s: %.*s\n", (int)field->name_length, (const char *)field->name, (int)field->value_length, (const char *)field->value);
    if (k < 0 || n + (size_t)k >= 1000)
        broken("a request came with more fields than any was sent with");
    return n + (size_t)k;
}

/* text_of: what the answer to request `whose` of the kind m has to say. Returns its octets; text has room for 1,000. */
static size_t text_of(uint32_t whose, char *text)
{
    size_t n = 0;
    char room[200];
    for (int j = 0, which; (which = choice('f', whose, j)) >= 0; j++) {
        httpasm_field field = field_made('f', which, room);
        n = line_of(&field, text, n);
    }
    return n;
}

/* request_of: what a request is, once all of it was found as its client sent it. Returns its kind; *whose and *n as its target says. */
static char request_of(const httpasm_exchange *exchange, uint32_t *whose, size_t *n)
{
    const httpasm_request *request = httpasm_exchange_request(exchange);
    char target[64], number[16], kind;
    size_t length;
    snprintf(target, sizeof target, "%.*s", (int)(request->target_length < 60 ? request->target_length : 60), (const char *)request->target);
    if (sscanf(target, "/%c/%u/%zu", &kind, whose, n) != 3)
        broken("a handler got a target of nobody's: %s", target);
    if (*whose == atomic_load(&nobodys))
        broken("a handler got request %u, whose client had gone before", *whose);
    snprintf(number, sizeof number, "%u", *whose);
    int named = 0;
    for (uint32_t i = 0; i < request->field_count; i++) {
        const httpasm_field *field = &request->fields[i];
        if (field->name_length == 7 && strncasecmp((const char *)field->name, "x-whose", 7) == 0)
            named = field->value_length == strlen(number) && memcmp(field->value, number, field->value_length) == 0;
    }
    if (!named)
        broken("request %s came without its own field x-whose", target);
    const uint8_t *body = httpasm_exchange_body(exchange, &length);
    if (length != (bare(kind) || kind == 'm' ? 0 : *n))
        broken("request %s came with a content of %zu octets", target, length);
    long at = differs(body, length, *whose, 0);
    if (at >= 0)
        broken("request %s came with a content that is not its own from octet %ld of %zu on", target, at, length);
    return kind;
}

/* answers_up_to: which requests the thread that answers later may answer from now on: those with numbers up to this one. */
static void answers_up_to(uint32_t whose)
{
    pthread_mutex_lock(&held_lock);
    may_answer = whose;
    pthread_cond_signal(&held_some);
    pthread_mutex_unlock(&held_lock);
}

/* held_up_to: how many requests with numbers up to this one have no answer yet: held, or just being answered. */
static int held_up_to(uint32_t whose)
{
    pthread_mutex_lock(&held_lock);
    int n = answering;
    for (int i = 0; i < held_count; i++)
        n += held[i].whose <= whose;
    pthread_mutex_unlock(&held_lock);
    return n;
}

/* stands: the worker that calls this stands still, with all of its connections, until the test lets it go on (LET_GO), which sees by the gate that it does. The caller opens the gate for the next one (OPEN) when it
 * is through. */
static void stands(void)
{
    atomic_store(&gate, ENTERED);
    while (atomic_load(&gate) != LET_GO)
        pause_ms(1);
}

/* The requests of the kind v that come to a worker at once, each over a connection of its own, with numbers that follow one another: in waves, each of which is there as the worker comes to its sockets again. Under
 * epoll it takes them in portions (server.asm, serve_read), and this program goes through the same rule beside it. */
enum {
    WAVES = 5, COMPANY = 48,                    /* So many waves at the most, and so many requests in all of them; */
    SWITCH_US = 3, READ_US = 3, MEMORY = 6,     /* what the rule goes by (driver.inc: HA_SERVE_SWITCH, HA_SERVE_READ, HA_SERVE_MEMORY); */
    PORTION_US = 1000,                          /* once a portion's handlers took so long, the answers that are there leave (HA_SERVE_US); */
    PORTION_OCTETS = 131072                     /* once so many octets were read they are served, and once so many are ready they leave (HA_SERVE_OCTETS). */
};
static struct {
    int looks;                                  /* 1: the handlers look at what has become of the others: under epoll. (With io_uring the kernel reads and sends when it is told to, for all of a turn.) */
    uint32_t first;                             /* the first one's number, */
    int many, waves[WAVES];                     /* how many they are, and how many come with each wave; */
    int clients[COMPANY];                       /* their clients' sockets, where nothing waits to be read before; */
    uint16_t ports[COMPANY];                    /* the ports from which these come; */
    size_t asks[COMPANY], answers[COMPANY];     /* and the octets that each sends, and that the content of its answer has */
    int takes[COMPANY];                         /* us: so long takes the handler that is called first, second, ... */
    _Atomic int served;                         /* So many were called: nobody reads an answer before all of them were, for the handlers look whether it is there. */
    int wave, end;                              /* The wave that the worker has at its sockets, and how many have come with it and those before; */
    long worth;                                 /* us: what the answers of a portion may wait for one another, added up; */
    int busy;                                   /* how many connections were served since a turn had one event only; */
    long mean;                                  /* 2^MEMORY times the us that a connection's requests took lately; */
    int read, lone;                             /* so many were read when the next one is called; and whether that one was the only one of its turn; */
    int since, taken;                           /* and since the worker sent last: the first of them, how long they took together, us, */
    size_t ready;                               /* and how much they answered */
} company;

static int unread(uint16_t port);

/* looks_round: the handler of request `whose`, of the kind v, finds that all which are of its portion were read before the first of them was served, and none behind it; that the answers of those which were
 * served since the worker sent last are not with their clients yet; and that all earlier ones are. Then it takes its time. The last one of a wave stays until the next one is there. */
static void looks_round(uint32_t whose)
{
    int mine = (int)(whose - company.first), before = atomic_load(&company.served);
    if (mine < 0 || mine >= company.many || before >= company.many || (company.looks && mine != before))
        broken("request %u is served as number %d of the %d that came together, the first of which was %u", whose, before + 1, company.many, company.first);
    if (before == company.end) {                /* the worker has come to its sockets again */
        int come = company.waves[++company.wave];
        company.end += come;
        if (come == 1)                          /* (a worker that finds one is not busy) */
            company.busy = 0;
        company.worth = SWITCH_US * (long)(come + company.busy);
    }
    if (before == company.read) {               /* the next portion, and what was served before has left */
        size_t octets = 0;
        long waits = 0;
        int joined = 0;
        do {
            octets += company.asks[company.read++];
            waits += ++joined * ((company.mean >> MEMORY) + READ_US);       /* so much longer all of these would wait for one more */
        } while (company.read < company.end && octets < PORTION_OCTETS && waits < company.worth);
        company.lone = joined == 1 && company.busy == 0;
        company.busy += joined;
        company.since = before;
        company.taken = 0;
        company.ready = 0;
        for (int i = 0; i < company.end && company.looks; i++)
            if ((unread(company.ports[i]) == 0) != (i < company.read))
                broken("handler %d of %d runs, and request %d is %s, though the worker reads up to number %d before", before + 1, company.many, i + 1, i < company.read ? "not read yet" : "read already", company.read);
    }
    for (int i = 0; i < before && company.looks; i++) {
        struct pollfd p = { .fd = company.clients[i], .events = POLLIN };
        if (i >= company.since && poll(&p, 1, 0) != 0)
            broken("answer %d of %d left before handler %d ran, though the worker had no reason to send yet", i + 1, company.many, before + 1);
        if (i < company.since && poll(&p, 1, PATIENCE * 1000) != 1)
            broken("answer %d of %d waits for handler %d, though it had no reason to", i + 1, company.many, before + 1);
    }
    int takes = company.takes[before];
    atomic_fetch_add(&took, 1000LL * takes);
    if (!company.lone)                          /* (one that nobody waits for goes without a look at the clock) */
        company.mean += takes - (company.mean >> MEMORY);
    company.taken += takes;
    company.ready += company.answers[before];
    if (company.taken >= PORTION_US || company.ready >= PORTION_OCTETS) {
        company.since = before + 1;
        company.taken = 0;
        company.ready = 0;
    }
    atomic_store(&company.served, before + 1);  /* (behind the last one the test looks at the rest) */
    if (before + 1 == company.end && before + 1 != company.many) {
        stands();
        atomic_store(&gate, OPEN);
    }
}

/* relayed: the third server's answer, which is the client's. context: the request's number. */
static void relayed(void *context, httpasm_exchange *exchange, const httpasm_client_response *response, int error)
{
    if (error != 0 || response->head.status != 200)
        broken("a relayed request was not answered: %d", error);
    if ((uint32_t)(uintptr_t)context == atomic_load(&leaves_behind)) {
        const struct sockaddr nobody = { .sa_family = AF_UNSPEC };      /* (its connection is reset, and the socket is still the test's to close) */
        if (connect(atomic_load(&leaving), &nobody, sizeof nobody) != 0)
            unready("a client that cannot leave");
    }
    if (httpasm_exchange_respond(exchange, 200, NULL, 0, response->body, response->body_length) != 0)
        broken("a relayed answer was refused");
    if ((uint32_t)(uintptr_t)context == atomic_load(&stands_behind)) {
        stands();
        atomic_store(&gate, OPEN);
    }
}

static void handler(void *context, httpasm_exchange *exchange)
{
    int secure = context != NULL;               /* (the context is the TLS server's answers, or NULL) */
    uint32_t whose;
    size_t n, length;
    char kind = request_of(exchange, &whose, &n);
    const uint8_t *content = httpasm_exchange_body(exchange, &length);
    atomic_store(&tids[secure], (int)syscall(SYS_gettid));
    atomic_store(&handled, whose);
    if (httpasm_exchange_request(exchange)->flags & HTTPASM_REQUEST_EARLY_DATA)
        atomic_fetch_add(&early_ones, 1);
    if (kind == 'h') {
        if (httpasm_exchange_defer(exchange) != 0)
            broken("httpasm_exchange_defer refused");
        pthread_mutex_lock(&held_lock);
        if (held_count == HELD)
            broken("more than %d requests are held", HELD);
        held[held_count].exchange = exchange;
        held[held_count++].whose = whose;
        pthread_cond_signal(&held_some);
        pthread_mutex_unlock(&held_lock);
        return;
    }
    if (kind == 'r' || kind == 's') {
        char target[40], number[16];
        httpasm_field field = { .name = (const uint8_t *)"x-whose", .name_length = 7, .value = (const uint8_t *)number };
        httpasm_request request = { .method = (const uint8_t *)"POST", .method_length = 4, .target = (const uint8_t *)target, .authority = (const uint8_t *)"a", .authority_length = 1, .fields = &field, .field_count = 1 };
        field.value_length = (uint32_t)snprintf(number, sizeof number, "%u", whose);
        request.target_length = (uint32_t)snprintf(target, sizeof target, "/%c/%u/%zu", kind == 'r' ? 'e' : 'h', whose, n);
        if (httpasm_exchange_send(exchange, relays[kind == 's'], &request, content, length, relayed, (void *)(uintptr_t)whose) != 0)
            broken("a request was not relayed");
        return;
    }
    if (kind == 'm') {
        const httpasm_request *request = httpasm_exchange_request(exchange);
        char text[1000], room[5][200];
        httpasm_field back[5];
        uint32_t count = 0;
        size_t said = 0;
        for (uint32_t i = 0; i < request->field_count; i++)
            if (request->fields[i].name_length > 3 && memcmp(request->fields[i].name, "x-f", 3) == 0)
                said = line_of(&request->fields[i], text, said);
        for (int j = 0, which; (which = choice('g', whose, j)) >= 0; j++)
            back[count++] = field_made('g', which, room[j]);
        if (httpasm_exchange_respond(exchange, 200, back, count, (const uint8_t *)text, said) != 0)
            broken("an answer with fields was refused");
        return;
    }
    if (kind == 'w') {
        stands();
        answers_up_to(may_answer_next);
        while (held_up_to(may_answer_next) != 0)
            pause_ms(1);
        atomic_store(&gate, OPEN);
    }
    if (kind == 'v')
        looks_round(whose);
    if (kind == 'p') {
        const httpasm_request promised = { .method = (const uint8_t *)"GET", .method_length = 3, .target = (const uint8_t *)"/never", .target_length = 6 };
        httpasm_exchange_push(exchange, &promised);     /* (whether it was promised, its client sees) */
    }
    if (bare(kind)) {
        for (size_t i = 0; i < n; i++)
            answers[secure][i] = octet(whose, i);
        content = answers[secure];
        length = n;
    } else if (kind == 'u')
        length = 0;
    int r = httpasm_exchange_respond(exchange, 200, NULL, 0, content, length);
    if (r != 0 && !(r == -ENOMEM && atomic_load(&refused) != 0))        /* (no memory for it: the server says 500 for a handler that says nothing) */
        broken("an answer was refused: %d", r);
}

/* later: the thread that answers the held requests, in any order, as far as it may. Each is looked at again first, and its content is its answer: it lay in the connection's buffer all that time,
 * while the worker served others. */
static void *later(void *nothing)
{
    ours = 1;
    uint32_t which = 1;
    for (;;) {
        int may[HELD], n_may;
        pthread_mutex_lock(&held_lock);
        answering = 0;
        for (;;) {
            n_may = 0;
            for (int i = 0; i < held_count; i++)
                if (held[i].whose <= may_answer)
                    may[n_may++] = i;
            if (n_may != 0)
                break;
            pthread_cond_wait(&held_some, &held_lock);
        }
        which = which * 1103515245u + 12345u;
        int i = may[(which >> 16) % (uint32_t)n_may];
        httpasm_exchange *exchange = held[i].exchange;
        held[i] = held[--held_count];
        answering = 1;
        pthread_mutex_unlock(&held_lock);
        uint32_t whose;
        size_t n, length;
        request_of(exchange, &whose, &n);
        const uint8_t *content = httpasm_exchange_body(exchange, &length);
        int version = httpasm_exchange_request(exchange)->version;
        long before = asked_here;
        if (httpasm_exchange_respond(exchange, 200, NULL, 0, content, length) != 0)
            broken("a held request's answer was refused");
        if (version != 30 && length <= SHORT) {     /* (HTTP/3's exchanges have no room) */
            if (asked_here != before)
                broken("an answer of %zu octets to a held request took %ld blocks of the allocator's", length, asked_here - before);
            atomic_fetch_add(&short_ones[version == 20], 1);
        }
    }
    return nothing;
}

/* The TLS server's credential: tests/fuzz/tls_server.c's Ed25519 key and its self-signed certificate for "fuzz" (faults.c's and stack.c's too): a test pair, no secret of anyone's. */
static const uint8_t key_der[48] = {
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
    0x05, 0x55, 0x06, 0x5a, 0xde, 0x7a, 0x65, 0xe3, 0x96, 0x71, 0x53, 0x36, 0x26, 0x7d, 0x7b, 0x22,
    0xc8, 0x82, 0xde, 0x0a, 0xa2, 0xd4, 0x8a, 0xc0, 0x61, 0x68, 0xee, 0x4e, 0x6e, 0x82, 0xa8, 0x41,
};
static const uint8_t certificate_der[312] = {
    0x30, 0x82, 0x01, 0x34, 0x30, 0x81, 0xe7, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x14, 0x4b, 0xd7,
    0x09, 0x49, 0xd0, 0xc0, 0xda, 0x8f, 0x6a, 0xb7, 0x51, 0x2a, 0x28, 0x13, 0x87, 0x8a, 0x3e, 0x94,
    0x3f, 0xe2, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x30, 0x0f, 0x31, 0x0d, 0x30, 0x0b, 0x06,
    0x03, 0x55, 0x04, 0x03, 0x0c, 0x04, 0x66, 0x75, 0x7a, 0x7a, 0x30, 0x20, 0x17, 0x0d, 0x32, 0x36,
    0x31, 0x31, 0x32, 0x38, 0x30, 0x34, 0x32, 0x35, 0x34, 0x31, 0x5a, 0x18, 0x0f, 0x32, 0x31, 0x32,
    0x36, 0x31, 0x31, 0x30, 0x34, 0x30, 0x34, 0x32, 0x35, 0x34, 0x31, 0x5a, 0x30, 0x0f, 0x31, 0x0d,
    0x30, 0x0b, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x04, 0x66, 0x75, 0x7a, 0x7a, 0x30, 0x2a, 0x30,
    0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00, 0x43, 0xdf, 0x9b, 0xa0, 0x7b, 0xcb, 0xf6,
    0xd3, 0x6f, 0x1f, 0x2d, 0x95, 0xe6, 0x84, 0xa4, 0xf1, 0x5e, 0x5a, 0x34, 0xa3, 0x60, 0xf8, 0x54,
    0x64, 0x3a, 0xd4, 0xc9, 0x53, 0x34, 0xcd, 0x2a, 0x19, 0xa3, 0x53, 0x30, 0x51, 0x30, 0x1d, 0x06,
    0x03, 0x55, 0x1d, 0x0e, 0x04, 0x16, 0x04, 0x14, 0xb9, 0x3c, 0xa5, 0x04, 0x44, 0xe6, 0x1f, 0x04,
    0x43, 0x15, 0xba, 0x69, 0x64, 0xd7, 0xf6, 0xeb, 0xe9, 0xba, 0x58, 0x90, 0x30, 0x1f, 0x06, 0x03,
    0x55, 0x1d, 0x23, 0x04, 0x18, 0x30, 0x16, 0x80, 0x14, 0xb9, 0x3c, 0xa5, 0x04, 0x44, 0xe6, 0x1f,
    0x04, 0x43, 0x15, 0xba, 0x69, 0x64, 0xd7, 0xf6, 0xeb, 0xe9, 0xba, 0x58, 0x90, 0x30, 0x0f, 0x06,
    0x03, 0x55, 0x1d, 0x13, 0x01, 0x01, 0xff, 0x04, 0x05, 0x30, 0x03, 0x01, 0x01, 0xff, 0x30, 0x05,
    0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x41, 0x00, 0x1f, 0xdd, 0x64, 0x30, 0x0f, 0x64, 0x6b, 0xb9,
    0xee, 0x3a, 0x8b, 0xd2, 0x47, 0x5e, 0xb4, 0x84, 0xb9, 0x80, 0xbf, 0x58, 0xe4, 0x8e, 0xaa, 0x8d,
    0x90, 0x65, 0xea, 0x58, 0xb1, 0x19, 0xce, 0x52, 0x4a, 0x5b, 0x4f, 0x95, 0x26, 0x93, 0x22, 0x4e,
    0x04, 0x59, 0x01, 0x8d, 0x30, 0x03, 0x03, 0xbd, 0x58, 0x2d, 0x9e, 0x5e, 0x72, 0x0a, 0x13, 0xf5,
    0xc7, 0x1e, 0xed, 0xc8, 0x82, 0x0c, 0x5b, 0x0b,
};
static const uint8_t both_protocols[] = "\x02h2\x08http/1.1", protocol_1[] = "\x08http/1.1", protocol_2[] = "\x02h2";
static httpasm_private_key key;
static httpasm_tls13_server_config server_tls;
static httpasm_tls13_client_config client_tls[2];       /* for HTTP/1.1, for HTTP/2 */
static uint8_t server_certificate[400], client_certificate[2][8];

/* tls_made: the three configurations, once. */
static void tls_made(void)
{
    const uint8_t *chain[1] = { certificate_der };
    size_t lengths[1] = { sizeof certificate_der };
    if (httpasm_private_key_load(&key, key_der, sizeof key_der) != HTTPASM_KEY_ED25519)
        unready("the test key does not load");
    server_tls.key = &key;
    server_tls.random = httpasm_tls_random;
    server_tls.time = httpasm_tls_time;
    server_tls.alpn = both_protocols;
    server_tls.alpn_length = sizeof both_protocols - 1;
    if (httpasm_tls13_server_config_init(&server_tls, chain, lengths, 1, server_certificate, sizeof server_certificate) != 0)
        unready("the server's TLS configuration");
    for (int two = 0; two < 2; two++) {
        client_tls[two].random = httpasm_tls_random;
        client_tls[two].time = httpasm_tls_time;
        client_tls[two].alpn = two ? protocol_2 : protocol_1;
        client_tls[two].alpn_length = two ? sizeof protocol_2 - 1 : sizeof protocol_1 - 1;
        if (httpasm_tls13_client_config_init(&client_tls[two], NULL, NULL, 0, client_certificate[two], sizeof client_certificate[two]) != 0)
            unready("the client's TLS configuration");
    }
}

/* started: both servers run, their workers new threads without a buffer. */
static void started(void)
{
    for (int secure = 0; secure < 2; secure++) {
        if (httpasm_server_start(servers[secure]) != 0)
            unready("a server does not start");
        ports[secure] = httpasm_server_port(servers[secure]);
    }
}

/* ---- The clients' side: a lane is one connection, all of it driven by this program's main thread, a piece at a time. */

struct lane {
    int fd;
    int secure, two;            /* over TLS; HTTP/2 */
    int ended;                  /* the server closed or reset it */
    int may_end;                /* 1: it may end, or answer with an error, for want of memory */
    int holds;                  /* so many buffers the server is to hold for it, */
    int keeps;                  /* and 1 when its HTTP/2 state may not be folded */
    uint8_t *out;               /* what is to go, as the socket takes it: out[out_gone..out_n) */
    size_t out_n, out_gone, out_room;
    uint8_t *plain;             /* over TLS, what is not sealed yet: plain[plain_gone..plain_n) */
    size_t plain_n, plain_gone, plain_room;
    uint8_t *in;                /* what came, as HTTP has it: in[in_at..in_n) is not looked at yet */
    size_t in_n, in_at, in_room;
    httpasm_tls13_connection *engine;           /* over TLS: the client's engine, */
    uint8_t *engine_memory;
    uint8_t *raw;                               /* and the octets of a record that is not whole */
    size_t raw_n;
    int connected;
    struct { uint32_t whose; size_t n, came; char kind; } asked[ASKS];  /* the answers that are to come: whose content, how much of it, how much came (HTTP/2); kind 0: whatever comes */
    int asks, answered;
    httpasm_hpack *encoder, *decoder;           /* HTTP/2 with tables (with_tables), or NULL */
    int told;                   /* 1: RST_STREAM, GOAWAY and PUSH_PROMISE are nothing wrong here, but noted: */
    uint32_t resets, reset, reset_code;         /* how many streams the server reset, the last one, why; */
    uint32_t promises;                          /* how many pushes it promised; */
    uint32_t goaways, last_stream, goaway_code; /* how many GOAWAYs it sent, what the last one says */
    int notified;               /* 1: over TLS, the server's close_notify came: nothing that it had to say was cut off */
    int silent;                 /* 1: its PINGs get no answer: */
    uint32_t pings;             /* how many came, */
    uint8_t ping[8];            /* and the last one's octets */
};
enum { RAW = 40000 };                           /* two records and more */

static uint32_t numbers;                        /* the last request's number: each has its own */

/* interrupted: 1 when a call ended for nothing (EINTR) and has to be made again: the kernel ends a stopped server's ring by interrupting the thread that made it, which is this one. */
static int interrupted(ssize_t result)
{
    return result < 0 && errno == EINTR;
}

/* append: n octets behind those that a growing block holds. */
static void append(uint8_t **block, size_t *n, size_t *room, const void *octets, size_t more)
{
    if (*n + more > *room) {
        *room = (*n + more) * 2;
        *block = realloc(*block, *room);
        if (*block == NULL)
            unready("no memory for a client");
    }
    memcpy(*block + *n, octets, more);
    *n += more;
}

/* seal: over TLS, what the engine has to say, and once the handshake is over the records of all that is to go. */
static void seal(struct lane *l)
{
    const uint8_t *records;
    size_t n;
    for (;;) {
        while ((n = httpasm_tls13_output(l->engine, &records)) > 0) {
            append(&l->out, &l->out_n, &l->out_room, records, n);
            httpasm_tls13_output_done(l->engine, n);
        }
        if (!l->connected || l->plain_gone == l->plain_n)
            return;
        int64_t k = httpasm_tls13_send(l->engine, l->plain + l->plain_gone, l->plain_n - l->plain_gone);
        if (k < 0)
            broken("the client's engine does not seal");
        l->plain_gone += (size_t)k;
    }
}

/* put: octets of HTTP's behind those that are to go. */
static void put(struct lane *l, const void *octets, size_t n)
{
    if (l->secure) {
        append(&l->plain, &l->plain_n, &l->plain_room, octets, n);
        seal(l);
    } else
        append(&l->out, &l->out_n, &l->out_room, octets, n);
}

/* frame: an HTTP/2 frame of at most 16,384 octets behind what is to go, in one piece: over TLS its head and a small payload are one record. */
static void frame(struct lane *l, uint8_t type, uint8_t flags, uint32_t stream, const void *payload, size_t n)
{
    static uint8_t piece[9 + 16384];
    const uint8_t head[9] = { (uint8_t)(n >> 16), (uint8_t)(n >> 8), (uint8_t)n, type, flags, (uint8_t)(stream >> 24), (uint8_t)(stream >> 16), (uint8_t)(stream >> 8), (uint8_t)stream };
    memcpy(piece, head, sizeof head);
    if (n != 0)
        memcpy(piece + 9, payload, n);
    put(l, piece, 9 + n);
}

static int no_credit;                           /* 1: a new lane over HTTP/2 leaves the connection's window as it is, 65,535 octets */

/* opened: a new connection to one of the servers, nothing sent on it yet (over TLS the engine's first flight waits to go, over HTTP/2 the preface behind it). */
static struct lane *opened(int secure, int two)
{
    struct lane *l = calloc(1, sizeof *l);
    struct sockaddr_in to = { .sin_family = AF_INET, .sin_port = htons(ports[secure]), .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    int one = 1, failed;
    if (l == NULL || (l->fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0)) < 0 || setsockopt(l->fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one) != 0)
        unready("no socket");
    do
        failed = connect(l->fd, (struct sockaddr *)&to, sizeof to);
    while (interrupted(failed));
    if (failed != 0)
        unready("no connection");
    l->secure = secure;
    l->two = two;
    if (secure) {
        l->engine = aligned_alloc(16, (sizeof *l->engine + 15) / 16 * 16);
        l->engine_memory = malloc(client_tls[two].memory);
        l->raw = malloc(RAW);
        if (l->engine == NULL || l->engine_memory == NULL || l->raw == NULL
            || httpasm_tls13_client_init(l->engine, &client_tls[two], l->engine_memory, client_tls[two].memory, NULL) != 0)
            unready("no TLS client");
        seal(l);
    }
    if (two) {
        static const uint8_t window[6] = { 0, 4, 0x7f, 0xff, 0xff, 0xff }, credit[4] = { 0x7f, 0xff, 0, 0 };
        put(l, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", 24);
        frame(l, 4, 0, 0, window, sizeof window);       /* SETTINGS_INITIAL_WINDOW_SIZE, */
        if (!no_credit)
            frame(l, 8, 0, 0, credit, sizeof credit);   /* and the connection's window: answers of any size go without waiting for us */
    }
    return l;
}

/* closed: the lane's end: by a reset - what the server had for it is for nobody -, or, politely, by a FIN. */
static void closed(struct lane *l, int politely)
{
    struct linger none = { 1, 0 };
    if (!politely)
        setsockopt(l->fd, SOL_SOCKET, SO_LINGER, &none, sizeof none);
    close(l->fd);
    if (l->secure) {
        httpasm_tls13_wipe(l->engine);
        free(l->engine);
        free(l->engine_memory);
        free(l->raw);
    }
    free(l->out);
    free(l->plain);
    free(l->in);
    free(l->encoder);
    free(l->decoder);
    free(l);
}

/* with_tables: from its first request on a lane over HTTP/2 encodes what it asks with a table of its own, as its answers are read with one. flags: the encoder's (HTTPASM_HPACK_*). */
static void with_tables(struct lane *l, uint32_t flags)
{
    size_t size = (httpasm_hpack_size(4096) + 63) / 64 * 64;
    l->encoder = aligned_alloc(64, size);
    l->decoder = aligned_alloc(64, size);
    if (l->encoder == NULL || l->decoder == NULL || httpasm_hpack_init(l->encoder, size, 4096, flags) != 0 || httpasm_hpack_init(l->decoder, size, 4096, 0) != 0)
        unready("no tables");
}

/* named: a field with a name and a value that end with a NUL. */
static httpasm_field named(const char *name, const char *value)
{
    return (httpasm_field) { .name = (const uint8_t *)name, .value = (const uint8_t *)value, .name_length = (uint32_t)strlen(name), .value_length = (uint32_t)strlen(value) };
}

/* noted: one more answer that a lane waits for: request `whose`, of a kind, n octets. */
static void noted(struct lane *l, char kind, uint32_t whose, size_t n)
{
    if (l->asks == ASKS)
        unready("no room for a request");
    l->asked[l->asks].kind = kind;
    l->asked[l->asks].whose = whose;
    l->asked[l->asks].came = 0;
    l->asked[l->asks++].n = n;
}

/* ask_fields: a request of the kind m behind what is to go, its fields encoded with the lane's table. */
static void ask_fields(struct lane *l)
{
    uint32_t whose = ++numbers, count = 5;
    char target[40], number[16], room[5][200], text[1000];
    uint8_t block[4000];
    snprintf(target, sizeof target, "/m/%u/0", whose);
    snprintf(number, sizeof number, "%u", whose);
    httpasm_field fields[10] = { named(":method", "GET"), named(":scheme", "http"), named(":authority", "a"), named(":path", target), named("x-whose", number) };
    for (int j = 0, which; (which = choice('f', whose, j)) >= 0; j++)
        fields[count++] = field_made('f', which, room[j]);
    int64_t n = httpasm_hpack_encode(l->encoder, fields, count, block, sizeof block);
    if (n <= 0)
        unready("a request's fields are not encoded");
    frame(l, 1, 5, 2 * (uint32_t)l->asks + 1, block, (size_t)n);
    noted(l, 'm', whose, text_of(whose, text));
}

/* head_of: the head of a request of the other kinds over HTTP/2: HPACK without its tables' help but for the static one: :method, :scheme http, and three literals that nobody adds to a table. head has
 * room for 400 octets; returns how many it has. */
static size_t head_of(char *head, char kind, uint32_t whose, size_t n)
{
    char target[40], number[16];
    int t = snprintf(target, sizeof target, "/%c/%u/%zu", kind, whose, n), w = snprintf(number, sizeof number, "%u", whose);
    return (size_t)snprintf(head, 400, "%c\x86\x04%c%s\x01\x01" "a%c\x07x-whose%c%s", bare(kind) ? 0x82 : 0x83, t, target, 0x10, w, number);
}

/* ask: a request behind what is to go: its kind as the handler knows it, n octets of content there, back, or both. more: fields of its own besides, whole lines, however many (HTTP/1.1). */
static void ask(struct lane *l, char kind, size_t n, const char *more)
{
    uint32_t whose = ++numbers;
    size_t length = bare(kind) ? 0 : n, room = 400 + strlen(more);
    char *head = malloc(room);
    uint8_t *content = malloc(length + 1);
    if (head == NULL || content == NULL)
        unready("no room for a request");
    for (size_t i = 0; i < length; i++)
        content[i] = octet(whose, i);
    if (!l->two) {
        int k = snprintf(head, room, "%s /%c/%u/%zu HTTP/1.1\r\nHost: a\r\nx-whose: %u\r\n%s", bare(kind) ? "GET" : "POST", kind, whose, n, whose, more);
        if (!bare(kind))
            k += snprintf(head + k, room - (size_t)k, "Content-Length: %zu\r\n", length);
        k += snprintf(head + k, room - (size_t)k, "\r\n");
        put(l, head, (size_t)k);
        put(l, content, length);
    } else {
        uint32_t stream = 2 * (uint32_t)l->asks + 1;
        frame(l, 1, length == 0 ? 5 : 4, stream, head, head_of(head, kind, whose, n));
        for (size_t gone = 0; gone < length;) {
            size_t part = length - gone < 16384 ? length - gone : 16384;
            frame(l, 0, gone + part == length, stream, content + gone, part);
            gone += part;
        }
    }
    free(content);
    free(head);
    noted(l, kind, whose, kind == 'u' ? 0 : n);
}

/* spent: the lane's next stream is one whose answer nobody waits for, asked for frame by frame. Returns its number. */
static uint32_t spent(struct lane *l)
{
    noted(l, 0, 0, 0);
    l->answered++;
    return 2 * (uint32_t)l->asks - 1;
}

/* push: at most so many octets on their way. Returns how many went: none when the socket has no room, or nothing is to go. */
static size_t push(struct lane *l, size_t most)
{
    size_t n = l->out_n - l->out_gone < most ? l->out_n - l->out_gone : most;
    if (n == 0 || l->ended)
        return 0;
    ssize_t k = send(l->fd, l->out + l->out_gone, n, MSG_NOSIGNAL | MSG_DONTWAIT);
    if (k <= 0) {
        if (k < 0 && errno != EAGAIN && errno != EINTR)
            l->out_gone = l->out_n;             /* the server closed: what it said before is still read */
        return 0;
    }
    l->out_gone += (size_t)k;
    if (l->out_gone == l->out_n)
        l->out_gone = l->out_n = 0;
    return (size_t)k;
}

/* gone_wrong: an answer that is none of ours: for want of memory, where that was said to happen, or a broken rule. */
static void __attribute__((format(printf, 2, 3))) gone_wrong(struct lane *l, const char *format, ...)
{
    char what[300];
    va_list list;
    va_start(list, format);
    vsnprintf(what, sizeof what, format, list);
    va_end(list);
    if (!l->may_end)
        broken("HTTP/%s%s: %s, answer %d of %d", l->two ? "2" : "1.1", l->secure ? " over TLS" : "", what, l->answered + 1, l->asks);
    l->ended = 1;
}

/* digest_1: the HTTP/1.1 answers that came whole: each is the next request's, with its content and no other. */
static void digest_1(struct lane *l)
{
    while (!l->ended && l->in_at < l->in_n) {
        const uint8_t *from = l->in + l->in_at;
        size_t n = l->in_n - l->in_at, length = (size_t)-1;
        const uint8_t *end = memmem(from, n, "\r\n\r\n", 4);
        if (end == NULL)
            return;
        if (l->answered == l->asks) {
            gone_wrong(l, "octets behind the last answer");
            return;
        }
        if (n < 13 || memcmp(from, "HTTP/1.1 200 ", 13) != 0) {
            gone_wrong(l, "it begins \"%.*s\"", (int)(n < 40 ? n : 40), (const char *)from);
            return;
        }
        for (const uint8_t *line = from; line < end; line = (const uint8_t *)memchr(line, '\n', (size_t)(end + 2 - line)) + 1)
            if (strncasecmp((const char *)line, "content-length:", 15) == 0)
                length = strtoul((const char *)line + 15, NULL, 10);
        if (length != l->asked[l->answered].n) {
            gone_wrong(l, "it declares %zu octets and not %zu", length, l->asked[l->answered].n);
            return;
        }
        size_t head = (size_t)(end + 4 - from);
        if (n < head + length)
            return;
        long at = differs(from + head, length, l->asked[l->answered].whose, 0);
        if (at >= 0)
            gone_wrong(l, "its content is not its own from octet %ld of %zu on", at, length);
        l->in_at += head + length;
        l->answered++;
    }
}

/* headed: an answer's head read with the lane's table, as each has to be, in the order in which they come: a 200 with the fields that its request chose, or that the server's table is not ours. */
static void headed(struct lane *l, uint32_t stream, const uint8_t *block, size_t n)
{
    httpasm_field fields[40];
    uint8_t space[4000];
    httpasm_hpack_output output = { .fields = fields, .space = space, .space_size = sizeof space, .max_fields = 40 };
    int64_t read = httpasm_hpack_decode(l->decoder, block, n, &output);
    if (read != 0) {
        gone_wrong(l, "stream %u's head does not decode: %lld", stream, (long long)read);
        return;
    }
    int which = -1, j = 0;
    char room[200];
    for (uint32_t i = 0; i < output.count; i++) {
        const httpasm_field *field = &fields[i];
        if (i == 0 && (field->name_length != 7 || memcmp(field->name, ":status", 7) != 0 || field->value_length != 3 || memcmp(field->value, "200", 3) != 0))
            gone_wrong(l, "stream %u's head begins with %.*s: %.*s", stream, (int)field->name_length, (const char *)field->name, (int)field->value_length, (const char *)field->value);
        if (field->name_length < 4 || memcmp(field->name, "x-g", 3) != 0)
            continue;
        which = l->asked[stream / 2].kind == 'm' ? choice('g', l->asked[stream / 2].whose, j++) : -1;
        httpasm_field due = field_made('g', which < 0 ? 0 : which, room);
        if (which < 0 || field->name_length != due.name_length || memcmp(field->name, due.name, due.name_length) != 0 || field->value_length != due.value_length
            || memcmp(field->value, due.value, due.value_length) != 0)
            gone_wrong(l, "stream %u's field %d is %.*s of %u octets, which is not its own", stream, j, (int)field->name_length, (const char *)field->name, field->value_length);
    }
    if (l->asked[stream / 2].kind == 'm' && choice('g', l->asked[stream / 2].whose, j) >= 0)
        gone_wrong(l, "stream %u's head lacks its field %d", stream, j + 1);
}

/* be32: the four octets of a number as HTTP/2 has it. */
static uint32_t be32(const uint8_t *at)
{
    return (uint32_t)at[0] << 24 | (uint32_t)at[1] << 16 | (uint32_t)at[2] << 8 | at[3];
}

/* digest_2: the HTTP/2 frames that came whole: the answers' heads and contents in any order, each stream's its own request's. */
static void digest_2(struct lane *l)
{
    while (!l->ended && l->in_n - l->in_at >= 9) {
        const uint8_t *f = l->in + l->in_at;
        size_t n = (size_t)f[0] << 16 | (size_t)f[1] << 8 | f[2];
        if (l->in_n - l->in_at < 9 + n)
            return;
        uint8_t type = f[3], flags = f[4];
        uint32_t stream = ((uint32_t)f[5] << 24 | (uint32_t)f[6] << 16 | (uint32_t)f[7] << 8 | f[8]) & 0x7fffffff;
        f += 9;
        l->in_at += 9 + n;                      /* (f stays: nothing is added to `in` meanwhile) */
        if (type == 6 && !(flags & 1) && n == 8) {
            l->pings++;
            memcpy(l->ping, f, 8);
            if (l->silent)
                continue;
        }
        if (l->told && type == 3 && n == 4) {
            l->resets++;
            l->reset = stream;
            l->reset_code = be32(f);
            continue;
        }
        if (l->told && type == 5) {
            l->promises++;
            continue;
        }
        if (l->told && type == 7 && n >= 8) {
            l->goaways++;
            l->last_stream = be32(f);
            l->goaway_code = be32(f + 4);
            continue;
        }
        if (type == 4 || type == 6) {
            if (!(flags & 1))
                frame(l, type, 1, 0, f, type == 6 ? n : 0);     /* their ACKs */
            continue;
        }
        if (type == 8)
            continue;
        if (type > 1 || stream % 2 == 0 || stream / 2 >= (uint32_t)l->asks) {
            gone_wrong(l, "a frame of type %d on stream %u, of %zu octets, the first %02x %02x %02x %02x", type, stream, n, n > 3 ? f[0] : 0, n > 3 ? f[1] : 0, n > 3 ? f[2] : 0, n > 3 ? f[3] : 0);
            return;
        }
        uint32_t whose = l->asked[stream / 2].whose;
        char kind = l->asked[stream / 2].kind;
        size_t *came = &l->asked[stream / 2].came;
        if (kind == 0)
            continue;
        if (type == 1) {
            if (l->decoder != NULL)
                headed(l, stream, f, n);
            else if (*came != 0 || n == 0 || f[0] != 0x88)      /* (:status 200, the static table's eighth) */
                gone_wrong(l, "stream %u's head begins with %02x", stream, n == 0 ? 0 : f[0]);
        } else if (kind == 'm') {
            char text[1000];
            size_t said = text_of(whose, text);
            if (*came + n > said || memcmp(text + *came, f, n) != 0)
                gone_wrong(l, "stream %u's request came with other fields than it was sent with: the server read \"%.*s\"", stream, (int)(n < 200 ? n : 200), (const char *)f);
            *came += n;
        } else {
            long at = differs(f, n, whose, *came);
            if (at >= 0)
                gone_wrong(l, "stream %u's content is not its own from octet %zu on", stream, *came + (size_t)at);
            *came += n;
        }
        if (flags & 1) {
            if (*came != l->asked[stream / 2].n)
                gone_wrong(l, "stream %u's content ended after %zu octets of %zu", stream, *came, l->asked[stream / 2].n);
            l->answered++;
        }
    }
}

/* pull: at most so many octets of what came, opened and looked at. Returns how many came: none when nothing is there, or no more ever will (ended). */
static size_t pull(struct lane *l, size_t most)
{
    static uint8_t some[1 << 16];
    if (l->ended)
        return 0;
    if (most > sizeof some)
        most = sizeof some;
    if (l->secure && most > RAW - l->raw_n)
        most = RAW - l->raw_n;
    ssize_t k = recv(l->fd, some, most, MSG_DONTWAIT);
    if (k < 0 && (errno == EAGAIN || errno == EINTR))
        return 0;
    if (k <= 0) {
        l->ended = 1;
        return 0;
    }
    if (l->in_at == l->in_n)
        l->in_at = l->in_n = 0;
    if (!l->secure)
        append(&l->in, &l->in_n, &l->in_room, some, (size_t)k);
    else {
        size_t at = 0;
        memcpy(l->raw + l->raw_n, some, (size_t)k);
        l->raw_n += (size_t)k;
        while (at < l->raw_n) {
            httpasm_tls13_event event;
            int64_t used = httpasm_tls13_receive(l->engine, l->raw + at, l->raw_n - at, &event);
            if (used == 0)
                break;
            if (used < 0) {
                gone_wrong(l, "a record does not open, or an alert came: %u", event.alert);
                break;
            }
            at += (size_t)used;
            if (event.kind == HTTPASM_TLS_EVENT_CONNECTED)
                l->connected = 1;
            else if (event.kind == HTTPASM_TLS_EVENT_CLOSED)
                l->notified = 1;
            else if (event.kind == HTTPASM_TLS_EVENT_DATA)
                append(&l->in, &l->in_n, &l->in_room, event.data, event.length);
        }
        memmove(l->raw, l->raw + at, l->raw_n - at);
        l->raw_n -= at;
        if (!l->ended)
            seal(l);
    }
    if (l->two)
        digest_2(l);
    else
        digest_1(l);
    return (size_t)k;
}

/* done: whether every answer of a lane came. */
static int done(const struct lane *l)
{
    return l->answered == l->asks;
}

/* driven: a lane to where all is sent and every answer came. With may_end set its end will do as well: 1 when it was answered, 0 when it ended. */
static int driven(struct lane *l)
{
    long until = now() + PATIENCE * 1000;
    while (!done(l) || l->out_gone < l->out_n) {
        size_t moved = push(l, 1 << 20);
        moved += pull(l, 1 << 16);
        if (l->ended && !done(l)) {
            if (l->may_end)
                return 0;
            broken("HTTP/%s%s: the server ended a connection after %d answers of %d", l->two ? "2" : "1.1", l->secure ? " over TLS" : "", l->answered, l->asks);
        }
        if (l->ended)
            break;
        if (moved == 0) {
            struct pollfd p = { .fd = l->fd, .events = (short)(POLLIN | (l->out_gone < l->out_n ? POLLOUT : 0)) };
            poll(&p, 1, 100);
            if (now() > until)
                broken("HTTP/%s%s: nothing more came for %d s, after %d answers of %d", l->two ? "2" : "1.1", l->secure ? " over TLS" : "", PATIENCE, l->answered, l->asks);
        }
    }
    return 1;
}

/* sent: a part of what a lane has to send on its way: with a cut of 0 or more, all but so many of the last octets; with one below 0, so many of the first alone. Nothing that comes is read, so an answer
 * waits in the sockets, and what does not fit there with the server. */
static void sent(struct lane *l, long cut)
{
    long until = now() + PATIENCE * 1000;
    size_t less = cut >= 0 ? (size_t)cut : l->out_n - l->out_gone - (size_t)-cut;
    if (l->out_n - l->out_gone <= less || less > l->out_n)
        broken("a request of %zu octets cannot be cut at %ld", l->out_n - l->out_gone, cut);
    while (l->out_n - l->out_gone > less)
        if (push(l, l->out_n - l->out_gone - less) == 0) {
            pause_ms(1);
            if (now() > until)
                broken("the server took nothing for %d s", PATIENCE);
        }
}

/* unfolded: soon so many HTTP/2 connections have a state and no others: the rest were folded, and the blocks that they had are the allocator's again. */
static void unfolded(int expected)
{
    long until = now() + PATIENCE * 1000;
    while (states() != expected) {
        if (now() > until)
            broken("%d blocks of states are alive after %d s, where %d connections need theirs", states(), PATIENCE, expected);
        pause_ms(5);
    }
}

/* settled: soon so many buffers are alive and no others, and so many states, and stay it: what the connections hold, for a worker has given back what it kept by its second look. */
static void settled(int expected, int expected_states)
{
    long until = now() + PATIENCE * 1000;
    while (alive() != expected) {
        if (now() > until)
            broken("%d buffers are alive after %d s, where the connections hold %d (by size: %d %d %d %d %d, larger ones %d)", alive(), PATIENCE, expected,
                alive_of[0], alive_of[1], alive_of[2], alive_of[3], alive_of[4], alive_of[LARGER]);
        pause_ms(5);
    }
    unfolded(expected_states);
    pause_ms(REST * 3 / 2);
    if (alive() != expected || states() != expected_states)
        broken("%d buffers and %d states are alive a look later, where the connections hold %d and %d still", alive(), states(), expected, expected_states);
}

/* ---- The cases. */

/* switches: how often a thread has left its processor since it began, of its own accord ("voluntary_ctxt_switches") or for another one ("nonvoluntary_ctxt_switches"). */
static long switches(int tid, const char *which)
{
    char path[64], line[200];
    long n = -1;
    size_t length = strlen(which);
    snprintf(path, sizeof path, "/proc/self/task/%d/status", tid);
    FILE *file = fopen(path, "r");
    if (file == NULL)
        unready("no status of a worker's thread");
    while (n < 0 && fgets(line, sizeof line, file) != NULL)
        if (strncmp(line, which, length) == 0 && line[length] == ':')
            n = atol(line + length + 1);
    fclose(file);
    if (n < 0)
        unready("a worker's thread whose status does not say how often it left its processor");
    return n;
}

/* wakes: how often a thread went to sleep since it began, which is how often it was woken. */
static long wakes(int tid)
{
    return switches(tid, "voluntary_ctxt_switches");
}

/* ran: how long a thread ran since it began, in ms, as coarsely as the kernel says it (10 ms). One that polls without ever waiting is not woken, and runs. */
static long ran(int tid)
{
    char path[64], line[1000];
    unsigned long user, kernel;
    snprintf(path, sizeof path, "/proc/self/task/%d/stat", tid);
    FILE *file = fopen(path, "r");
    if (file == NULL || fgets(line, sizeof line, file) == NULL)
        unready("no times of a worker's thread");
    fclose(file);
    const char *behind = strrchr(line, ')');    /* (the name before it may have anything in it) */
    if (behind == NULL || sscanf(behind + 1, " %*c %*d %*d %*d %*d %*d %*u %*u %*u %*u %*u %lu %lu", &user, &kernel) != 2)
        unready("no times in a worker's stat");
    return (long)(user + kernel) * 1000 / sysconf(_SC_CLK_TCK);
}

/* unread: how many octets from a port of this machine wait to be read in this process' own TCP sockets. The library's are among them, so the test sees what is there for a worker and has not been looked at. */
static int unread(uint16_t port)
{
    int sum = 0;
    DIR *all = opendir("/proc/self/fd");
    if (all == NULL)
        unready("no list of what is open");
    for (struct dirent *entry; (entry = readdir(all)) != NULL;) {
        struct sockaddr_in peer = { 0 };
        socklen_t size = sizeof peer;
        int fd = atoi(entry->d_name), n;        /* (".", "..": 0, which is no socket of anyone's here, or not of that port) */
        if (getpeername(fd, (struct sockaddr *)&peer, &size) == 0 && peer.sin_family == AF_INET && ntohs(peer.sin_port) == port && ioctl(fd, FIONREAD, &n) == 0)
            sum += n;
    }
    closedir(all);
    return sum;
}

/* port_of: the port from which a server sees a lane come. */
static uint16_t port_of(const struct lane *l)
{
    struct sockaddr_in here;
    socklen_t size = sizeof here;
    if (getsockname(l->fd, (struct sockaddr *)&here, &size) != 0)
        unready("a client without a port");
    return ntohs(here.sin_port);
}

/* come: waits until more than n octets from a port are there to be read. The worker that is to read them has to stand still, or it reads them at once, and this waits in vain. */
static void come(uint16_t port, int n)
{
    for (long until = now() + PATIENCE * 1000; unread(port) <= n; pause_ms(1))
        if (now() > until)
            broken("no more than %d octets came, though they were sent", unread(port));
}

/* taken: waits until a worker has read all that a lane sent: nothing of it is on its way, and nothing waits in the server's socket. */
static void taken(const struct lane *l)
{
    long until = now() + PATIENCE * 1000;
    for (int going = 1;; pause_ms(1)) {
        if (ioctl(l->fd, TIOCOUTQ, &going) != 0)
            unready("a client's socket that does not say what is on its way");
        if (going == 0 && unread(port_of(l)) == 0)
            return;
        if (now() > until)
            broken("a worker does not read what a client sent");
    }
}

/* at_rest: waits until a worker's thread sleeps: it has looked at all that was sent to it before this call, over TCP and UDP, and has said what it had to. (On one machine a thread that sleeps is made ready to run
 * before the call that sent it something is over. A handler that waits would look the same: none does here.) */
static void at_rest(int tid)
{
    char path[64], line[1000];
    snprintf(path, sizeof path, "/proc/self/task/%d/stat", tid);
    for (long until = now() + PATIENCE * 1000;; pause_ms(1)) {
        FILE *file = fopen(path, "r");
        if (file == NULL || fgets(line, sizeof line, file) == NULL)
            unready("no state of a worker's thread");
        fclose(file);
        const char *behind = strrchr(line, ')');    /* (the name before it may have anything in it) */
        if (behind != NULL && behind[1] == ' ' && behind[2] == 'S')
            return;
        if (now() > until)
            broken("a worker does not come to rest");
    }
}

/* asleep: nothing is there for the workers to look at any more, so nothing wakes them, and they do not run. (The connections' idle timeout is a minute.) */
static void asleep(void)
{
    long woke[2], ran_for[2];
    for (int secure = 0; secure < 2; secure++) {
        woke[secure] = wakes(tids[secure]);
        ran_for[secure] = ran(tids[secure]);
    }
    pause_ms(REST * 3 / 2);
    for (int secure = 0; secure < 2; secure++) {
        if (wakes(tids[secure]) != woke[secure])
            broken("a worker with nothing to do woke up %ld times in %d ms", wakes(tids[secure]) - woke[secure], REST * 3 / 2);
        if (ran(tids[secure]) - ran_for[secure] > REST / 10)
            broken("a worker with nothing to do ran for %ld of %d ms", ran(tids[secure]) - ran_for[secure], REST * 3 / 2);
    }
}

/* idle: connections that were served and say nothing. */
static void idle(void)
{
    enum { MANY = 80 };
    struct lane *lanes[MANY];
    running = "idle connections";
    int before = made();
    long since = now();
    for (int i = 0; i < MANY; i++) {
        lanes[i] = opened(i & 1, i >> 1 & 1);
        ask(lanes[i], 'e', 300, "");
        driven(lanes[i]);
    }
    /* One worker serves one connection at a time: an input and an output, and over TLS as many for the records. A look in between may give some back that are asked for again. */
    int most = 8 * (1 + (int)((now() - since) / REST));
    if (made() - before > most)
        broken("%d connections, one after another, had %d buffers made for them, and not %d at the most", MANY, made() - before, most);
    if (alive() > 8)
        broken("%d buffers are alive for %d connections that say nothing", alive(), MANY);
    settled(0, 0);
    asleep();
    /* And each of them is as good as new. */
    for (int i = 0; i < MANY; i++) {
        ask(lanes[i], i % 3 == 0 ? 'e' : 'g', 5000, "");
        driven(lanes[i]);
        closed(lanes[i], i % 5 < 3);
    }
}

/* others: so many connections besides, of every kind, each with a few requests of its own: they take the worker's buffers and leave their octets in them. */
static void others(int many)
{
    static const size_t sizes[] = { 0, 1, 700, 16000, 21000, 70000 };
    for (int i = 0; i < many; i++) {
        struct lane *l = opened(i & 1, i >> 1 & 1);
        for (int k = 0; k < 3; k++)
            ask(l, "geu"[chance(3)], sizes[chance(6)], "");
        driven(l);
        closed(l, i % 3 == 0);
    }
}

/* begun: a connection in the middle of something: a request asked and cut (sent), after one that was answered, so that the handshake and the preface are over and what is cut is the request's own.
 *   buffers: so many the server is to hold for it; state: 1 when it has a stream, over HTTP/2: then its state as well. */
static struct lane *begun(int secure, int two, char kind, size_t n, long cut, int buffers, int state)
{
    struct lane *l = opened(secure, two);
    ask(l, 'g', 1, "");
    driven(l);
    ask(l, kind, n, "");
    sent(l, cut);
    l->holds = buffers;
    l->keeps = state;
    return l;
}

/* greeted: a connection over TLS of whose hello so many octets were sent. buffers: so many the server is to hold for it. */
static struct lane *greeted(size_t octets, int buffers)
{
    struct lane *l = opened(1, 0);
    if (octets != 0)
        sent(l, -(long)octets);
    l->holds = buffers;
    return l;
}

/* holding: connections in the middle of something, for as long as it lasts, while others are served. */
static void holding(void)
{
    running = "connections that hold something";
    answers_up_to(0);
    struct lane *lanes[] = {
        /* HTTP/1.1 in the clear. A head of which a part came: its first octet, some, all but the last. */
        begun(0, 0, 'g', 10, -1, 1, 0),
        begun(0, 0, 'g', 10, -20, 1, 0),
        begun(0, 0, 'g', 10, 1, 1, 0),
        /* A content of which nothing came, a half, all but an octet. */
        begun(0, 0, 'e', 5000, 5000, 1, 0),
        begun(0, 0, 'e', 5000, 2500, 1, 0),
        begun(0, 0, 'e', 5000, 1, 1, 0),
        /* A large one, whose input outgrew the buffer that has the fields' records: that one stays, for they are in it. */
        begun(0, 0, 'e', 300000, 100000, 2, 0),
        begun(0, 0, 'e', 1500000, 1, 2, 0),
        /* Requests that another thread answers later. */
        begun(0, 0, 'h', 0, 0, 1, 0),
        begun(0, 0, 'h', 9000, 0, 1, 0),
        begun(0, 0, 'h', 200000, 0, 2, 0),
        begun(0, 0, 'h', 100, 0, 1, 0),
        /* An answer that nobody reads. */
        begun(0, 0, 'g', BIGGEST, 0, 1, 0),
        /* HTTP/2: a frame of which a part came, a head's (no stream yet: its state is folded all the same), a content's. A request that waits for its answer is its stream's, not the connection's: it holds
         * nothing but the state. An answer that nobody reads is all framed: its stream has ended. */
        begun(0, 1, 'g', 10, 12, 1, 0),
        begun(0, 1, 'e', 16384, 9000, 1, 1),
        begun(0, 1, 'e', 20000, 3, 1, 1),
        begun(0, 1, 'h', 12000, 0, 0, 1),
        begun(0, 1, 'g', BIGGEST, 0, 1, 0),
        /* Over TLS a handshake holds its engine's memory, also before its client says a word, */
        greeted(0, 1),
        /* and the records' buffer once a part of its hello is there. */
        greeted(100, 2),
        /* After it a record of which a part came holds the records' buffer alone, */
        begun(1, 0, 'g', 10, -3, 1, 0),
        begun(1, 0, 'g', 10, 1, 1, 0),
        begun(1, 1, 'g', 10, 5, 1, 0),
        /* a content of which some records came and a part of one more the input as well; */
        begun(1, 0, 'e', 14000, 700, 2, 0),
        /* a request that is answered later its input alone, over HTTP/2 the state; */
        begun(1, 0, 'h', 3000, 0, 1, 0),
        begun(1, 1, 'h', 3000, 0, 0, 1),
        /* and an answer that nobody reads its octets, and the records made of the first of them. */
        begun(1, 0, 'g', BIGGEST, 0, 2, 0),
    };
    enum { MANY = sizeof lanes / sizeof lanes[0], WITH_ANOTHER = 11 };
    int holds = 0, keeps = 0;
    for (int i = 0; i < MANY; i++) {
        holds += lanes[i]->holds;
        keeps += lanes[i]->keeps;
    }
    ask(lanes[WITH_ANOTHER], 'e', 4000, "");    /* one more request behind one that waits: it lies in the same input */
    sent(lanes[WITH_ANOTHER], 0);
    others(120);
    settled(holds, keeps);
    answers_up_to(UINT32_MAX);
    for (int i = 0; i < MANY; i++) {
        driven(lanes[i]);
        ask(lanes[i], 'e', 2000, "");           /* and it goes on */
        driven(lanes[i]);
    }
    settled(0, 0);
    for (int i = 0; i < MANY; i++)
        closed(lanes[i], i & 1);
}

/* segments: how many segments with data a connection's client has got since it opened. */
static uint32_t segments(const struct lane *l)
{
    uint32_t info[64] = { 0 };                  /* the kernel's struct tcp_info: its tcpi_data_segs_in, 152 octets into it, which the C library's own did not know for years */
    socklen_t size = sizeof info;
    if (getsockopt(l->fd, IPPROTO_TCP, TCP_INFO, info, &size) != 0 || size < 160)
        unready("no TCP_INFO");
    return info[38];
}

/* kept_in: a worker's next request keeps it in the handler until let_go, and then until the thread that answers later has given all that it may from then on, the answers to requests with numbers up
 *   to `whose`. Returns the connection of that request. */
static struct lane *kept_in(int secure, uint32_t whose)
{
    struct lane *busy = opened(secure, 0);
    may_answer_next = whose;
    ask(busy, 'w', 10, "");
    long until = now() + PATIENCE * 1000;
    while (atomic_load(&gate) != ENTERED) {
        push(busy, 1 << 20);
        pull(busy, 1 << 16);
        pause_ms(1);
        if (now() > until)
            broken("the worker did not come to the request that keeps it");
    }
    return busy;
}

/* let_go: the worker that kept_in keeps goes on: with everything at once that came for it meanwhile. */
static void let_go(struct lane *busy)
{
    atomic_store(&gate, LET_GO);
    driven(busy);
    closed(busy, 1);
}

/* kept_busy: a worker is kept in its handler until the thread that answers later has given the answers to requests with numbers up to `whose`: all of them are there at once when the worker comes to
 *   them. meanwhile: a connection whose client leaves while the worker is kept, or NULL. */
static void kept_busy(int secure, uint32_t whose, struct lane *meanwhile)
{
    struct lane *busy = kept_in(secure, whose);
    if (meanwhile != NULL)
        closed(meanwhile, 0);
    let_go(busy);
}

/* gathered: a worker that is busy while another thread answers what it holds. */
static void gathered(int secure)
{
    enum { REQUESTS = 21, LARGE_ONES = 10, SINGLES = 6, PARTS = 3 };
    running = secure ? "answers that came at once, over TLS" : "answers that came at once";
    answers_up_to(numbers);
    /* Over HTTP/2 two connections with many requests each whose clients leave, one while they wait, one in the very turn in which its answers come, and one with large ones; some over HTTP/1.1 with one
     * each; and last, with the highest numbers, the connection that is looked at. */
    struct lane *leaves[2], *large, *single[SINGLES], *many, *gone;
    for (int i = 0; i < 2; i++) {
        leaves[i] = opened(secure, 1);
        for (int k = 0; k < REQUESTS; k++)
            ask(leaves[i], 'h', 100 + (size_t)k, "");
        put(leaves[i], "\0\0\4", 3);            /* (and a part of a frame, which lies unread in its input as it closes) */
        sent(leaves[i], 0);
    }
    large = opened(secure, 1);
    for (int k = 0; k < LARGE_ONES; k++)
        ask(large, 'h', 60000 + (size_t)k, "");
    gone = opened(secure, 0);
    ask(gone, 'h', 200, "");
    ask(gone, 'g', 200, "");                    /* (behind the one that waits, in the same buffer) */
    nobodys = numbers;
    for (int i = 0; i < SINGLES; i++) {
        single[i] = opened(secure, 0);
        ask(single[i], 'h', 3000, "");
    }
    many = opened(secure, 1);
    uint32_t others_end = numbers;
    for (int k = 0; k < REQUESTS; k++)
        ask(many, 'h', 100 + (size_t)k, "");
    long until = now() + PATIENCE * 1000;
    const int waiting = 3 * REQUESTS + LARGE_ONES + SINGLES + 1;
    while (held_up_to(UINT32_MAX) != waiting) {         /* (their handshakes, and the large ones' windows, want to be read) */
        struct lane *all[] = { leaves[0], leaves[1], large, many, gone };
        for (int i = 0; i < 5; i++)
            pull(all[i], 1 << 16), push(all[i], 1 << 20);
        for (int i = 0; i < SINGLES; i++)
            pull(single[i], 1 << 16), push(single[i], 1 << 20);
        pause_ms(1);
        if (now() > until)
            broken("%d requests wait for their answers, and not %d", held_up_to(UINT32_MAX), waiting);
    }
    at_rest(tids[secure]);
    pull(many, 1 << 16);                        /* (what the server had to say before) */
    closed(leaves[0], 0);
    closed(gone, 0);
    /* The large answers go as they come once there are 64 KiB of them, so the connection's output never holds them all, which would take a buffer of a megabyte. (Under epoll: io_uring sends at a
     * turn's end, and all of a batch is one turn's.) */
    int megabytes = made_of[3] + made_of[4];
    /* Its answers come in three parts, each while the worker is busy. The first two parts leave although others are owed still: nobody waits for those. */
    for (int part = 1; part <= PARTS; part++) {
        uint32_t before = segments(many);
        int answers_due = REQUESTS / PARTS * part;
        kept_busy(secure, others_end + (uint32_t)answers_due, part == 1 ? leaves[1] : NULL);
        until = now() + PATIENCE * 1000;
        while (many->answered < answers_due) {
            if (pull(many, 1 << 16) == 0)
                pause_ms(1);
            if (now() > until)
                broken("%d answers were given and %d of them came, while others are owed", answers_due, many->answered);
        }
        if (many->answered != answers_due)
            broken("%d answers came where %d were given", many->answered, answers_due);
        uint32_t came = segments(many) - before;
        if (came > 2)
            broken("%d answers that were there at once came in %u segments", REQUESTS / PARTS, came);
    }
    if (strcmp(backend, "epoll") == 0 && made_of[3] + made_of[4] != megabytes)
        broken("%d answers of 60,000 octets were gathered in a buffer of a megabyte or more", LARGE_ONES);
    driven(large);
    for (int i = 0; i < SINGLES; i++) {
        driven(single[i]);
        closed(single[i], 1);
    }
    closed(large, 1);
    closed(many, 1);
    answers_up_to(UINT32_MAX);
}

/* rings: how often this process' workers were rung and have not looked yet: what their eventfds hold. */
static long rings(void)
{
    long sum = 0;
    DIR *all = opendir("/proc/self/fdinfo");
    if (all == NULL)
        unready("no fdinfo");
    for (struct dirent *entry; (entry = readdir(all)) != NULL;) {
        char path[300], line[200];
        unsigned long count;
        snprintf(path, sizeof path, "/proc/self/fdinfo/%s", entry->d_name);
        FILE *file = fopen(path, "r");
        if (file == NULL)
            continue;                           /* (".", "..", and what was closed meanwhile) */
        while (fgets(line, sizeof line, file) != NULL)
            if (sscanf(line, "eventfd-count: %lx", &count) == 1)
                sum += (long)count;
        fclose(file);
    }
    closedir(all);
    return sum;
}

/* rung: whatever is posted to a worker that sleeps wakes it twice at the most until it runs again: the first two who post ring, and all who post after find that it was rung. (Why two and not one is what claims.c
 * shows: who posts must not wait for one thread that stands still before its write.) The worker does not run meanwhile here: it has one processor with this thread, which gives the answers, and as a batch thread it
 * takes that from nobody when it wakes. A busy machine may let it run all the same, and then the count says nothing, neither a high nor a low one. But then it has left the processor again by the time this thread
 * looks, and the kernel has counted that: so this tries until it did not run. */
static void rung(void)
{
    enum { MANY = 40, ATTEMPTS = 40, RINGS = 2 };
    running = "a sleeping worker for which many answers come";
    cpu_set_t any, one;
    const struct sched_param none = { 0 };
    if (sched_getaffinity(0, sizeof any, &any) != 0)
        unready("no processors");
    int shown = 0;
    for (int attempt = 0; attempt < ATTEMPTS && !shown; attempt++) {
        answers_up_to(numbers);
        struct lane *l = opened(0, 1);
        ask(l, 'g', 1, "");
        driven(l);
        int worker = tids[0];
        for (int k = 0; k < MANY; k++)
            ask(l, 'h', 50 + (size_t)k, "");
        sent(l, 0);
        for (long until = now() + PATIENCE * 1000; held_up_to(UINT32_MAX) != MANY; pause_ms(1))
            if (now() > until)
                broken("%d requests wait for their answers, and not %d", held_up_to(UINT32_MAX), MANY);
        CPU_ZERO(&one);
        CPU_SET(sched_getcpu(), &one);
        if (sched_setaffinity(0, sizeof one, &one) != 0 || sched_setaffinity(worker, sizeof one, &one) != 0 || sched_setscheduler(worker, SCHED_BATCH, &none) != 0)
            unready("no processor for two threads alone");
        at_rest(worker);                        /* (it has nothing to do) */
        httpasm_exchange *mine[MANY];
        pthread_mutex_lock(&held_lock);
        for (int i = 0; i < MANY; i++)
            mine[i] = held[i].exchange;
        held_count = 0;
        pthread_mutex_unlock(&held_lock);
        long left = wakes(worker) + switches(worker, "nonvoluntary_ctxt_switches"), before = rings();
        for (int i = 0; i < MANY; i++) {
            size_t length;
            const uint8_t *content = httpasm_exchange_body(mine[i], &length);
            if (httpasm_exchange_respond(mine[i], 200, NULL, 0, content, length) != 0)
                broken("a held request's answer was refused");
        }
        long times = rings() - before;
        shown = wakes(worker) + switches(worker, "nonvoluntary_ctxt_switches") == left;
        if (shown && (times < 1 || times > RINGS))
            broken("%d answers rang a worker that slept %ld times, where the first two wake it", MANY, times);
        if (sched_setscheduler(worker, SCHED_OTHER, &none) != 0 || sched_setaffinity(worker, sizeof any, &any) != 0 || sched_setaffinity(0, sizeof any, &any) != 0)
            unready("the processors are not given back");
        driven(l);
        closed(l, 1);
    }
    if (!shown)
        printf("buffers: %s: this machine is too busy to show how often a worker that sleeps is rung\n", backend);
    answers_up_to(UINT32_MAX);
}

/* crossed: clients over HTTP/2 that never wait for an answer before their next request, and every answer another server's: the worker hears of both all the time, in any order. */
static void crossed(void)
{
    enum { LANES = 8, REQUESTS = 500 };
    struct lane *lanes[LANES];
    running = "relayed answers between their clients' frames";
    for (int i = 0; i < LANES; i++)
        lanes[i] = opened(i & 1, 1);
    int asked = 0;
    long until = now() + 2 * PATIENCE * 1000;
    for (int left = LANES; left > 0;) {
        left = 0;
        for (int i = 0; i < LANES; i++) {
            struct lane *l = lanes[i];
            if (l->asks < REQUESTS && l->asks - l->answered < 40) {     /* (a stream's room at the server: a hundred at once) */
                ask(l, 'r', chance(4) == 0 ? 3000 : 20, "");
                asked++;
            }
            push(l, 1 << 16);
            pull(l, 1 << 16);
            if (l->ended)
                broken("the server ended a connection after %d answers of %d", l->answered, l->asks);
            left += l->asks < REQUESTS || !done(l);
        }
        if (now() > until)
            broken("nothing more came, after %d requests", asked);
    }
    for (int i = 0; i < LANES; i++)
        closed(lanes[i], 1);
}

/* overtaken: what crossed meets by luck, made to happen. Under io_uring a client's octets reach the connection's buffer as its read goes to the kernel, and are counted when the worker comes to that read's
 * completion. If it comes to another one first, and that brings a relayed answer for the same client, then it drives a connection whose buffer looks empty and is not, and has to leave it that buffer.
 * So both have to go to the kernel at once: the client's read, and before it the question whether there is something from the third server, when there is. The worker stands still for that,
 *   - first in a handler, while the client's next request and the first of two answers come: behind it, it hears of the request, and then reads that answer;
 *   - then behind that answer, while the second one comes over the same connection. Nobody says so, for the question that was open there was answered by the first. The worker asks again as it goes on, and
 *     reads for the client in the same call.
 * No time is guessed: each step waits for what it needs. (The worker's list of what to ask the kernel for is a stack, so what it heard of last goes first. Should that ever change, nothing would be overtaken here,
 * and the coverage gate says so: the look at U_RECV in ha_conn_rest is this case's.) Under epoll nothing comes between a read and its count, and all of it has to be answered just as well. */
static void overtaken(int secure)
{
    enum { SMALL = 100, NEXT = 3000 };
    running = secure ? "a relayed answer between a client's octets and their count, over TLS" : "a relayed answer between a client's octets and their count";
    struct lane *l = opened(secure, 1);
    ask(l, 's', SMALL, "");                     /* (the connection to the third server is there from here on, and has said all that it says at its beginning) */
    driven(l);
    answers_up_to(numbers);
    ask(l, 's', SMALL, "");
    uint32_t first = numbers;
    ask(l, 's', SMALL, "");
    uint32_t second = numbers;
    sent(l, 0);
    for (long until = now() + PATIENCE * 1000; held_up_to(UINT32_MAX) != 2; pause_ms(1))
        if (now() > until)
            broken("%d relayed requests wait for their answers, and not 2", held_up_to(UINT32_MAX));
    atomic_store(&stands_behind, first);
    struct lane *busy = kept_in(secure, first);
    ask(l, 'e', NEXT, "");
    sent(l, 0);
    come(port_of(l), NEXT);                     /* (more than its content: its head and the frames' are there as well) */
    answers_up_to(first);
    come(httpasm_server_port(origin), SMALL);
    atomic_store(&gate, LET_GO);
    for (long until = now() + PATIENCE * 1000; atomic_load(&gate) != ENTERED; pause_ms(1))
        if (now() > until)
            broken("the worker did not come to the first relayed answer");
    answers_up_to(second);
    come(httpasm_server_port(origin), SMALL);
    atomic_store(&stands_behind, 0);
    let_go(busy);
    driven(l);
    closed(l, 1);
    answers_up_to(UINT32_MAX);
}

/* steady: large messages one after another. */
static void steady(void)
{
    running = "large messages one after another";
    int before = made(), asked = 0;
    long since = now();
    for (int secure = 0; secure < 2; secure++)
        for (int two = 0; two < 2; two++) {
            struct lane *l = opened(secure, two);
            for (int i = 0; i < 10; i++) {
                ask(l, 'g', 1 << 20, "");
                driven(l);
                ask(l, 'u', two ? 60000 : 300000, "");
                driven(l);
                asked += 2;
            }
            closed(l, 1);
        }
    /* Each server has some for its inputs, its outputs, its records and its larger ones; what a worker did not need for a second it asks for again. */
    int most = 16 * (1 + (int)((now() - since) / REST));
    if (made() - before > most)
        broken("%d requests had %d buffers made for them, and not %d at the most", asked, made() - before, most);
}

/* kept: ten connections in the middle of a request at once, again and again, and behind the first of their ends an answer beside the other nine: between two looks of the worker's all of these buffers were needed at
 * one moment, so none of them goes, and none has to be made anew. Beside them lie six of a megabyte, which nobody needs: more than one turn gives back, so that a look at them ends in a later turn, where the ten were
 * looked at already. */
static void kept(void)
{
    enum { AT_ONCE = 10, ROUNDS = 9, LARGE = 6 };
    running = "buffers that are needed again within a second";
    for (int again = 0;; again++) {
        int before = 0;
        long longest = 0, last = 0;
        struct lane *large[LARGE];
        for (int i = 0; i < LARGE; i++)
            large[i] = begun(0, 0, 'u', 1000000, 1000, 1, 0);
        for (int i = 0; i < LARGE; i++)
            taken(large[i]);
        for (int i = 0; i < LARGE; i++) {
            driven(large[i]);
            closed(large[i], 1);
        }
        for (int round = 0; round < ROUNDS; round++) {
            struct lane *lanes[AT_ONCE];
            for (int i = 0; i < AT_ONCE; i++)
                lanes[i] = begun(0, 0, 'e', 3000, 1000, 1, 0);
            for (int i = 0; i < AT_ONCE; i++)
                taken(lanes[i]);
            /* The moment comes between here and the first answer's end. From before one to behind the next is the longest that a worker may have gone without all of them. */
            long here = now();
            driven(lanes[0]);
            if (round == 0)
                before = made();
            else if (now() - last > longest)
                longest = now() - last;
            last = here;
            for (int i = 0; i < AT_ONCE; i++) {
                driven(lanes[i]);
                closed(lanes[i], 1);
            }
            pause_ms(REST / 4);
        }
        /* (A machine that was busy elsewhere for so long that a worker looked twice in between says nothing: once more.) */
        if (longest < REST * 9 / 10) {
            if (made() != before)
                broken("%d buffers were made anew in %d rounds that need %d at once", made() - before, ROUNDS, AT_ONCE);
            return;
        }
        if (again == 5) {
            printf("buffers: %s: this machine is too busy to show that a worker keeps what it needs\n", backend);
            return;
        }
    }
}

/* frames: HTTP/2's largest frames, one after another, whole ones and cut ones. (From its second request on: what comes with the preface is read into a buffer that was borrowed for HTTP/1.1, whose
 * first octets are the fields' records' place, and a frame of the largest size does not fit behind them.) */
static void frames(void)
{
    running = "HTTP/2's largest frames";
    int larger = 0;
    for (int c = 1; c <= CLASSES; c++)
        larger -= atomic_load(&made_of[c]);
    for (int i = 0; i < 6; i++) {
        struct lane *l = opened(0, 1);
        ask(l, 'g', 1, "");
        driven(l);
        ask(l, 'u', 3 * 16384, "");
        if (i > 0)
            while (l->out_gone < l->out_n) {
                push(l, 4000 * (size_t)i);
                pause_ms(1);
            }
        driven(l);
        closed(l, 1);
    }
    for (int c = 1; c <= CLASSES; c++)
        larger += atomic_load(&made_of[c]);
    if (larger != 0)
        broken("frames of 16,384 octets had %d larger buffers made for them", larger);
}

/* closing: a connection that the server closes behind an answer, while its client talks on: it is answered, and what comes then is thrown away. */
static void closing(void)
{
    static uint8_t noise[100000];
    running = "a client that talks on where the server closes";
    for (int secure = 0; secure < 2; secure++) {
        struct lane *l = opened(secure, 0);
        ask(l, 'g', 3000, "Connection: close\r\n");
        driven(l);
        append(&l->out, &l->out_n, &l->out_room, noise, sizeof noise);  /* (over TLS too: no records any more) */
        long until = now() + PATIENCE * 1000;
        while (l->out_gone < l->out_n && now() < until)
            if (push(l, 7000) == 0)
                pause_ms(1);
        while (!l->ended && now() < until)
            if (pull(l, 1 << 16) == 0)
                pause_ms(1);
        if (!l->ended)
            broken("the server did not close it");
        closed(l, 1);
    }
}

/* restarted: a server ends and starts again: its worker's buffers went with it, so the next one has to ask for each. */
static void restarted(int secure)
{
    httpasm_server_stop(servers[secure]);
    if (httpasm_server_start(servers[secure]) != 0)
        unready("the server again");
    ports[secure] = httpasm_server_port(servers[secure]);
}

/* without_memory: every buffer that one connection asks for refused in its turn: the first of them, the second, and so on until it asks for no more. Over TLS one of them must not matter, the one of
 * four records that a large answer is sealed into: a smaller one does. field: so many octets has one field more of its requests (HTTP/1.1), 0 for none: more than FIRST, and their heads outgrow the
 * first buffer.
 *   Returns how many there were. */
static int without_memory(int secure, int two, size_t field)
{
    static char name[100], more[2 * FIRST];
    int met = 0, survived = 0;
    if (field + 20 > sizeof more)
        unready("no room for such a field");
    more[0] = 0;
    if (field != 0) {
        int k = snprintf(more, sizeof more, "x-more: ");
        memset(more + k, 'a', field);
        memcpy(more + k + field, "\r\n", 3);
    }
    with_states = 1;
    for (int k = 0;; k++) {                     /* (an answer that came whole is not enough: a connection that closes sends what it can of it) */
        snprintf(name, sizeof name, "no memory for buffer %d of a connection over HTTP/%s%s%s", k + 1, two ? "2" : "1.1", secure ? " and TLS" : "", field != 0 ? " with long heads" : "");
        running = name;
        restarted(secure);
        refused = 0;
        left_alone = k;
        refusing = 1;
        struct lane *l = opened(secure, two);
        l->may_end = 1;
        ask(l, 'e', 30000, more);
        int whole = driven(l);
        refusing = 0;
        int was = refused;
        if (whole && was != 0) {
            ask(l, 'g', 100, more);
            whole = driven(l);
        }
        if (field != 0 && !secure && k == 1 && (l->in_n - l->in_at < 13 || memcmp(l->in + l->in_at, "HTTP/1.1 503 ", 13) != 0))
            broken("a head that found no larger buffer was not answered with a 503");
        closed(l, 0);
        if (was == 0 && !whole)
            broken("it was not answered, and nothing was refused");
        if (k == 0 && whole)
            broken("it was answered without a buffer to read into");
        l = opened(secure, two);                /* the worker goes on */
        ask(l, 'e', 30000, "");
        driven(l);
        closed(l, 0);
        refused = 0;
        if (was == 0) {
            if (secure && survived == 0)
                broken("each of the %d refused ended it: no smaller buffer was taken for its answer's records", met);
            with_states = 0;
            return met;
        }
        met++;
        survived += whole;
    }
}

/* mixed: tens of connections at once, their octets cut anywhere, in any order, some of them gone in the middle. */
static void mixed(void)
{
    enum { LANES = 40 };
    static const size_t sizes[] = { 0, 1, 130, 5000, 16200, 16384, 16500, 20400, 40000, 65000, 70000, 300000 }, pieces[] = { 1, 9, 100, 1500, 16384, 70000, 1 << 20 };
    struct lane *lanes[LANES];
    size_t vanishes[LANES];
    int left = LANES, still = 0;
    running = "connections all at once";
    for (int i = 0; i < LANES; i++) {
        lanes[i] = opened(i & 1, i >> 1 & 1);
        int asks = 1 + (int)chance(12);
        for (int k = 0; k < asks; k++) {
            char kind = "ggeehhu"[chance(7)];
            size_t n = sizes[chance(12)];
            if (kind != 'g' && lanes[i]->two && n > 65000)
                n = 65000;                      /* (a stream's first window) */
            ask(lanes[i], kind, n, "");
        }
        vanishes[i] = i % 7 == 6 ? 1 + chance(200000) : 0;      /* it goes after so many octets */
    }
    while (left > 0) {
        int i = (int)chance(LANES);
        struct lane *l = lanes[i];
        if (l == NULL)
            continue;
        size_t moved = push(l, 1 + chance((uint32_t)pieces[chance(7)]));
        if (vanishes[i] != 0 && (vanishes[i] = vanishes[i] > moved ? vanishes[i] - moved : 0) == 0) {
            closed(l, 0);
            lanes[i] = NULL;
            left--;
            continue;
        }
        moved += pull(l, 1 + chance((uint32_t)pieces[chance(7)]));
        if (done(l) && l->out_gone == l->out_n) {
            closed(l, i & 4);
            lanes[i] = NULL;
            left--;
            still = 0;
        } else if (l->ended)
            broken("HTTP/%s%s: the server ended a connection after %d answers of %d", l->two ? "2" : "1.1", l->secure ? " over TLS" : "", l->answered, l->asks);
        if (moved != 0)
            still = 0;
        else if (++still > 4 * LANES) {
            if (still > PATIENCE * 10000)
                broken("nothing moves any more, with %d connections left", left);
            struct timespec moment = { 0, 100000 };
            nanosleep(&moment, NULL);
        }
    }
}

/* arrived: all that a lane has to send so far is with the server, over TLS behind the handshake. */
static void arrived(struct lane *l)
{
    long until = now() + PATIENCE * 1000;
    while ((l->secure && !l->connected) || l->out_gone < l->out_n) {
        if (push(l, 1 << 20) + pull(l, 1 << 16) == 0)
            pause_ms(1);
        if (now() > until)
            broken("what a client said first did not get through");
    }
}

/* seen_out: the server is to end a lane, and what it says before that is read to its end. */
static void seen_out(struct lane *l, const char *why)
{
    long until = now() + PATIENCE * 1000;
    while (!l->ended) {
        if (push(l, 1 << 20) + pull(l, 1 << 16) == 0)
            pause_ms(1);
        if (now() > until)
            broken("%s: the server did not end the connection", why);
    }
}

/* said_goodbye: a lane heard GOAWAY so many times, the last one with this stream and this error, and where the server has ended it a close_notify behind that. */
static void said_goodbye(const struct lane *l, uint32_t times, uint32_t stream, uint32_t code, const char *why)
{
    if (l->goaways != times || l->last_stream != stream || l->goaway_code != code)
        broken("%s: %u GOAWAYs, the last with stream %u and error %u, where %u were due, the last with %u and %u", why, l->goaways, l->last_stream, l->goaway_code, times, stream, code);
    if (l->secure && l->ended && !l->notified)
        broken("%s: a connection over TLS ended without a close_notify", why);
}

/* stopping, destroying: threads that stop a server, or end it for good, while the clients still talk to it. */
static void *stopping(void *server)
{
    ours = 1;
    httpasm_server_stop(server);
    return NULL;
}

static void *destroying(void *server)
{
    ours = 1;
    httpasm_server_destroy(server);
    return NULL;
}

/* taken_up: connections over HTTP/1.1 that were served before send all of a request but its last octets, one after another, until every buffer is held by one of them: the worker has none left to
 * lend, and must make the next one. The worker's buffers alone may be alive, and none may be held.
 *   Returns how many of the many lanes hold one now: each has an answer to come, once the rest is sent (driven). */
static int taken_up(struct lane **lanes, int many)
{
    int held = 0;
    /* Each has had its octets read before anybody counts, and its worker rests. (Until 2026-12-29 one that was made meant that none had been left; but a worker that reads from several connections in one turn makes some
     * before it needs them, and then this went on while the last octets were still on their way.) */
    do {
        if (held == many)
            broken("%d buffers are alive, where %d connections in the middle of a request hold one each", alive(), held);
        ask(lanes[held], 'g', 100, "");
        sent(lanes[held], 10);
        taken(lanes[held]);
        at_rest(tids[lanes[held++]->secure]);
    } while (alive() != held);
    return held;
}

/* scarce: other connections have all the buffers that a worker keeps, and there is no memory for one more. A connection by itself never meets that in these places (without_memory), for there it finds
 * the buffer that it gave back a moment ago. */
static void scarce(void)
{
    enum { OTHERS = 12, LINGER = 2000 /* ms: so long the server discards what comes behind its last answer (HA_LINGER_MS) */ };
    struct lane *others[OTHERS], *l;
    for (int what = 0, again = 0; what < 3; ) {
        static const char *const names[3] = { "no memory to discard into", "no memory for what a record has in it", "no memory for a promise" };
        int secure = what == 1, held;
        running = names[what];
        restarted(0);
        restarted(1);
        for (int i = 0; i < OTHERS; i++) {
            others[i] = opened(secure, 0);
            ask(others[i], 'g', 1, "");
            driven(others[i]);
        }
        refused = 0;
        if (what == 0) {
            /* The server has said its last word on this connection and waits for its client's end. What comes meanwhile it must read, or the worker would come back to it for good, and its end would be
             * a reset; but nobody wants it, so it goes nowhere. (Until 2026-12-28 it went into a buffer: without one the connection ended at once.) */
            l = opened(0, 0);
            long since = now();
            ask(l, 'g', 3000, "Connection: close\r\n");
            driven(l);
            held = taken_up(others, OTHERS);
            refusing = 1;
            append(&l->out, &l->out_n, &l->out_room, "more", 4);
            push(l, 4);
            shutdown(l->fd, SHUT_WR);
            struct pollfd p = { .fd = l->fd };  /* (the end of both ways is told unasked, and so is a reset, which it would be if anybody had left the four octets unread) */
            while ((p.revents & (POLLHUP | POLLERR)) == 0 && now() - since < 2 * LINGER)
                poll(&p, 1, 10);
            int in_order = (p.revents & (POLLHUP | POLLERR)) == POLLHUP;
            if (refused != 0)
                broken("it asked for %d buffers", refused);
            /* (A machine that was busy elsewhere for two seconds says nothing, for the server may have gone before the octets came: once more.) */
            if (!in_order && ++again < 5) {
                refusing = 0;
                for (int i = 0; i < OTHERS; i++)
                    closed(others[i], 0);
                closed(l, 0);
                continue;
            }
            if (!in_order)
                broken("a connection that only discards what comes did not end with its client");
            refusing = 0;                       /* (nobody asked: the others find what they ask for) */
        } else if (what == 1) {
            /* The record gets a buffer, and the request in it none: nobody will ever read that, so the connection ends, with a close_notify. */
            l = opened(1, 0);
            ask(l, 'g', 1, "");
            driven(l);
            held = taken_up(others, OTHERS);
            left_alone = 1;
            refusing = 1;
            l->may_end = 1;
            ask(l, 'e', 100, "");
            if (driven(l))
                broken("it was answered without a buffer to read into");
            if (refused != 1 || !l->notified)
                broken("%d buffers were refused, and a close_notify %s", refused, l->notified ? "came" : "did not come");
        } else {
            /* The request gets a buffer, and the promise none: the handler hears of it, and the request is answered. */
            l = opened(0, 1);
            l->told = 1;
            ask(l, 'p', 100, "");
            driven(l);
            for (long until = now() + PATIENCE * 1000; l->resets == 0; pause_ms(1)) {
                pull(l, 1 << 16);
                if (now() > until)
                    broken("a promise that nobody answers was not taken back");
            }
            held = taken_up(others, OTHERS);
            left_alone = 1;
            refusing = 1;
            ask(l, 'p', 100, "");
            driven(l);
            ask(l, 'g', 100, "");
            driven(l);
            if (refused != 1 || l->promises != 1 || l->resets != 1)
                broken("%d buffers were refused; %u pushes were promised and %u taken back, where one had memory", refused, l->promises, l->resets);
        }
        closed(l, 0);
        for (int i = 0; i < OTHERS; i++) {      /* those that hold a buffer go on, and the rest of them are as they were */
            if (i >= held)
                ask(others[i], 'g', 100, "");
            driven(others[i]);
            closed(others[i], 1);
        }
        what++;
    }

    /* A stop, with connections over TLS that idle, when no buffer is left at all: they end without a word. HTTP/2's gets one for the stop's notice, and none for the records that would carry it. */
    for (int two = 0; two < 2; two++) {
        running = two ? "no memory for an HTTP/2 connection's last words over TLS" : "no memory for an HTTP/1.1 connection's last words over TLS";
        restarted(0);
        restarted(1);
        l = opened(1, two);
        l->told = 1;
        ask(l, 'g', 5, "");
        driven(l);
        for (long until = now() + PATIENCE * 1000; alive() != 0; pause_ms(5))
            if (now() > until)
                broken("%d buffers are alive, and nobody holds one", alive());
        refused = 0;
        left_alone = two;
        refusing = 1000;
        httpasm_server_stop(servers[1]);
        refusing = 0;
        seen_out(l, "a stop without memory");
        if (l->notified || l->goaways != 0)
            broken("a connection that had no buffer for it said goodbye");
        if (refused != 1 + two)                 /* HTTP/2's asked for one for the notice, and once more as it closed */
            broken("%d buffers were refused, and not %d", refused, 1 + two);
        closed(l, 0);
        if (httpasm_server_start(servers[1]) != 0)
            unready("the server again");
        ports[1] = httpasm_server_port(servers[1]);
    }
}

/* cut_short: requests that two clients pipelined and a ring handed over together (connection.asm, struc ahead), of which the first one's answer finds no memory in the output. Nothing may follow it, so the
 * connection ends in its place, while this program has the others still. Then
 *   the first client's others are answered. That goes nowhere, and the connection does not take it for a new beginning: it lingers for two seconds from its end on (HA_LINGER_MS), as any, and does not
 *   idle for a minute;
 *   the second's are not, before it is gone. It had sent more while all three were out: that stays in the socket for as long as a request's memory is in use (C_HELD). Once nothing is to be read any more
 *   it is thrown away, though the others are out still: a socket that is closed with octets unread resets the connection, and a reset takes along what the client has not read yet.
 * uring: the backend. */
static void cut_short(int uring)
{
    enum { CLIENTS = 2, TOGETHER = 3, LINGER = 2000 /* ms */ };
    running = "a pipeline whose first answer finds no memory";
    httpasm_server_options options = { .ring_slots = 16, .workers = 1, .address4 = htonl(INADDR_LOOPBACK), .flags = uring ? HTTPASM_SERVER_URING : 0 };
    int error = 0;
    httpasm_server *ringed = httpasm_server_create(&options, &error);
    if (ringed == NULL || httpasm_server_start(ringed) != 0)
        unready("a server with a ring");
    static const char asks[] = "GET /1 HTTP/1.1\r\nHost: a\r\n\r\nGET /2 HTTP/1.1\r\nHost: a\r\n\r\nGET /3 HTTP/1.1\r\nHost: a\r\n\r\n";
    struct sockaddr_in to = { .sin_family = AF_INET, .sin_port = htons(httpasm_server_port(ringed)), .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    struct timeval patience = { .tv_sec = PATIENCE };
    int fds[CLIENTS];
    httpasm_ring_entry taken[CLIENTS][TOGETHER];
    for (int i = 0; i < CLIENTS; i++) {
        fds[i] = socket(AF_INET, SOCK_STREAM, 0);
        if (fds[i] < 0 || setsockopt(fds[i], SOL_SOCKET, SO_RCVTIMEO, &patience, sizeof patience) != 0 || connect(fds[i], (struct sockaddr *)&to, sizeof to) != 0
            || send(fds[i], asks, sizeof asks - 1, MSG_NOSIGNAL) != (ssize_t)sizeof asks - 1)
            unready("a client of the server with a ring");
        int n = httpasm_ring_take(ringed, 0, taken[i], TOGETHER, PATIENCE * 1000);
        if (n != TOGETHER)
            broken("%d of %d requests that came in one send were handed over", n, TOGETHER);
    }
    if (send(fds[1], "more", 4, MSG_NOSIGNAL) != 4)
        unready("the second client's rest did not go");
    pause_ms(50);                               /* (the worker meets it, and leaves it; on a busy machine perhaps not yet, and then this run shows less) */

    long since = now();
    for (int i = 0; i < CLIENTS; i++) {
        refused = 0;
        left_alone = 0;
        refusing = 1;                           /* the larger buffer that the worker needs for this answer */
        if (httpasm_exchange_respond(taken[i][0].exchange, 200, NULL, 0, answers[0], 30000) != 0)
            broken("the first answer was not taken");
        char octet;
        ssize_t came = recv(fds[i], &octet, 1, 0);
        if (came != 0 || refused != 1)
            broken("%d buffers were refused, and then came %s", refused, came > 0 ? "an answer" : came == 0 ? "the end" : "no end, or a reset");
    }

    pause_ms(LINGER / 4);
    for (int k = TOGETHER - 1; k > 0; k--)      /* one with a block of its own, and one that lies beside its request */
        if (httpasm_exchange_respond(taken[0][k].exchange, 200, NULL, 0, answers[0], k == 1 ? 100 : 30000) != 0)
            broken("answer %d, which goes nowhere, was not taken", k + 1);
    while (send(fds[0], "x", 1, MSG_NOSIGNAL) == 1) {   /* (thrown away while the connection lingers, refused once it is gone) */
        if (now() - since > PATIENCE * 1000 / 2)
            broken("the connection is still there %ld ms after its end", now() - since);
        pause_ms(20);
    }
    if (now() - since < LINGER - 50)            /* (its time began behind `since`; the worker's clock goes in steps) */
        broken("the connection was gone %ld ms after its end: a late answer took the rest of its time", now() - since);

    pause_ms(LINGER / 4);                       /* (the second one's time ended a moment behind the first one's) */
    struct pollfd p = { .fd = fds[1] };
    poll(&p, 1, 0);
    if (p.revents & POLLERR)
        broken("a connection's end became a reset: what its client had sent was left unread");
    for (int k = TOGETHER - 1; k > 0; k--)
        if (httpasm_exchange_respond(taken[1][k].exchange, 200, NULL, 0, answers[0], k == 1 ? 100 : 30000) != 0)
            broken("answer %d to a client that is gone was not taken", k + 1);
    for (int i = 0; i < CLIENTS; i++)
        close(fds[i]);
    httpasm_server_stop(ringed);
    httpasm_server_destroy(ringed);
}

/* listened: all that a worker has to say to a client of its own accord was read: nothing waits in the client's socket. */
static void listened(struct lane *l)
{
    at_rest(tids[l->secure]);
    while (pull(l, 1 << 16) != 0) { }
}

/* met: a new connection that was served once. */
static struct lane *met(int secure, int two)
{
    struct lane *l = opened(secure, two);
    ask(l, 'g', 1, "");
    driven(l);
    return l;
}

/* still: the library's clock stands from here on, but for what the handlers say that they take; or it goes again. */
static void still(int stands)
{
    struct timespec here;
    clock_gettime(CLOCK_MONOTONIC, &here);
    atomic_store(&took, 0);
    atomic_store(&stands_at, stands ? here.tv_sec * 1000000000LL + here.tv_nsec : 0);
}

/* What makes a round of `together`. */
struct round {
    int waves[WAVES];           /* so many requests come with each wave; */
    size_t head, answer;        /* so many octets more has each of them, and so many (and as many as came before it) its answer; */
    int takes[COMPANY];         /* us: and so long takes the handler that is called first, second, ... */
};

/* at_once: one round, for a worker that has just begun: it stands still in a handler until the first wave's requests are there, and in the last handler of each wave until the next one's are. No answer is read before
 * all handlers were called, for they look whether it is there. Nor does the client that keeps the worker leave before, for that would be one more event of some turn. */
static void at_once(int secure, const struct round *round)
{
    static char more[16384];
    struct lane *lanes[COMPANY];
    int many = 0;
    for (int w = 0; w < WAVES; w++)
        many += round->waves[w];
    if (many > COMPANY || round->head + 20 > sizeof more)
        unready("no room for such a round");
    restarted(secure);
    for (int i = 0; i < many; i++)
        lanes[i] = met(secure, i & 1);
    for (int i = 0; i < many; i++)
        listened(lanes[i]);
    struct lane *busy = kept_in(secure, numbers);
    memset(&company, 0, sizeof company);
    company.looks = strcmp(backend, "epoll") == 0;
    company.first = numbers + 1;
    company.many = many;
    company.wave = -1;
    company.busy = 1;                           /* (the one that keeps the worker) */
    memcpy(company.waves, round->waves, sizeof company.waves);
    memcpy(company.takes, round->takes, sizeof company.takes);
    for (int i = 0; i < many; i++) {
        company.clients[i] = lanes[i]->fd;
        company.ports[i] = port_of(lanes[i]);
        company.answers[i] = round->answer + (size_t)i;
    }
    for (int w = 0, i = 0; i < many; w++) {
        for (int end = i + round->waves[w]; i < end; i++) {
            more[0] = 0;
            if (round->head != 0 && lanes[i]->two)      /* (a frame of a type that nobody knows, which the server has to pass over: RFC 9113 4.1) */
                frame(lanes[i], 0xee, 0, 0, memset(more, 0, sizeof more), round->head);
            else if (round->head != 0) {
                int k = snprintf(more, sizeof more, "x-more: ");
                memset(more + k, 'a', round->head);
                memcpy(more + k + round->head, "\r\n", 3);
            }
            ask(lanes[i], 'v', company.answers[i], more);
            company.asks[i] = lanes[i]->out_n - lanes[i]->out_gone;
            sent(lanes[i], 0);
            come(company.ports[i], (int)company.asks[i] - 1);
        }
        atomic_store(&gate, LET_GO);
        for (long until = now() + 2 * PATIENCE * 1000; i < many ? atomic_load(&gate) != ENTERED : atomic_load(&company.served) != many; pause_ms(1))
            if (now() > until)
                broken("%d handlers ran for %d requests", atomic_load(&company.served), i);
    }
    driven(busy);
    closed(busy, 1);
    for (int i = 0; i < many; i++) {
        driven(lanes[i]);
        closed(lanes[i], 1);
    }
}

/* together: requests that are all there when the worker comes to them, each over a connection of its own, HTTP/1.1's and HTTP/2's by turns. What they find as they are served is looks_round's to say; and that each is
 * answered, this one's. Behind each round: how many the worker reads, serves and sends at a time. */
static void together(int secure)
{
    enum { LONG = 15800 /* octets: nine are more than PORTION_OCTETS */ };
    static const struct round rounds[] = {
        { { 12, 12, 12 }, 0, 100, { 0 } },                                                          /* quick ones. The longer the worker is busy, the larger its portions: 5, 5, 2; 7, 5; 9, 3 */
        { { 12, 2, 12, 1, 9 }, 0, 100, { [26] = 700 } },                                            /* A turn with two changes nothing; one with a single request begins anew, and nobody looks how long that takes: 5, 5, 2; 2; 7, 5; 1; 4, 4, 1 */
        { { 12, 12 }, 0, 100, { 40, 40, 40, 40, 40, 40, 40, 40, 40, 40, 40, 40, 40, 40, 40, 40, 40, 40, 40, 40, 40, 40, 40, 40 } },    /* handlers of 40 us, once the worker knows of them: 5, 4, 3; 4, 4, 3, 1 */
        { { 12, 12 }, 0, 100, { [2] = 5000 } },                                                     /* One that is slow: the answers before it leave behind it, and then each goes by itself until that is half forgotten, which those that go alone help with: 3, 2, seven alone; two at a time */
        { { 12, 12 }, 0, 100, { 400, 300, 300, [12] = 500, 499, 0, 1 } },                           /* three that take a millisecond together, and three that take a microsecond less: 3 of 5; 3 of 3 */
        { { 12, 12 }, 0, 50000, { 0 } },                                                            /* large answers: three at a time at the most */
        { { 1, 47 }, LONG, 100, { 0 } },                                                            /* long requests: one that is the only one of its turn, and then nine are read before they are served, where ten quick ones would be. The first one's octets do not count for those */
        { { 12, 12, 12, 12 }, LONG, 50000, { [39] = 600, 500 } },                                   /* all of the bounds at once: of those nine 3, 2, 3 and 1 */
        { { 12, 12 }, 0, 100, { [11] = 160 } },                                                     /* where one more would make the waits just what they are worth, it does not join: 5, 5 and 2 of the second wave, not 6 and 6 */
    };
    running = secure ? "requests that come at once, over TLS" : "requests that come at once";
    still(1);
    for (size_t what = 0; what < sizeof rounds / sizeof *rounds; what++)
        at_once(secure, &rounds[what]);
    still(0);
    answers_up_to(UINT32_MAX);                  /* (which kept_in's handler had set to less) */
}

/* few_buffers: more requests at once than a worker has buffers for, or can get: it serves those that it could read, and then reads on. (Under epoll. With io_uring a read that finds no buffer ends its connection, as
 * one does under epoll that is the only one of its turn: without_memory.) With one more from time to time, until a portion has all that it needs. */
static void few_buffers(int secure)
{
    enum { MANY = 40 /* so that nine would make a portion */, LEAST = 4 /* what a connection over TLS needs by itself */ };
    running = secure ? "requests at once for a worker with few buffers, over TLS" : "requests at once for a worker with few buffers";
    still(1);                                   /* (or handshakes would count as requests that take long, and the portions be smaller than its buffers would allow) */
    int left = LEAST;
    for (int more = 1; more != 0 && strcmp(backend, "epoll") == 0; left++) {
        restarted(secure);                      /* (a worker that has none from before) */
        struct lane *lanes[MANY];
        for (int i = 0; i < MANY; i++)
            lanes[i] = met(secure, i & 1);
        struct lane *busy = kept_in(secure, numbers);
        for (int i = 0; i < MANY; i++) {
            ask(lanes[i], "eg"[i / 2 % 2], 300 + (size_t)i, "");
            sent(lanes[i], 0);
            come(port_of(lanes[i]), 0);
        }
        refused = 0;
        left_alone = left;
        refusing = 1 << 20;
        let_go(busy);
        for (int i = 0; i < MANY; i++)
            driven(lanes[i]);
        refusing = 0;
        left_alone = 0;
        more = refused;
        for (int i = 0; i < MANY; i++)
            closed(lanes[i], 1);
    }
    if (left < LEAST + 3 && strcmp(backend, "epoll") == 0)
        broken("%d more buffers are enough for %d requests at once: it shows nothing", left - 1, MANY);
    still(0);
    answers_up_to(UINT32_MAX);
}

/* newcomers: clients whose requests are there before the worker has accepted them. It has one buffer to spare then and no more: the rest are made for them, or some are served before others are read. */
static void newcomers(void)
{
    enum { MANY = 24 };
    running = "requests of new clients at once for a worker with few buffers";
    still(1);
    /* (The answer to the one that keeps the worker takes the first, and a connection by itself needs two: on a machine that stands still for a second the worker has none to spare any more.) */
    for (int left = 3; left < 9 && strcmp(backend, "epoll") == 0; left++) {
        restarted(0);
        struct lane *lanes[MANY], *busy = kept_in(0, numbers);
        put(busy, "GET /", 5);                  /* (a part of its next request, which keeps the buffer that it is read into) */
        sent(busy, 0);
        come(port_of(busy), 4);
        for (int i = 0; i < MANY; i++) {
            lanes[i] = opened(0, i & 1);
            ask(lanes[i], "eg"[i / 2 % 2], 300 + (size_t)i, "");
            sent(lanes[i], 0);
            for (int going = 1; going != 0; )   /* (there, though no socket of the server's shows it yet) */
                if (ioctl(lanes[i]->fd, TIOCOUTQ, &going) != 0)
                    unready("a client's socket that does not say what is on its way");
        }
        refused = 0;
        left_alone = left;
        refusing = 1 << 20;
        atomic_store(&gate, LET_GO);
        driven(busy);
        for (int i = 0; i < MANY; i++)
            driven(lanes[i]);
        refusing = 0;
        left_alone = 0;
        if (refused == 0)
            broken("%d requests at once found buffers enough: it shows nothing", MANY);
        for (int i = 0; i < MANY; i++)
            closed(lanes[i], 1);
        closed(busy, 0);
    }
    still(0);
    answers_up_to(UINT32_MAX);
}

/* told_to_stop: a request comes, and then the server is told to stop: a worker that was busy hears of both at once, in this order, and answers what it has read. (Under epoll: with io_uring it reads a turn later.) */
static void told_to_stop(int secure)
{
    running = secure ? "a stop in the turn that reads a request, over TLS" : "a stop in the turn that reads a request";
    for (int two = 0; two < 2 && strcmp(backend, "epoll") == 0; two++) {
        struct lane *l = met(secure, two), *busy = kept_in(secure, numbers);
        l->told = 1;
        ask(l, 'e', 300, "");
        sent(l, 0);
        come(port_of(l), 300);
        long before = rings();
        pthread_t thread;
        if (pthread_create(&thread, NULL, stopping, servers[secure]) != 0)
            unready("no thread");
        for (long until = now() + PATIENCE * 1000; rings() == before; pause_ms(1))
            if (now() > until)
                broken("a stop does not ring the worker");
        let_go(busy);
        driven(l);
        seen_out(l, "a stop");
        pthread_join(thread, NULL);
        closed(l, 1);
        if (httpasm_server_start(servers[secure]) != 0)
            unready("the server again");
        ports[secure] = httpasm_server_port(servers[secure]);
    }
    answers_up_to(UINT32_MAX);
}

/* spoiled: a client over TLS whose records break right behind a request: the server has both at once, and nothing of such a stream is answered (RFC 9846 6.2). The client hears an alert, no handler hears of the request,
 * and another client that the worker serves in the same turn has its answer. */
static void spoiled(void)
{
    static const uint8_t noise[5 + 40] = { 23, 3, 3, 0, 40 };   /* (a record of application data by its head; what is in it was never sealed) */
    running = "a request with a broken record behind it";
    for (int two = 0; two < 2; two++) {
        struct lane *l = met(1, two), *beside[2] = { met(1, 0), met(1, 1) }, *busy = kept_in(1, numbers);
        ask(l, 'e', 300, "");
        atomic_store(&nobodys, numbers);
        append(&l->out, &l->out_n, &l->out_room, noise, sizeof noise);
        int octets = (int)(l->out_n - l->out_gone);
        sent(l, 0);
        come(port_of(l), octets - 1);
        for (int i = 0; i < 2; i++) {
            ask(beside[i], 'e', 300, "");
            sent(beside[i], 0);
            come(port_of(beside[i]), 300);
        }
        let_go(busy);
        for (int i = 0; i < 2; i++) {
            driven(beside[i]);
            closed(beside[i], 1);
        }
        l->may_end = 1;
        if (driven(l))
            broken("HTTP/%s: it was answered", two ? "2" : "1.1");
        closed(l, 0);
        atomic_store(&nobodys, 0);
    }
    answers_up_to(UINT32_MAX);
}

/* gone_meanwhile: a client over HTTP/2 whose next request was read, and whose connection ends before the worker comes to it: in between there is an answer of the third server's for it, and nobody to give that to. The
 * others that were read with it are served as ever. owed: 1 when it is owed one more answer, for which the server keeps what is left of the connection. */
static void gone_meanwhile(int secure, int owed)
{
    enum { AROUND = 2, SMALL = 100 };           /* (as many as make one portion with it: the worker comes to all three behind the third server's answer) */
    running = secure ? "a client that leaves before the worker comes to it, over TLS" : "a client that leaves before the worker comes to it";
    still(1);
    restarted(secure);
    struct lane *l = met(secure, 1), *around[AROUND];
    for (int i = 0; i < AROUND; i++)
        around[i] = met(secure, i & 1);
    ask(l, 's', SMALL, "");                     /* (the connection to the third server is there from here on, and has said all that it says at its beginning) */
    driven(l);
    answers_up_to(numbers);
    ask(l, 's', SMALL, "");
    uint32_t relays_it = numbers;
    if (owed)
        ask(l, 'h', SMALL, "");
    sent(l, 0);
    for (long until = now() + PATIENCE * 1000; held_up_to(UINT32_MAX) != 1 + owed; pause_ms(1))
        if (now() > until)
            broken("%d requests wait for their answers, and not %d", held_up_to(UINT32_MAX), 1 + owed);
    struct lane *busy = kept_in(secure, relays_it - 1);
    for (int i = 0; i < AROUND; i++) {
        if (i == AROUND / 2) {                  /* (with others before it and behind it) */
            ask(l, 'e', SMALL, "");
            put(l, "\0\0\4", 3);               /* (and a part of a frame, which lies unread in its input as it closes) */
            sent(l, 0);
            come(port_of(l), SMALL);
        }
        ask(around[i], 'e', 300, "");
        sent(around[i], 0);
        come(port_of(around[i]), 300);
    }
    atomic_store(&leaving, l->fd);
    atomic_store(&leaves_behind, relays_it);
    answers_up_to(relays_it);
    come(httpasm_server_port(origin), SMALL);
    let_go(busy);
    for (int i = 0; i < AROUND; i++) {
        driven(around[i]);
        ask(around[i], 'g', 200, "");
        driven(around[i]);
        closed(around[i], 1);
    }
    atomic_store(&leaves_behind, 0);
    closed(l, 0);
    still(0);
    answers_up_to(UINT32_MAX);
}

/* gone_alone: as gone_meanwhile, but the request is the only one that its turn reads, and the turn before served nobody: what a worker that has little to do does without a portion (serve_read, .lone). For that it stands
 * still behind an answer of the third server's, and not in a handler. That answer and the one behind which the client leaves come over a connection each, or the worker would read both in the same turn. */
static void gone_alone(int secure)
{
    enum { SMALL = 100 };
    running = secure ? "a client that leaves before the worker comes to it, and to nobody else, over TLS" : "a client that leaves before the worker comes to it, and to nobody else";
    struct lane *l = met(secure, 1);
    ask(l, 's', SMALL, "");                     /* (as there) */
    driven(l);
    answers_up_to(numbers);
    ask(l, 's', SMALL, "");
    uint32_t relays_it = numbers;
    sent(l, 0);
    for (long until = now() + PATIENCE * 1000; held_up_to(UINT32_MAX) != 1; pause_ms(1))
        if (now() > until)
            broken("%d relayed requests wait for their answers, and not one", held_up_to(UINT32_MAX));
    atomic_store(&stands_behind, numbers + 1);
    ask(l, 'r', SMALL, "");
    sent(l, 0);
    for (long until = now() + PATIENCE * 1000; atomic_load(&gate) != ENTERED; pause_ms(1))
        if (now() > until)
            broken("the worker did not come to the other relayed answer");
    ask(l, 'e', SMALL, "");
    put(l, "\0\0\4", 3);
    sent(l, 0);
    come(port_of(l), SMALL);
    atomic_store(&leaving, l->fd);
    atomic_store(&leaves_behind, relays_it);
    answers_up_to(relays_it);
    come(httpasm_server_port(origin), SMALL);
    atomic_store(&stands_behind, 0);
    atomic_store(&gate, LET_GO);
    closed(met(secure, 0), 1);                  /* the worker is there still, and behind that turn */
    atomic_store(&leaves_behind, 0);
    closed(l, 0);
    answers_up_to(UINT32_MAX);
}

/* folded: HTTP/2 connections that are quiet, whose states are packed away. Nothing of that may be seen by their clients but the memory that the server gives back. */
static void folded(void)
{
    enum { MANY = 40, CLOSED = 5, CANCEL = 8 };
    static const char *const talk = "HTTP/2 connections whose states were folded", *const exceptions = "HTTP/2 connections that cannot be folded, and late frames";
    static const uint8_t cancel[4] = { 0, 0, 0, CANCEL }, small_table[6] = { 0, 1, 0, 0, 1, 0x90 };
    struct lane *lanes[MANY];
    char head[400];
    size_t n;
    running = talk;
    unfolded(0);

    /* A server whose connections may idle for a moment only: it ends one whose state was folded by then. */
    httpasm_server_options options = { .handler = handler, .workers = 1, .address4 = htonl(INADDR_LOOPBACK), .idle_timeout_ms = 2500,
        .flags = strcmp(backend, "epoll") == 0 ? 0 : HTTPASM_SERVER_URING };
    int error = 0;
    httpasm_server *brief = httpasm_server_create(&options, &error);
    if (brief == NULL || httpasm_server_start(brief) != 0)
        unready("the server that waits for nobody");
    uint16_t port = ports[0];
    ports[0] = httpasm_server_port(brief);
    struct lane *idles = opened(0, 1), *used = opened(0, 1);    /* (and one that never idles) */
    ports[0] = port;
    ask(used, 'g', 5, "");
    driven(used);
    ask(idles, 'g', 100, "");
    driven(idles);
    idles->told = 1;
    enum { AT_ONCE = 8 };
    small_ones = 0;
    watched = tids[0];                          /* (that server's worker: its handler was the last) */
    for (int k = 0; k < AT_ONCE; k++) {
        ask(used, 'g', 5, "");
        driven(used);
    }
    int for_each = small_ones / AT_ONCE;        /* a request's stream takes some memory, always the same */
    watched = 0;

    /* Clients with a history: none to 95 requests, so that the tables have nothing in them, something, all that fits, or have lost most of what they had; each with an encoder of its own way. */
    for (int i = 0; i < MANY; i++) {
        lanes[i] = opened(i & 1, 1);
        with_tables(lanes[i], (i >> 1 & 1 ? HTTPASM_HPACK_HUFFMAN : 0) | (i >> 2 & 1 ? HTTPASM_HPACK_INDEX_ALL : 0));
        if (i % 5 == 4)
            httpasm_hpack_encoder_limit(lanes[i]->encoder, 100 + 60 * (uint32_t)i);
        for (int k = 0; k < i * i / 16; k++) {
            ask_fields(lanes[i]);
            if (k % 8 == 7)
                driven(lanes[i]);
        }
        arrived(lanes[i]);
        driven(lanes[i]);
    }
    int worker = tids[0];                       /* (the server's own again) */

    /* And those that something is special about. The first three wait for something that only an unfolded state has. */
    running = exceptions;
    answers_up_to(numbers);
    struct lane *pieced = opened(0, 1);         /* a head came in two frames: its room goes with the state that has it */
    uint32_t pieced_whose = ++numbers;
    n = head_of(head, 'g', pieced_whose, 700);
    frame(pieced, 1, 1, 1, head, 10);
    frame(pieced, 9, 4, 1, head + 10, n - 10);
    noted(pieced, 'g', pieced_whose, 700);
    driven(pieced);
    struct lane *cut = opened(1, 1);            /* a head's first frame came, and its CONTINUATION did not */
    ask(cut, 'g', 5, "");
    driven(cut);
    uint32_t cut_whose = ++numbers;
    n = head_of(head, 'g', cut_whose, 700);
    frame(cut, 1, 1, 3, head, 10);
    arrived(cut);
    struct lane *waits = opened(0, 1);          /* its request is not answered yet */
    ask(waits, 'h', 300, "");
    arrived(waits);
    struct lane *left = opened(1, 1);           /* its request's stream was reset, and a handler has the request still */
    ask(left, 'h', 300, "");
    frame(left, 3, 0, 1, cancel, 4);
    left->answered++;
    arrived(left);
    struct lane *prefaced = opened(0, 1);       /* its preface came and no SETTINGS yet */
    sent(prefaced, -24);
    struct lane *gave_up = opened(0, 1);        /* one of its streams was reset by the client before its end */
    ask(gave_up, 'g', 5, "");
    frame(gave_up, 1, 4, spent(gave_up), head, head_of(head, 'e', ++numbers, 9000));
    frame(gave_up, 3, 0, 3, cancel, 4);
    driven(gave_up);
    gave_up->told = 1;
    struct lane *too_much = opened(1, 1);       /* and one by the server: the request says that more comes than the server takes */
    too_much->told = 1;
    ask(too_much, 'g', 5, "");
    driven(too_much);
    struct lane *trailed = opened(0, 1);        /* and one more such, whose client had begun its trailers by then: no stream has them, and the table that they change must wait for the rest */
    trailed->told = 1;
    struct lane *refusals[2] = { too_much, trailed };
    n = head_of(head, 'e', ++numbers, 9000000);
    memcpy(head + n, "\x0f\x0d\x07" "9000000", 10);     /* (content-length, the static table's 28th name) */
    for (int i = 0; i < 2; i++) {
        frame(refusals[i], 1, 4, spent(refusals[i]), head, n + 10);
        for (long until = now() + PATIENCE * 1000; refusals[i]->resets == 0; pause_ms(1)) {
            push(refusals[i], 1 << 20);
            pull(refusals[i], 1 << 16);
            if (now() > until)
                broken("a request with too large a content was not refused");
        }
    }
    frame(trailed, 1, 1, 1, "\x40\x01" "a", 3);    /* (a: b, for the table; its value comes later) */
    arrived(trailed);
    struct lane *again[2];                      /* a stream that has ended gets another head: at once, and once the state was folded */
    for (int i = 0; i < 2; i++) {
        again[i] = opened(i, 1);
        ask(again[i], 'g', 5, "");
        driven(again[i]);
        again[i]->told = 1;
    }
    n = head_of(head, 'g', 1, 5);
    frame(again[0], 1, 5, 1, head, n);
    seen_out(again[0], "a head on a stream that has just ended");
    said_goodbye(again[0], 1, 1, CLOSED, "a head on a stream that has just ended");
    no_credit = 1;
    struct lane *narrow = opened(1, 1);         /* a connection's window that is not given back */
    no_credit = 0;
    ask(narrow, 'g', 40000, "");
    driven(narrow);

    /* The one that is used all the time is not folded in between, for that would take one block more each second: the one that idles beside it may take one, once. */
    int requests = 0;
    long last = now(), longest = 0;             /* (from before one use to behind the next: no longer was it quiet) */
    ask(used, 'g', 5, "");
    driven(used);                               /* (its worker's handler was the last again: tids says which thread that is) */
    small_ones = 0;
    watched = tids[0];
    for (long until = now() + REST * 3; now() < until; pause_ms(REST / 8)) {
        long here = now();
        ask(used, 'g', 5, "");
        driven(used);
        requests++;
        if (now() - last > longest)
            longest = now() - last;
        last = here;
    }
    watched = 0;
    if (longest >= REST * 9 / 10)
        printf("buffers: %s: this machine is too busy to show that a connection which is used all the time is not folded\n", backend);
    else if (small_ones > requests * for_each + 1)
        broken("a connection that is used all the time was folded meanwhile: %d requests took %d blocks, and not %d each", requests, small_ones, for_each);
    closed(used, 1);
    settled(0, 4);                              /* (all but the three that wait, and the one with half its trailers) */
    tids[0] = worker;
    asleep();

    /* The trailers' rest: nothing is said, and the field that they brought is where the next request finds it: at the table's first place. */
    frame(trailed, 9, 4, 1, "\x01" "b", 2);
    uint32_t trailed_whose = ++numbers;
    n = head_of(head, 'g', trailed_whose, 700);
    head[n] = (char)0xbe;
    frame(trailed, 1, 5, 3, head, n + 1);
    noted(trailed, 'g', trailed_whose, 700);
    driven(trailed);
    if (trailed->resets != 1 || trailed->goaways != 0)
        broken("trailers for a stream that the server had reset: %u streams reset, the last %u with error %u", trailed->resets, trailed->reset, trailed->reset_code);
    ask(pieced, 'g', 900, "");
    driven(pieced);
    ask(prefaced, 'g', 900, "");
    driven(prefaced);
    n = head_of(head, 'g', cut_whose, 700);
    frame(cut, 9, 4, 3, head + 10, n - 10);
    noted(cut, 'g', cut_whose, 700);
    driven(cut);
    answers_up_to(UINT32_MAX);
    driven(waits);
    ask(waits, 'e', 900, "");
    driven(waits);
    ask(left, 'e', 900, "");
    driven(left);
    /* Frames for the two streams that were reset, with other streams that end before them, between them and behind them. What the client reset is closed for the client: the server says so, once, for
     * that resets it from its side as well. What the server reset may be late: not a word. And the connections go on. */
    for (int k = 0; k < 2; k++) {
        struct lane *both[2] = { gave_up, too_much };
        for (int i = 0; i < 2; i++) {
            ask(both[i], 'e', 900, "");
            driven(both[i]);
            frame(both[i], 0, 0, 3, "late", 4);
            ask(both[i], 'e', 900, "");
            driven(both[i]);
        }
        if (gave_up->resets != 1 || gave_up->reset != 3 || gave_up->reset_code != CLOSED || gave_up->goaways != 0)
            broken("a content for a stream that its client had reset: %u streams reset, the last %u with error %u", gave_up->resets, gave_up->reset, gave_up->reset_code);
    }
    if (too_much->resets != 1 || too_much->reset_code != 0 || too_much->goaways != 0)
        broken("a content for a stream that the server had reset: %u streams reset, the last %u with error %u", too_much->resets, too_much->reset, too_much->reset_code);
    n = head_of(head, 'g', 1, 5);
    frame(again[1], 1, 5, 1, head, n);
    seen_out(again[1], "a head on a stream that ended long ago");
    said_goodbye(again[1], 1, 1, 1, "a head on a stream that ended long ago");  /* (forgotten: as one that was never opened, a PROTOCOL_ERROR) */
    /* 65,535 octets less 40,000 are left of the window, and no more come until the client gives some back. */
    ask(narrow, 'g', 40000, "");
    for (long until = now() + PATIENCE * 1000; narrow->asked[1].came < 25535; pause_ms(1)) {
        push(narrow, 1 << 20);
        pull(narrow, 1 << 16);
        if (now() > until)
            broken("%zu octets came, where the window has 25,535 left", narrow->asked[1].came);
    }
    pause_ms(50);
    pull(narrow, 1 << 16);
    if (narrow->asked[1].came != 25535)
        broken("%zu octets came through a window that has 25,535 left", narrow->asked[1].came);
    static const uint8_t credit[4] = { 0, 0, 0x38, 0x81 };      /* 14,465 */
    frame(narrow, 8, 0, 0, credit, 4);
    driven(narrow);
    struct lane *special[] = { prefaced, cut, waits, left, gave_up, too_much, again[0], again[1], narrow, pieced, trailed };
    for (size_t i = 0; i < sizeof special / sizeof special[0]; i++)
        closed(special[i], i & 1);

    /* The clients with a history go on; some have the server use a smaller table, which it says with its next answer: behind the next fold. Then there is no memory for the copies: nothing is folded, and each is
     * tried once. (Where this machine took so long that the first of them may be folded before the last has spoken: once more, all of them folded again.) */
    int back = 0;                               /* (so many had something to say: the others stay folded) */
    for (int again = 0;; again++) {
        running = talk;
        long began = now();
        back = 0;
        for (int i = 0; i < MANY; i++) {
            uint32_t some = chance(6);
            back += some != 0 || i % 3 == 2;
            for (uint32_t k = some; k > 0; k--)
                ask_fields(lanes[i]);
            driven(lanes[i]);
            if (i % 3 == 2) {
                frame(lanes[i], 4, 0, 0, small_table, sizeof small_table);
                arrived(lanes[i]);
                taken(lanes[i]);
            }
        }
        running = "HTTP/2 connections that find no memory to be folded into";
        copies_refused = 0;
        no_copies = 1;
        if (now() - began < REST * 9 / 10) {
            for (long until = now() + PATIENCE * 1000; copies_refused < back; pause_ms(5))
                if (now() > until)
                    broken("%d copies were asked for, where %d connections are quiet", copies_refused, back);
            pause_ms(REST * 3 / 2);             /* (another look, which tries none of them again) */
            no_copies = 0;
            if (states() != back || copies_refused != back)
                broken("%d states are there, where %d connections could not be folded; %d copies were asked for", states(), back, copies_refused);
            break;
        }
        no_copies = 0;
        if (again == 5) {
            printf("buffers: %s: this machine is too busy to show what becomes of a connection that finds no memory to be folded into\n", backend);
            break;
        }
        for (int i = 0; i < MANY; i++) {        /* (one whose copy was refused is not tried again before it has spoken) */
            ask_fields(lanes[i]);
            driven(lanes[i]);
        }
        unfolded(0);
    }
    running = talk;
    for (int round = 0; round < 2; round++) {
        for (int i = 0; i < MANY; i++) {
            ask_fields(lanes[i]);
            ask_fields(lanes[i]);
            driven(lanes[i]);
        }
        unfolded(0);
    }

    /* The one that idled has its GOAWAY, and nothing is wrong. */
    running = "an HTTP/2 connection that idled for too long, folded";
    seen_out(idles, "its timeout");
    said_goodbye(idles, 1, 1, 0, "its timeout");
    closed(idles, 1);
    httpasm_server_destroy(brief);

    /* Without memory for the state of one that comes back: it ends, and hears which of its requests were served. */
    running = "HTTP/2 connections that find no memory to be unfolded into";
    no_states = 1;
    for (int i = MANY - 2; i < MANY; i++) {
        lanes[i]->told = 1;
        ask_fields(lanes[i]);
        seen_out(lanes[i], "a request that finds no memory");
        said_goodbye(lanes[i], 1, 2 * (uint32_t)lanes[i]->asks - 3, 2, "a request that finds no memory");
        closed(lanes[i], 1);
    }
    no_states = 0;

    /* A graceful stop: each hears of it, and no state is needed for that. A request that was on its way is served; the rest end once they have confirmed that they heard. HTTP/1.1 has no words for it: an
     * idle connection closes, over TLS with a close_notify. */
    running = "a server that stops, its HTTP/2 connections folded";
    struct lane *plainer = opened(1, 0);
    ask(plainer, 'g', 5, "");
    driven(plainer);
    int before = made_of[STATE];
    pthread_t threads[2];
    for (int i = 0; i < MANY - 2; i++)
        lanes[i]->told = lanes[i]->silent = 1;
    for (int secure = 0; secure < 2; secure++)
        if (pthread_create(&threads[secure], NULL, stopping, servers[secure]) != 0)
            unready("no thread");
    for (int i = 0; i < MANY - 2; i++) {
        for (long until = now() + PATIENCE * 1000; lanes[i]->pings == 0; pause_ms(1)) {
            pull(lanes[i], 1 << 16);
            if (lanes[i]->ended || now() > until)
                broken("a connection was not told of the stop, or ended without a round trip");
        }
        said_goodbye(lanes[i], 1, 0x7fffffff, 0, "the stop's notice");
    }
    if (made_of[STATE] != before)
        broken("%d states were made to tell %d quiet connections of a stop", made_of[STATE] - before, MANY - 2);
    for (int i = 0; i < MANY - 2; i++) {
        if (i % 4 == 1) {
            ask_fields(lanes[i]);
            driven(lanes[i]);
        }
        frame(lanes[i], 6, 1, 0, lanes[i]->ping, 8);
        seen_out(lanes[i], "a stop");
        said_goodbye(lanes[i], 2, lanes[i]->asks == 0 ? 0 : 2 * (uint32_t)lanes[i]->asks - 1, 0, "a stop");
        closed(lanes[i], i & 1);
    }
    seen_out(plainer, "a stop, over HTTP/1.1");
    if (!plainer->notified)
        broken("a connection over HTTP/1.1 and TLS ended without a close_notify");
    closed(plainer, 1);
    for (int secure = 0; secure < 2; secure++)
        pthread_join(threads[secure], NULL);
    if (states() != 0 || alive() != 0)
        broken("%d states and %d buffers are alive behind the stop", states(), alive());
    started();
}

/* crowded: more clients over HTTP/2 come at once than a worker keeps states for, as after a restart: each is served, and is quiet then. */
static void crowded(void)
{
    enum { CROWD = HOT + 300, AT_ONCE = 8 };
    static struct lane *lanes[CROWD];
    running = "more HTTP/2 connections than a worker keeps states for";
    int most = 0;
    for (int i = 0; i < CROWD; i++) {
        lanes[i] = opened(0, 1);
        ask(lanes[i], 'g', 10, "");
        driven(lanes[i]);
        if (states() > most)
            most = states();
    }
    if (most > HOT + 8)                         /* (the one that is served, and what the worker has at hand for the next) */
        broken("%d states were alive for %d connections, and not some %d at the most", most, CROWD, HOT);
    /* The first ones were folded, the last ones not. Then several of those that were folded come back while the worker is kept, so that it serves them all in one turn: behind that so many states are too
     * many, and each of these goes in the same turn. (Where all this took longer than a second the worker has folded some of its own accord, and had room for them: once more.) */
    for (int again = 0, crowd = 0; !crowd && again < 5; again++) {
        long since = 0;
        for (int i = 0; i < CROWD; i++) {
            if (i == CROWD - HOT)
                since = now();
            ask(lanes[i], 'e', 30, "");
            driven(lanes[i]);
        }
        struct lane *busy = kept_in(0, UINT32_MAX);
        for (int i = 0; i < AT_ONCE; i++) {
            ask(lanes[i], 'g', 20, "");
            push(lanes[i], 1 << 20);
        }
        crowd = now() - since < REST;
        let_go(busy);
        for (int i = 0; i < AT_ONCE; i++)
            driven(lanes[i]);
    }
    unfolded(0);                                /* quiet all at once: many more than the worker folds in one turn, and blocks of many more octets than it frees in one */
    for (int i = 0; i < CROWD; i++) {
        ask(lanes[i], 'g', 40, "");
        driven(lanes[i]);
        closed(lanes[i], i & 1);
        lanes[i] = NULL;
    }
    /* And as many again that wait for their answers at once, more states than a worker keeps for quiet ones. They leave them all behind, and the server stops at that moment. */
    answers_up_to(numbers);
    for (int i = 0; i < CROWD / 6; i++) {
        lanes[i] = opened(0, 1);
        ask(lanes[i], 'h', 40, "");
        arrived(lanes[i]);
    }
    for (long until = now() + PATIENCE * 1000; held_up_to(UINT32_MAX) != CROWD / 6; pause_ms(1))
        if (now() > until)
            broken("%d requests wait for their answers, and not %d", held_up_to(UINT32_MAX), CROWD / 6);
    if (states() < CROWD / 6)
        broken("%d states for %d connections that wait for an answer", states(), CROWD / 6);
    answers_up_to(UINT32_MAX);
    for (int i = 0; i < CROWD / 6; i++) {
        driven(lanes[i]);
        closed(lanes[i], 1);
    }
    httpasm_server_stop(servers[0]);
    if (states() != 0)
        broken("%d states are alive behind the stop", states());
    if (httpasm_server_start(servers[0]) != 0)
        unready("the server again");
    ports[0] = httpasm_server_port(servers[0]);
}

/* ---- HTTP/3. A client on the library's own QUIC connection, whose datagrams go one by one, or wait, and then go in another order. */

struct quick {
    httpasm_quic_connection *c;
    uint8_t *memory;
    int fd;
    httpasm_quic_path path;
    int connected, ended;
    int bare;                   /* 1: it opens no control stream as its handshake ends, and so has nothing to say in a 1-RTT packet */
    int deaf;                   /* 1: 1-RTT packets do not come to it, but are lost, so it has none to acknowledge; 2: nor do Handshake packets */
    int heard;                  /* so many datagrams came to it, or parts of them */
    uint64_t error;             /* what the server ended it with */
    int64_t stream;             /* the request's that waits for its answer, or -1 */
    uint32_t whose;
    size_t n;                   /* whose content is to come, how much of it */
    uint8_t *requests[8];       /* what was asked so far: the connection reads it until it is acknowledged */
    int asks;
    uint8_t *raw;               /* the answer's stream, HTTP/3's frames and all */
    size_t raw_n, raw_room;
    int keeps;                  /* 1: its datagrams do not go, but wait here; 2: those with 0-RTT packets do */
    uint8_t kept[24][1500];
    size_t kept_n[24];
    int waiting;                /* so many */
    int mute;                   /* 1: it says nothing at all, not even what it heard */
    int patient;                /* 1: none of its timeouts ever comes, however long this program was kept from running: one that is due says again, in packets of any kind, what was said before */
    uint8_t session[4096];      /* what the server gave it for its next time, and how much */
    int64_t session_n;
};
static uint16_t quick_port;
static httpasm_quic_config quick_client;        /* every client's configuration: quic_peer.h's, and none of them ends for having been quiet while this program runs */
static httpasm_quic_config quick_three;         /* and that of one who takes three connection IDs of the server's, where the others take two */
static const httpasm_quic_config *quick_as = &quick_client;     /* the next one's */

/* quick_early: whether one of a client's datagrams has a 0-RTT packet in it. */
static int quick_early(const uint8_t *datagram, size_t n)
{
    httpasm_quic_header_view view;
    for (size_t at = 0; at < n && (datagram[at] & 0x80); at += view.length)
        if (httpasm_quic_header(datagram + at, n - at, 8, &view) != 0)
            broken("a client's datagram has a header that is none");
        else if (view.type == HTTPASM_QUIC_PACKET_0RTT)
            return 1;
    return 0;
}

/* quick_speaks: all that a client has to say now goes, or is kept. */
static void quick_speaks(struct quick *q)
{
    static uint8_t out[1 << 16];
    httpasm_quic_burst burst;
    int64_t n;
    while (!q->mute && (n = httpasm_quic_send(q->c, out, sizeof out, qp_now(), &burst)) > 0)
        for (size_t at = 0; at < (size_t)n; at += burst.size) {
            size_t size = (size_t)n - at < burst.size ? (size_t)n - at : (size_t)burst.size;
            if (!q->keeps || (q->keeps == 2 && !quick_early(out + at, size))) {
                if (send(q->fd, out + at, size, 0) < 0) { }     /* (lost, then: it goes again) */
                continue;
            }
            if (q->waiting == (int)(sizeof q->kept / sizeof q->kept[0]) || size > sizeof q->kept[0])
                broken("a client over HTTP/3 has more to say than this program can keep");
            memcpy(q->kept[q->waiting], out + at, size);
            q->kept_n[q->waiting++] = size;
        }
}

/* quick_lets_go: the kept datagrams from one to before another go at last. */
static void quick_lets_go(struct quick *q, int from, int to)
{
    for (int i = from; i < to; i++)
        if (send(q->fd, q->kept[i], q->kept_n[i], 0) != (ssize_t)q->kept_n[i])
            unready("a datagram does not go");
}

/* quick_answered: an answer came whole: a head that says 200 (QPACK's static table has that as its 25th field), and its own content. */
static void quick_answered(struct quick *q)
{
    uint8_t *content = malloc(q->n + 1);
    if (content == NULL)
        unready("no memory for an answer");
    if (q->raw_n < 5 || q->raw[0] != 1 || q->raw[4] != 0xd9)
        broken("an answer over HTTP/3 begins with %02x and no head of a 200", q->raw_n == 0 ? 0 : q->raw[0]);
    long n = qp_h3_frames(q->raw, q->raw_n, content, q->n + 1);
    long at = n == (long)q->n ? differs(content, q->n, q->whose, 0) : -1;
    if (n != (long)q->n || at >= 0)
        broken("an answer over HTTP/3 has %ld octets of content and not %zu, or not its own from octet %ld on", n, q->n, at);
    free(content);
    free(q->raw);
    q->raw = NULL;
    q->stream = -1;
}

/* quick_begins: a client's control stream, with which HTTP/3 begins. */
static void quick_begins(struct quick *q)
{
    int64_t control = httpasm_quic_stream_open(q->c, 1);
    if (control < 0 || httpasm_quic_stream_write(q->c, (uint64_t)control, qp_h3_control, sizeof qp_h3_control, 0) != 0)
        broken("a client's control stream does not open");
}

/* quick_learns: what a call told a client. */
static void quick_learns(struct quick *q, const httpasm_quic_event *events, int64_t count)
{
    if (count < 0)
        broken("a client's QUIC connection refuses its own call: %lld", (long long)count);
    for (int64_t i = 0; i < count; i++) {
        const httpasm_quic_event *e = &events[i];
        if (e->kind == HTTPASM_QUIC_EVENT_CONNECTED && !q->connected) {
            if (!q->bare)
                quick_begins(q);
            q->connected = 1;
        } else if (e->kind == HTTPASM_QUIC_EVENT_SESSION)
            q->session_n = httpasm_quic_session_save(q->c, 0, q->session, sizeof q->session);
        else if (e->kind == HTTPASM_QUIC_EVENT_CLOSED) {
            q->ended = 1;
            q->error = e->a;
        } else if (e->kind == HTTPASM_QUIC_EVENT_STREAM_RESET && (int64_t)e->a == q->stream)
            broken("a request's stream was reset: %llu", (unsigned long long)e->b);
        else if (e->kind == HTTPASM_QUIC_EVENT_STREAM) {
            int its = (int64_t)e->a == q->stream;       /* (else the server's own streams: read, and not looked at) */
            if (its && e->length > q->raw_room - q->raw_n)
                broken("%zu octets of an answer came over HTTP/3, and more, where its content has %zu", q->raw_n, q->n);
            if (its && e->length != 0)
                memcpy(q->raw + q->raw_n, e->data, e->length);
            if (its)
                q->raw_n += e->length;
            if (e->length != 0)
                httpasm_quic_stream_consumed(q->c, e->a, e->length);
            if (its && (e->flags & HTTPASM_QUIC_EF_FIN))
                quick_answered(q);
        }
    }
}

/* quick_heard: how much of a datagram of n octets comes to a client: to a deaf one what lies before the packets that it does not hear. (Initial packets come first in a datagram, then Handshake packets,
 * and a 1-RTT packet is the last.) */
static size_t quick_heard(struct quick *q, const uint8_t *datagram, size_t n)
{
    httpasm_quic_header_view view;
    size_t at = 0;
    while (q->deaf && at < n && (datagram[at] & 0x80)) {
        if (httpasm_quic_header(datagram + at, n - at, 8, &view) != 0)
            broken("the server's datagram has a header that is none");
        if (q->deaf == 2 && view.type != HTTPASM_QUIC_PACKET_INITIAL)
            break;
        at += view.length;
    }
    size_t much = q->deaf ? at : n;
    q->heard += much != 0;
    return much;
}

/* quick_turn: a client hears what came, waiting for it so many ms at the most, does what is due, and says what it has to. */
static void quick_turn(struct quick *q, int wait)
{
    static uint8_t in[1 << 16];
    httpasm_quic_event events[64];
    ssize_t n;
    quick_speaks(q);
    uint64_t due = q->patient ? UINT64_MAX : httpasm_quic_deadline(q->c), t = qp_now();
    struct pollfd p = { .fd = q->fd, .events = POLLIN };
    poll(&p, 1, due <= t ? 0 : due - t < (uint64_t)wait * 1000 ? (int)((due - t + 999) / 1000) : wait);
    while (!q->ended && (n = recv(q->fd, in, sizeof in, MSG_DONTWAIT)) > 0) {
        size_t heard = quick_heard(q, in, (size_t)n);
        if (heard != 0)
            quick_learns(q, events, httpasm_quic_receive(q->c, in, heard, &q->path, 0, qp_now(), events, 64));
    }
    if (!q->ended && !q->patient && httpasm_quic_deadline(q->c) <= qp_now())
        quick_learns(q, events, httpasm_quic_expire(q->c, qp_now(), events, 64));
    quick_speaks(q);
}

/* quick_driven: a client goes on until its handshake is over and its request is answered. may_end: its end will do as well. Returns 1, or 0 when it ended. */
static int quick_driven(struct quick *q, int may_end)
{
    long until = now() + PATIENCE * 1000;
    while (!q->ended && (!q->connected || q->stream >= 0)) {
        quick_turn(q, 20);
        if (now() > until)
            broken("nothing more came over HTTP/3 for %d s: %s", PATIENCE, q->connected ? "an answer is due" : "the handshake is not over");
    }
    if (q->ended && !may_end)
        broken("the server ended a connection over HTTP/3 with error %llu", (unsigned long long)q->error);
    return !q->ended;
}

/* quick_silent: a client goes on until neither side has anything to say. The only clock that runs for it then is the one of a connection that idles, which ends it after minutes here (quick_config): so it owes no
 * acknowledgment, and has every one that it was owed. And its server's worker has looked at the last thing that it said, and nothing came back. One that is left alone before that has its server ask for an
 * acknowledgment, again and again. (To wait for a while without a word is not enough: a worker that others keep from running says nothing for as long.) */
static void quick_silent(struct quick *q)
{
    for (long until = now() + PATIENCE * 1000; !q->ended;) {
        struct pollfd p = { .fd = q->fd, .events = POLLIN };
        quick_turn(q, 5);
        if (httpasm_quic_deadline(q->c) > qp_now() + ALARM * 1000000ull / 2) {
            at_rest(tids[1]);
            if (poll(&p, 1, 0) == 0)
                return;
        }
        if (now() > until)
            broken("a connection over HTTP/3 does not come to rest");
    }
}

/* quick_opened: a new client: its first datagram has gone, unless it is one that comes again: before is a client whose session it has, or NULL. That one may ask before anything else is said, so nothing
 * has gone yet. */
static struct quick *quick_opened(const struct quick *before)
{
    struct quick *q = calloc(1, sizeof *q);
    struct sockaddr_in to = { .sin_family = AF_INET, .sin_port = htons(quick_port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK) }, from;
    socklen_t size = sizeof from;
    if (q == NULL || (q->c = aligned_alloc(64, (sizeof *q->c + 63) / 64 * 64)) == NULL || (q->memory = malloc(quick_as->memory)) == NULL
        || (q->fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0)) < 0 || connect(q->fd, (struct sockaddr *)&to, sizeof to) != 0
        || getsockname(q->fd, (struct sockaddr *)&from, &size) != 0)
        unready("no client over HTTP/3");
    memset(q->c, 0, sizeof *q->c);
    q->path.local.family = q->path.remote.family = AF_INET;
    q->path.local.port = ntohs(from.sin_port);
    q->path.remote.port = quick_port;
    memcpy(q->path.local.address, &from.sin_addr, 4);
    memcpy(q->path.remote.address, &to.sin_addr, 4);
    q->stream = -1;
    httpasm_tls13_client_options again = { .flags = HTTPASM_TLS_RESUME_EARLY_DATA };
    if (before != NULL) {                       /* (its own copy: the connection reads it until its handshake is over) */
        memcpy(q->session, before->session, sizeof q->session);
        again.session = q->session;
        again.session_length = (size_t)before->session_n;
    }
    if (httpasm_quic_connect(q->c, quick_as, q->memory, quick_as->memory, &q->path, before != NULL ? &again : NULL, qp_now()) != 0)
        unready("a client's QUIC connection does not begin");
    if (before == NULL)
        quick_speaks(q);
    return q;
}

/* quick_asks: a request, as ask has it, in a stream of its own (not on its way yet: quick_speaks). One at a time. */
static void quick_asks(struct quick *q, char kind, size_t n)
{
    uint8_t section[200];
    size_t k = 0, content = bare(kind) ? 0 : n;
    char target[40], number[16];
    q->whose = ++numbers;
    q->n = kind == 'u' ? 0 : n;
    size_t t = (size_t)snprintf(target, sizeof target, "/%c/%u/%zu", kind, q->whose, n), w = (size_t)snprintf(number, sizeof number, "%u", q->whose);
    static const uint8_t begins_with[] = { 0, 0, 0, 0xd7, 0x50, 1, 'a', 0x51 };         /* QPACK's static table alone: the method's place, :scheme https, :authority, and :path, whose value comes */
    memcpy(section, begins_with, sizeof begins_with);
    section[2] = bare(kind) ? 0xd1 : 0xd4;
    k = sizeof begins_with;
    k += qp_prefixed(section + k, t, 7, 0);
    memcpy(section + k, target, t);
    k += t;
    memcpy(section + k, "\x27\0" "x-whose", 9);        /* (a name of seven octets) */
    k += 9;
    k += qp_prefixed(section + k, w, 7, 0);
    memcpy(section + k, number, w);
    k += w;
    uint8_t *request = malloc(k + content + 20);
    q->raw_room = q->n + 400;
    q->raw_n = 0;
    q->raw = malloc(q->raw_room);
    if (request == NULL || q->raw == NULL || q->asks == (int)(sizeof q->requests / sizeof q->requests[0]))
        unready("no room for a request over HTTP/3");
    size_t at = 0;
    request[at++] = 1;                          /* HEADERS */
    at += qp_varint(request + at, k);
    memcpy(request + at, section, k);
    at += k;
    if (content != 0) {
        request[at++] = 0;                      /* DATA */
        at += qp_varint(request + at, content);
        for (size_t i = 0; i < content; i++)
            request[at++] = octet(q->whose, i);
    }
    q->requests[q->asks++] = request;
    q->stream = httpasm_quic_stream_open(q->c, 0);
    if (q->stream < 0 || httpasm_quic_stream_write(q->c, (uint64_t)q->stream, request, at, 1) != 0)
        broken("a request's stream does not open: %lld", (long long)q->stream);
}

/* quick_closed: a client's end. politely: the server is told, once. */
static void quick_closed(struct quick *q, int politely)
{
    q->keeps = q->mute = 0;
    if (politely && httpasm_quic_close(q->c, 0x100, 1, NULL, 0) == 0)   /* H3_NO_ERROR */
        quick_speaks(q);
    httpasm_quic_wipe(q->c);
    close(q->fd);
    for (int i = 0; i < q->asks; i++)
        free(q->requests[i]);
    free(q->raw);
    free(q->memory);
    free(q->c);
    free(q);
}

/* quick_shakes: a client goes on until its handshake is over as far as it is concerned. */
static void quick_shakes(struct quick *q)
{
    for (long until = now() + PATIENCE * 1000; !q->connected;) {
        quick_turn(q, 20);
        if (q->ended || now() > until)
            broken("a handshake over HTTP/3 did not come so far");
    }
}

/* half_done: a client whose handshake is over as far as it is concerned, while its server waits for the last of it: that waits here, kept. */
static struct quick *half_done(void)
{
    struct quick *q = quick_opened(NULL);
    q->keeps = 1;
    quick_shakes(q);
    return q;
}

/* quick_forged: a 1-RTT packet that a client never wrote, sealed under its own key and sent: one frame, of a type that has no fields. (Its number is one that the client does not come to.) */
static void quick_forged(struct quick *q, uint32_t number, uint8_t frame)
{
    uint8_t packet[100] = { 0x43 }, secret[48];         /* a short header, whose packet number has four octets */
    uint32_t suite;
    httpasm_quic_key key;
    memcpy(packet + 1, q->kept[0] + 6, 8);              /* the server's ID, as the client's long headers have it: behind the first octet, the version and the ID's length */
    for (int i = 0; i < 4; i++)
        packet[9 + i] = (uint8_t)(number >> (24 - 8 * i));
    packet[13] = frame;                                 /* (and PADDING behind it) */
    /* The TLS connection is the first thing in a QUIC connection, and level 3 is 1-RTT. */
    if (httpasm_tls13_quic_secret((const httpasm_tls13_connection *)q->c, 3, 1, secret, &suite) <= 0 || httpasm_quic_key_init(&key, HTTPASM_QUIC_V1, (int)suite, secret) != 0
        || httpasm_quic_seal(&key, packet, 13, 50, number) != 79 || send(q->fd, packet, 79, 0) != 79)
        unready("no packet of a client's by another hand");
}

/* telling: how many buffers of the workers' hold something that is no number. (Nobody writes in one now: whose it is waits for a datagram. And nobody comes over TCP to this server, so none is an input
 * or an output.) */
static int telling(void)
{
    int many = 0;
    pthread_mutex_lock(&blocks_lock);
    for (int i = 0; i < BLOCKS; i++)
        many += blocks[i].at != NULL && blocks[i].class != QUIC && tells(blocks[i].at, blocks[i].size) >= 0;
    pthread_mutex_unlock(&blocks_lock);
    return many;
}

/* passers_by: so many clients over HTTP/3 come, ask and go: their handshakes have what the worker has at hand. */
static void passers_by(int many)
{
    for (int i = 0; i < many; i++) {
        struct quick *q = quick_opened(NULL);
        quick_driven(q, 0);
        quick_asks(q, "geu"[i % 3], 700);
        quick_driven(q, 0);
        quick_closed(q, i % 5 != 0);
    }
}

/* quick_config: the server's configuration over QUIC: quic_peer.h's, and it knows its clients again, who may ask with their first words. */
static const httpasm_quic_config *quick_config(void)
{
    static httpasm_quic_config config;
    static httpasm_tls13_server_config tls;
    static httpasm_tls13_ticket_keys keys;
    static uint8_t certificate[400];
    static uint64_t filter[512];
    const uint8_t *chain[1] = { qp_cert_der };
    size_t lengths[1] = { sizeof qp_cert_der };
    uint8_t secrets[48];
    if (qp_setup() != 0)
        unready("no QUIC configuration");
    tls = qp_tls_server;
    tls.ticket_keys = &keys;
    tls.replay = (httpasm_tls13_replay *)filter;
    tls.max_early_data = 0xffffffff;            /* (QUIC's one value: RFC 9001 4.6.1) */
    config = *qp_server_config();
    config.tls_server = &tls;
    quick_client = qp_client_h3;
    config.params.max_idle_timeout = quick_client.params.max_idle_timeout = ALARM * 1000;
    quick_three = quick_client;
    quick_three.params.active_connection_id_limit = 3;
    quick_three.params.present |= 1ull << 0x0e;
    if (httpasm_tls_random(NULL, secrets, sizeof secrets) != 0 || httpasm_tls13_ticket_keys_add(&keys, secrets, secrets + 16) != 0
        || httpasm_tls13_replay_init(tls.replay, sizeof filter, 10000, httpasm_tls_time(NULL) - 60000) != 0     /* (a filter that has just begun lets nobody in) */
        || httpasm_tls13_server_config_init(&tls, chain, lengths, 1, certificate, sizeof certificate) != 0 || httpasm_quic_config_init(&config) != 0
        || httpasm_quic_config_init(&quick_client) != 0 || httpasm_quic_config_init(&quick_three) != 0)
        unready("no QUIC configuration that knows its clients again");
    return &config;
}

/* handshakes: HTTP/3's connections. All that only a handshake needs is a buffer of the worker's, and each has one until its handshake is over, and none a moment longer. */
static void handshakes(int uring)
{
    enum { MANY = 40, HALF = 6, MORE = 60, OWED = 3 };
    struct quick *many[MANY], *half[HALF], *owed[OWED], *q;
    int error = 0;
    running = "HTTP/3 connections";
    const httpasm_quic_config *config = quick_config();
    others(4);                                  /* (the other two servers were started anew: their threads are new) */
    int worker = tids[1];
    settled(0, 0);
    int small = small_alive;
    httpasm_server_options options = { .handler = handler, .context = answers[1], .workers = 1, .address4 = htonl(INADDR_LOOPBACK), .max_body = MAX_BODY, .flags = uring ? HTTPASM_SERVER_URING : 0,
        .quic = config };
    httpasm_server *server = httpasm_server_create(&options, &error);
    if (server == NULL || httpasm_server_start(server) != 0)
        unready("no server over HTTP/3");
    quick_port = httpasm_server_port(server);

    /* One after another: the next handshake has the buffer of the last. (A look in between may give it back, and it is asked for again.) */
    int before = made();
    long since = now();
    for (int i = 0; i < MANY; i++) {
        many[i] = quick_opened(NULL);
        quick_driven(many[i], 0);
        quick_asks(many[i], 'e', 300);
        quick_driven(many[i], 0);
        quick_silent(many[i]);
    }
    int most = 2 * (1 + (int)((now() - since) / REST));
    if (made() - before > most)
        broken("%d handshakes, one after another, had %d buffers made for them, and not %d at the most", MANY, made() - before, most);
    settled(0, 0);
    if (alive_of[QUIC] != MANY)
        broken("%d connections are alive over HTTP/3, and not %d", alive_of[QUIC], MANY);
    asleep();

    /* What is left of each has all that it needs: it changes its keys, twice, and is served by the handler and by another thread. */
    running = "HTTP/3 connections that go on without their handshakes' memory";
    for (int i = 0; i < MANY; i += 4) {
        for (int k = 0; k < 2; k++) {
            /* (The second change has to wait until the first one was heard of: a few round trips, and three timeouts of a probe.) */
            for (long until = now() + PATIENCE * 1000; httpasm_quic_update_keys(many[i]->c, qp_now()) != 0; quick_turn(many[i], 5))
                if (now() > until || many[i]->ended)
                    broken("client %d may not change its keys a %s time: its connection is in state %d (ended: %d, error %llu)", i, k == 0 ? "first" : "second", httpasm_quic_state(many[i]->c), many[i]->ended,
                        (unsigned long long)many[i]->error);
            quick_asks(many[i], (i / 4 + k) % 3 == 0 ? 'h' : 'e', 5000);
            quick_driven(many[i], 0);
        }
    }
    settled(0, 0);

    /* Handshakes that are not over: each holds its buffer while others come and go, and none any more once its last datagram came. */
    running = "HTTP/3 handshakes that are not over";
    for (int i = 0; i < HALF; i++)
        half[i] = half_done();
    passers_by(MORE);
    settled(HALF, 0);
    if (telling() != HALF)                      /* (else the silence of those that are over would say nothing) */
        broken("%d buffers hold a handshake's secrets, where %d handshakes are half done", telling(), HALF);
    for (int i = 0; i < HALF; i++) {
        half[i]->keeps = 0;
        quick_lets_go(half[i], 0, half[i]->waiting);
        quick_asks(half[i], 'e', 3000);
        quick_driven(half[i], 0);
    }
    settled(0, 0);

    /* The first request comes before the handshake's last datagram, as it may on any network. The server keeps it, in the very memory that this datagram ends the need for, and reads it there. The client
     * says nothing more from then on, so nothing can come a second time. Every other one is answered later, by another thread: that finds all of it, though other handshakes had that memory since. */
    running = "an HTTP/3 request that comes before its handshake is over";
    for (int i = 0; i < 6; i++) {
        q = half_done();
        int last = q->waiting;
        answers_up_to(numbers);
        quick_asks(q, i & 1 ? 'h' : 'e', 500 * (size_t)i + 1);  /* one datagram to three */
        quick_speaks(q);
        if (q->waiting < last + 1 + i * 500 / 1500)
            broken("a request of %d octets went in %d datagrams", 500 * i + 1, q->waiting - last);
        quick_lets_go(q, last, q->waiting);
        at_rest(tids[1]);
        if (atomic_load(&handled) == q->whose)  /* (RFC 9001 5.7: whoever sent it has not shown yet that he is the one who shook hands) */
            broken("a request came to its handler before its handshake was over");
        quick_lets_go(q, 0, last);
        q->mute = 1;
        if (i & 1) {
            for (long until = now() + PATIENCE * 1000; held_up_to(UINT32_MAX) == 0; pause_ms(1))
                if (now() > until)
                    broken("the request did not come to its handler");
            passers_by(5);
        }
        answers_up_to(UINT32_MAX);
        quick_driven(q, 0);
        quick_closed(q, 1);
    }
    settled(0, 0);

    /* A client that comes again, and asks before its handshake is over: it is answered at once, and its handshake has its buffer until its last datagram, which comes much later. */
    running = "HTTP/3 clients that come again and ask at once";
    for (int i = 0; i < 4; i++) {
        if (many[i]->session_n <= 0)
            broken("a client got nothing to come again with");
        q = quick_opened(many[i]);
        quick_asks(q, "geue"[i], 900);
        quick_speaks(q);
        q->keeps = 1;
        quick_driven(q, 0);
        if (early_ones != i + 1)
            broken("%d of %d requests came before their handshakes were over", early_ones, i + 1);
        if (i == 3)
            settled(1, 0);
        q->keeps = 0;
        quick_lets_go(q, 0, q->waiting);
        quick_asks(q, 'e', 300);
        quick_driven(q, 0);
        quick_silent(q);
        quick_closed(half[i], 1);               /* (its place is for one that came again) */
        half[i] = q;
    }
    settled(0, 0);

    /* What looks like a client's first words, and does not open: it had its memory by then, and both parts of that go back. */
    running = "datagrams that only look like an HTTP/3 client's first";
    int connections = alive_of[QUIC], tried = made_of[QUIC];
    q = quick_opened(many[0]);
    q->keeps = 1;
    quick_speaks(q);
    for (int i = 0; i < q->waiting; i++)
        q->kept[i][q->kept_n[i] - 1] ^= 1;      /* (the last octet of its seal) */
    quick_lets_go(q, 0, q->waiting);
    for (long until = now() + PATIENCE * 1000; made_of[QUIC] == tried; pause_ms(1))
        if (now() > until)
            broken("no memory was made for one: it was refused for something else than this program meant");
    settled(0, 0);
    if (alive_of[QUIC] != connections)
        broken("%d connections are alive over HTTP/3, and not %d", alive_of[QUIC], connections);
    quick_closed(q, 0);

    /* A client that comes again, and whose request in 0-RTT packets comes behind all of its handshake. A server opens such packets until the first 1-RTT packet comes; this client says nothing in one and hears
     * none. So the handshake is over, and the key of what is still to come lies in its memory: the server keeps that until then. (The request is asked once the server's first packet came, before the rest of
     * its flight: packets to the ID that the client had made up find nobody any more behind the handshake. And it comes once: the client says nothing more. No timeout of its own comes to it: where the server's
     * flight takes longer than one, the client would ask once more in the packets that end its handshake, as RFC 9002 6.2.4 has it, 1-RTT ones.) */
    running = "an HTTP/3 request in 0-RTT packets that comes behind its handshake";
    q = quick_opened(many[4]);
    q->keeps = 2;
    q->bare = q->patient = 1;
    q->deaf = 2;
    quick_speaks(q);
    for (long until = now() + PATIENCE * 1000; q->heard == 0; quick_turn(q, 20))
        if (now() > until)
            broken("the server says nothing to a hello");
    quick_asks(q, 'u', 3000);                   /* (its answer is a head alone: the server has heard nothing for so long that it says little at a time) */
    quick_speaks(q);
    if (q->waiting < 3)
        broken("%d of a client's datagrams have 0-RTT packets, where its request takes three", q->waiting);
    q->deaf = 1;
    quick_shakes(q);                            /* (the server says once more what the client did not hear) */
    settled(1, 0);
    if (q->stream < 0)
        broken("a request was answered before it came");
    q->mute = 1;
    q->deaf = 0;
    quick_lets_go(q, 0, q->waiting);
    quick_driven(q, 0);
    q->mute = q->keeps = q->patient = 0;
    quick_begins(q);
    quick_silent(q);
    settled(0, 0);
    quick_closed(q, 1);

    /* Packets that wait for the handshake's end, and the first of them is one that no client may send. The connection fails over it with the other one still waiting, and hears more datagrams until its end:
     * whoever gave the memory back in between would look for that one in nobody's. */
    running = "an HTTP/3 client whose waiting packet is a fault";
    q = half_done();
    quick_forged(q, 1000, 0x1e);                /* HANDSHAKE_DONE, which is a server's (RFC 9000 19.20) */
    quick_forged(q, 1001, 1);                   /* PING */
    at_rest(tids[1]);
    quick_lets_go(q, 0, q->waiting);
    for (int i = 0; i < 5; i++) {
        pause_ms(2);
        quick_forged(q, 1002 + (uint32_t)i, 1);
    }
    q->keeps = 0;
    for (long until = now() + PATIENCE * 1000; !q->ended; quick_turn(q, 20))
        if (now() > until)
            broken("the server takes it");
    if (q->error != 0x0a)
        broken("the server ended it with %llu and not with PROTOCOL_VIOLATION", (unsigned long long)q->error);
    quick_closed(q, 0);
    settled(0, 0);

    /* What a handshake leaves in its buffer, which rests with the worker then, for a second: numbers at the most. (Looked at while it rests, for its pages are the kernel's before it goes. Should this program
     * be held up for so long that none is there any more: once more.) */
    running = "what is left of an HTTP/3 handshake";
    for (int tries = 0, there = 0; there == 0; tries++) {
        if (tries == 20)
            broken("no buffer rests with the worker behind a handshake, twenty times");
        q = quick_opened(NULL);
        quick_driven(q, 0);
        quick_silent(q);
        there = alive();
        if (telling() != 0)
            broken("a buffer whose handshake is over holds something of it");
        quick_closed(q, 1);
    }

    /* No memory for a handshake: its client is told, and the next one is served. */
    running = "an HTTP/3 handshake that finds no memory";
    settled(0, 0);
    refused = 0;
    refusing = 1;
    q = quick_opened(NULL);
    if (quick_driven(q, 1))
        broken("it went on without a buffer");
    if (refused != 1 || q->error != 2)
        broken("%d buffers were refused, and the client was told %llu and not CONNECTION_REFUSED", refused, (unsigned long long)q->error);
    quick_closed(q, 0);
    passers_by(1);

    /* And memory for its handshake, but none for the connection itself: the buffer goes back at once. */
    running = "an HTTP/3 connection that finds no memory";
    settled(0, 0);
    no_connections = 1;
    q = quick_opened(NULL);
    if (quick_driven(q, 1))
        broken("it went on without memory");
    if (refused != 2 || q->error != 2)
        broken("%d connections were refused their memory, and the client was told %llu and not CONNECTION_REFUSED", refused - 1, (unsigned long long)q->error);
    quick_closed(q, 0);
    settled(0, 0);
    passers_by(1);

    /* Clients that left while their answers are owed: the server has the connections until those are given, and no buffers. */
    running = "HTTP/3 clients that leave before their answers";
    answers_up_to(numbers);
    for (int i = 0; i < OWED; i++) {
        owed[i] = quick_opened(NULL);
        quick_driven(owed[i], 0);
        quick_asks(owed[i], 'h', 200);
        quick_speaks(owed[i]);
    }
    for (long until = now() + PATIENCE * 1000; held_up_to(UINT32_MAX) != OWED; pause_ms(1))
        if (now() > until)
            broken("%d requests wait for their answers, and not %d", held_up_to(UINT32_MAX), OWED);
    for (int i = 0; i < OWED; i++)
        quick_closed(owed[i], 1);
    settled(0, 0);
    if (alive_of[QUIC] < MANY + OWED)
        broken("%d connections are alive over HTTP/3, where %d are open and %d more are owed an answer", alive_of[QUIC], MANY, OWED);
    answers_up_to(UINT32_MAX);

    /* The end, some handshakes not over and the first clients still there: nothing is left. */
    running = "a server over HTTP/3 that ends";
    for (int i = 0; i < HALF; i++) {
        quick_closed(half[i], 1);
        half[i] = half_done();
    }
    for (long until = now() + PATIENCE * 1000; held_up_to(UINT32_MAX) != 0; pause_ms(1))
        if (now() > until)
            broken("%d requests are not answered yet", held_up_to(UINT32_MAX));
    httpasm_server_destroy(server);
    if (alive() != 0 || alive_of[QUIC] != 0 || small_alive != small)
        broken("%d buffers, %d connections and %d smaller blocks are alive behind their server", alive(), alive_of[QUIC], small_alive - small);
    for (int i = 0; i < HALF; i++)
        quick_closed(half[i], 0);
    for (int i = 0; i < MANY; i++)
        quick_closed(many[i], 0);
    tids[1] = worker;
}

/* resident: how much of this process is in the machine's memory, in octets: what was only asked for and never touched is not in it. */
static long resident(void)
{
    long size, pages;
    FILE *file = fopen("/proc/self/statm", "r");
    if (file == NULL || fscanf(file, "%ld %ld", &size, &pages) != 2)
        unready("no word of how much memory this process has");
    fclose(file);
    return pages * sysconf(_SC_PAGESIZE);
}

/* visited: each of these clients (from one to before another) asks for something of its own and gets it, one after the other, in an order that has nothing to do with the one in which they came. */
static void visited(struct quick **clients, int from, int to, size_t n)
{
    int many = to - from, step = 7;
    while (many % step == 0)                    /* (a step that meets everybody once: 7, 11 and 13 together are more than there are) */
        step = step == 7 ? 11 : 13;
    for (int k = 0; k < many; k++) {
        struct quick *q = clients[from + (int)((long)k * step % many)];
        quick_asks(q, 'e', n + (size_t)k);
        quick_driven(q, 0);
        free(q->requests[--q->asks]);           /* (the server has acknowledged it: it answered) */
    }
}

/* left: these clients say goodbye, and the server is done with them: it still answers for a moment what may be on its way to it from them, and has their IDs until then. */
static void left(struct quick **clients, int from, int to)
{
    int others = alive_of[QUIC] - (to - from);
    for (int i = from; i < to; i++)
        quick_closed(clients[i], 1);
    for (long until = now() + PATIENCE * 1000; alive_of[QUIC] != others; pause_ms(1))
        if (now() > until)
            broken("%d connections are alive, and not %d, though their clients have gone", alive_of[QUIC], others);
}

/* routes: what a worker needs to find whose a datagram is grows with its connections and goes with them. */
static void routes(int uring)
{
    enum { MANY = 150, FEW = 30, LAST = 5, ALLOWED = 65536, AT_REST = 4 << 20 };   /* (a third of a MiB in a program of its own; here the C library has memory at hand from the cases before, and clears what it gives of that) */
    struct quick *many[MANY], *more[MANY], *q;
    int error = 0, worker = tids[1], small = small_alive;
    running = "a server over HTTP/3 to which nobody has come";
    const httpasm_quic_config *config = quick_config();
    long before = resident(), most = 0;
    httpasm_server_options options = { .handler = handler, .context = answers[1], .workers = 1, .address4 = htonl(INADDR_LOOPBACK), .max_body = MAX_BODY, .flags = uring ? HTTPASM_SERVER_URING : 0,
        .quic = config, .quic_connections = ALLOWED };
    httpasm_server *server = httpasm_server_create(&options, &error);
    if (server == NULL || httpasm_server_start(server) != 0)
        unready("no server over HTTP/3");
    quick_port = httpasm_server_port(server);
    for (int i = 0; i < 20; i++, pause_ms(5))   /* (its worker begins beside this) */
        if (resident() - before > most)
            most = resident() - before;
    if (most > AT_REST)
        broken("it has %ld KiB of memory for the %d connections that may come, and not %d at the most", most / 1024, ALLOWED, AT_REST / 1024);
    if (slots != FEWEST)
        broken("it begins with room for %d connection IDs, and not %d", slots, FEWEST);

    /* A crowd. A table of each size up to the last was made once: nobody who comes makes the worker go back and forth. */
    running = "a crowd over HTTP/3";
    int made_before = tables, sizes = 0;
    for (int i = 0; i < MANY; i++) {
        many[i] = quick_opened(NULL);
        quick_driven(many[i], 0);
    }
    int full = slots;
    for (int s = FEWEST; s < full; s *= 2)
        sizes++;
    if (full < 4 * MANY || full > 32 * MANY)    /* (two to eight IDs each, in a table of which a quarter to half is taken) */
        broken("a table of %d slots for %d connections", full, MANY);
    if (tables - made_before != sizes)
        broken("%d tables were made on the way from %d slots to %d", tables - made_before, FEWEST, full);
    visited(many, 0, MANY, 100);

    /* Most of them go while there is no memory for a smaller one: the large one serves the rest. Then there is, and more go: it shrinks with them. */
    running = "a crowd over HTTP/3 that goes";
    no_tables = 1;
    left(many, FEW, MANY);
    if (tables_refused == 0 || slots != full)
        broken("%d tables were refused while %d of %d connections went, and the one that is there has %d slots, where it had %d", tables_refused, MANY - FEW, MANY, slots, full);
    visited(many, 0, FEW, 200);
    no_tables = 0;
    left(many, LAST, FEW);
    int behind = slots;
    if (behind > full / 8 || behind < FEWEST)
        broken("the %d connections that are left of %d have a table of %d slots, which had %d", LAST, MANY, behind, full);
    visited(many, 0, LAST, 300);

    /* Others come, and there is no memory for a larger table: they are served as long as three quarters of the one that is there have room for the two IDs by which a client is found as it comes, and then told to go, at
     * once. (It keeps one of these and gets another: so each has two. With one among them who has three there is room for a single ID at the end, and nobody gets in by that.) Who is in stays so. */
    running = "a crowd over HTTP/3 that there is no memory for";
    int in = 0, asked_before = tables_refused, due = 1;
    for (int ids = 2 * LAST + 3; ids + 2 <= 3 * behind / 4; ids += 2)
        due++;
    no_tables = 1;
    quick_as = &quick_three;
    for (; in < MANY; in++) {
        more[in] = quick_opened(NULL);
        quick_as = &quick_client;
        if (!quick_driven(more[in], 1))
            break;
    }
    if (in != due || more[in]->error != 2)
        broken("%d came in, and not %d, and the next one was told %llu and not CONNECTION_REFUSED", in, due, in == MANY ? 0ull : (unsigned long long)more[in]->error);
    quick_closed(more[in], 0);
    at_rest(tids[1]);
    if (alive_of[QUIC] != LAST + in)            /* (a hello takes two datagrams: one of which only the first had found room would have left a connection that nobody goes on with) */
        broken("%d connections are alive for %d clients, behind one that was told to go", alive_of[QUIC], LAST + in);
    if (tables_refused == asked_before || slots != behind)
        broken("no larger table was asked for, or there is one, of %d slots", slots);
    visited(more, 0, in, 400);
    visited(many, 0, LAST, 500);

    /* And once there is memory the next one is served, and has all of its IDs. */
    no_tables = 0;
    for (int i = 0; i < 3; i++) {
        q = quick_opened(NULL);
        quick_driven(q, 0);
        more[in++] = q;
    }
    if (slots != 2 * behind)
        broken("the table has %d slots, and not twice the %d that were too few", slots, behind);
    visited(more, 0, in, 600);
    visited(many, 0, LAST, 700);

    running = "a server over HTTP/3 that ends with a crowd";
    httpasm_server_destroy(server);
    if (alive() != 0 || alive_of[QUIC] != 0 || small_alive != small)
        broken("%d buffers, %d connections and %d smaller blocks are alive behind their server", alive(), alive_of[QUIC], small_alive - small);
    for (int i = 0; i < in; i++)
        quick_closed(more[i], 0);
    for (int i = 0; i < LAST; i++)
        quick_closed(many[i], 0);
    tids[1] = worker;
    printf("buffers: %s, over HTTP/3: a worker for %d connections has %ld KiB before the first has come, a table of %d slots for %d of them, of %d behind them, and where that could not grow it served %d\n", backend,
        ALLOWED, most / 1024, full, MANY, behind, LAST + in - 3);
}

/* stopped: the end of the servers, while some of their connections hold something: nothing is left of them. */
static void stopped(void)
{
    enum { UPLOADS = 4, DOWNLOADS = 4 };
    running = "a server that ends";
    struct lane *lanes[UPLOADS + DOWNLOADS];
    for (int k = 0; k < UPLOADS; k++)
        lanes[k] = begun(k >> 1, k & 1, 'e', 40000, 20000, 1, k & 1);
    /* The others are reading: a megabyte a second of sixteen, with a small buffer of their own, so that the server has some of the answer still when the five seconds of its grace are over. */
    for (int k = UPLOADS; k < UPLOADS + DOWNLOADS; k++) {
        int room = 65536;
        lanes[k] = opened(k >> 1 & 1, k & 1);
        setsockopt(lanes[k]->fd, SOL_SOCKET, SO_RCVBUF, &room, sizeof room);
        lanes[k]->told = 1;
        arrived(lanes[k]);
        ask(lanes[k], 'g', BIGGEST, "");
    }
    pthread_t threads[2];
    for (long began = now(), going = 0, left = DOWNLOADS; left > 0;) {
        left = 0;
        for (int k = UPLOADS; k < UPLOADS + DOWNLOADS; k++) {
            push(lanes[k], 1 << 20);
            pull(lanes[k], 5000);
            left += !lanes[k]->ended;
        }
        if (!going && now() - began > 100) {    /* (they have begun) */
            for (int secure = 0; secure < 2; secure++)
                if (pthread_create(&threads[secure], NULL, destroying, servers[secure]) != 0)
                    unready("no thread");
            going = 1;
        }
        if (now() - began > 2 * PATIENCE * 1000)
            broken("the servers did not end their connections");
        pause_ms(5);
    }
    for (int secure = 0; secure < 2; secure++)
        pthread_join(threads[secure], NULL);
    for (int two = 0; two < 2; two++)
        httpasm_upstream_destroy(relays[two]);
    httpasm_server_destroy(origin);
    for (int k = UPLOADS; k < UPLOADS + DOWNLOADS; k++) {
        if (done(lanes[k]))
            broken("an answer of %d octets was read whole before the servers' end: it shows nothing", BIGGEST);
        if (lanes[k]->notified)
            broken("HTTP/%s over TLS: an answer that was cut ended with a close_notify, as if it were whole", lanes[k]->two ? "2" : "1.1");
    }
    if (alive() != 0 || states() != 0 || small_alive != 0)
        broken("%d buffers, %d states and %d smaller blocks are alive behind their servers", alive(), states(), small_alive);
    for (int k = 0; k < UPLOADS + DOWNLOADS; k++)
        closed(lanes[k], 0);
}

/* on: every case on one backend: those over TCP, or HTTP/3's (over_quic). rounds: how often the mixed connections. */
static void on(int uring, int over_quic, int rounds)
{
    backend = uring ? "io_uring" : "epoll";
    uint64_t first = seed;
    for (int secure = 0; secure < 2; secure++) {
        httpasm_server_options options = { .handler = handler, .context = secure ? answers[1] : NULL, .workers = 1, .address4 = htonl(INADDR_LOOPBACK), .max_body = MAX_BODY,
            .flags = uring ? HTTPASM_SERVER_URING : 0, .tls = secure ? &server_tls : NULL };
        int error = 0;
        servers[secure] = httpasm_server_create(&options, &error);
        if (servers[secure] == NULL)
            unready("a server cannot be made");
    }
    httpasm_server_options options = { .handler = handler, .workers = 1, .address4 = htonl(INADDR_LOOPBACK), .max_body = MAX_BODY, .flags = uring ? HTTPASM_SERVER_URING : 0 };
    int error = 0;
    origin = httpasm_server_create(&options, &error);
    if (origin == NULL || httpasm_server_start(origin) != 0)
        unready("the third server");
    for (int two = 0; two < 2; two++) {
        httpasm_upstream_member member = { .address = { .family = AF_INET, .port = httpasm_server_port(origin), .address = { 127, 0, 0, 1 } },
            .flags = two ? HTTPASM_UPSTREAM_MEMBER_H2C : HTTPASM_UPSTREAM_MEMBER_PLAIN };
        httpasm_upstream_options way = { .members = &member, .member_count = 1, .keepalive_ms = 500 };
        relays[two] = httpasm_upstream_create(&way, &error);
        if (relays[two] == NULL)
            unready("the way to the third server");
    }
    started();
    if (httpasm_server_io(servers[0]) != (uring ? HTTPASM_SERVER_IO_URING : HTTPASM_SERVER_IO_EPOLL))
        unready("the server has another backend than it was asked for");
    if (over_quic) {
        handshakes(uring);
        printf("buffers: %s, over HTTP/3: a handshake has a buffer until it is over, and leaves nothing in it: %d buffers made for %d connections\n", backend, made(), made_of[QUIC]);
        routes(uring);
        fflush(stdout);
        return;
    }
    frames();                                   /* (first, for what a worker keeps would hide what it asks for) */
    idle();
    holding();
    gathered(0);
    gathered(1);
    rung();
    for (int secure = 0; secure < 2; secure++) {
        together(secure);
        few_buffers(secure);
        told_to_stop(secure);
        gone_meanwhile(secure, 0);
        gone_meanwhile(secure, 1);
        gone_alone(secure);
    }
    spoiled();
    newcomers();
    crossed();
    overtaken(0);
    overtaken(1);
    kept();
    steady();
    closing();
    for (int i = 0; i < rounds; i++) {
        seed = first + (uint64_t)i;
        mixed();
    }
    seed = first;
    if (short_ones[0] < 4 * rounds || short_ones[1] < 4 * rounds)
        broken("too few short answers to held requests for anything to be shown: %d over HTTP/1.1, %d over HTTP/2", short_ones[0], short_ones[1]);
    folded();
    crowded();
    running = "after all of them";
    settled(0, 0);
    int asked[6];
    for (int k = 0; k < 4; k++)
        asked[k] = without_memory(k >> 1, k & 1, 0);
    for (int secure = 0; secure < 2; secure++)
        asked[4 + secure] = without_memory(secure, 0, FIRST + 1000);
    scarce();
    cut_short(uring);
    stopped();
    if (asked[0] < 3 || asked[1] < 3 || asked[2] < 5 || asked[3] < 5 || asked[4] < 3 || asked[5] < 5)
        broken("too few buffers were refused for anything to be shown: %d, %d, %d, %d; with long heads %d and %d", asked[0], asked[1], asked[2], asked[3], asked[4], asked[5]);
    printf("buffers: %s: a connection holds one only while something is in it: %d buffers made for %u requests; %d, %d, %d, %d, %d and %d refused in their turn\n", backend, made(), numbers,
        asked[0], asked[1], asked[2], asked[3], asked[4], asked[5]);
    fflush(stdout);
}

int main(int argc, char **argv)
{
    const char *which = argc > 1 ? argv[1] : "both";
    int rounds = argc > 2 ? atoi(argv[2]) : 12;
    if (argc > 3)
        seed = strtoull(argv[3], NULL, 10);
    if ((strcmp(which, "both") != 0 && strcmp(which, "epoll") != 0 && strcmp(which, "uring") != 0) || rounds < 1 || seed == 0) {
        fprintf(stderr, "usage: buffers [both|epoll|uring [ROUNDS [SEED]]]\n");
        return 2;
    }
    /* Each backend, and on each what comes over TCP and over QUIC, all at once in processes of their own: no one's workers and blocks are another's. This one waits for them. */
    int part = 0, ended = 0, failed = 0;
    pid_t child = -1;
    for (part = 0; part < 4 && child != 0; part++)
        if ((strcmp(which, "both") == 0 || strcmp(which, part & 2 ? "uring" : "epoll") == 0) && (child = fork()) < 0)
            unready("no process for a part");
    if (child != 0) {
        while (wait(&ended) > 0)
            if (ended != 0 && failed == 0)
                failed = WIFEXITED(ended) ? WEXITSTATUS(ended) : 1;     /* (it printed what) */
        return failed;
    }
    part--;                                     /* (the loop counted once more) */
    ours = 1;
    signal(SIGALRM, late);
    alarm(ALARM);
    struct rlimit files;                        /* (crowded's connections have two descriptors each here) */
    if (getrlimit(RLIMIT_NOFILE, &files) != 0 || files.rlim_max < 4 * HOT)
        unready("this process may not have files enough");
    files.rlim_cur = 4 * HOT;
    setrlimit(RLIMIT_NOFILE, &files);
    for (int secure = 0; secure < 2; secure++)
        if ((answers[secure] = malloc(BIGGEST)) == NULL)
            unready("no memory");
    tls_made();
    pthread_t thread;
    if (pthread_create(&thread, NULL, later, NULL) != 0)
        unready("no thread");
    on(part >> 1, part & 1, rounds);
    return 0;
}
