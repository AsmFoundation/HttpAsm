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
 *   crossed    clients over HTTP/2 whose requests are relayed to a third server: an answer of that one's may come between the moment in which a client's next octets reached the buffer and the one in which
 *              they are counted (io_uring), when the connection looks as if nothing were in it;
 *   steady     large answers and large contents, one after another over a connection: the worker makes its buffers once, not once a request;
 *   kept       what a worker needs again within a second it keeps, and keeps nothing else;
 *   frames     HTTP/2's frames of the largest size that is allowed fit the first buffer, so no content of a stream asks for a larger one;
 *   refused    every buffer that a connection asks for refused in its turn: it is answered or ended, never left waiting, and the next one is served;
 *   mixed      some tens of connections at once, their octets cut at any place and sent in any order, some of them gone in the middle: each answer is its own request's, to the last octet;
 *   stopped    a server that ends while its connections hold buffers leaves none behind.
 *
 * Contents are made of their request's number, so one that has another's octets in it, or is a few octets off, is found.
 *
 * Usage: buffers [both|epoll|uring [ROUNDS [SEED]]]
 *   both     the servers on epoll, then on io_uring: what it does unless said
 *   ROUNDS   so many times the mixed connections, each time others: 12 unless said
 *   SEED     where they start: a failure prints its own
 * Exit status: 0; 1 when a rule was broken (printed: the case, the connection, what came); 2 on a setup error.
 * Build: tests/native/build.sh.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#include "httpasm.h"

enum {
    FIRST = 16384,              /* a buffer of the smallest size holds so many octets, and each larger size four times as many, */
    EXTRA = 4096,               /* and so many more each (driver.inc: HA_BUFFER_INITIAL; HA_BUFFER_EXTRA, the room for a head's fields) */
    CLASSES = 5,                /* so many sizes are kept by a worker, */
    LARGER = CLASSES,           /* and this stands for all that are larger than those, made for one content each */
    REST = 1000,                /* ms: a worker looks so often at what it keeps (HA_BUFFER_REST_MS) */
    PAGE = 4096,
    BLOCKS = 512,               /* buffers alive at once, at the most */
    BIGGEST = 16 << 20,         /* the largest answer: more than a client that does not read finds room for in the two kernels' sockets */
    MAX_BODY = 4 << 20,         /* the servers' max_body */
    ASKS = 600,                 /* requests of one connection, at the most */
    HELD = 256,                 /* requests that are answered later, at once */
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
extern void *__libc_realloc(void *, size_t);
extern void __libc_free(void *);

static _Thread_local int ours;                  /* 1 on this program's own threads: only what the servers' workers ask for is counted */
static struct { uint8_t *at; size_t size; } blocks[BLOCKS];     /* the buffers that are alive */
static pthread_mutex_t blocks_lock = PTHREAD_MUTEX_INITIALIZER;
static _Atomic int alive_of[CLASSES + 1], made_of[CLASSES + 1]; /* by size: so many are alive, so many were made */
static _Atomic int left_alone, refusing;        /* the next buffers asked for: so many are given, and so many refused then */
static _Atomic int refused;                     /* so many were refused */

/* class_of: which size of buffer n octets are, or -1 when no buffer is so large. */
static int class_of(size_t n)
{
    for (int c = 0; c < CLASSES; c++)
        if (n == ((size_t)FIRST << (2 * c)) + EXTRA)
            return c;
    return n > ((size_t)FIRST << (2 * (CLASSES - 1))) + EXTRA ? LARGER : -1;
}

/* refuses: whether the next buffer is to be refused. */
static int refuses(void)
{
    if (atomic_load(&refusing) == 0)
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

void *malloc(size_t n)
{
    int class = ours ? -1 : class_of(n);
    if (class < 0)
        return __libc_malloc(n);
    if (refuses()) {
        errno = ENOMEM;
        return NULL;
    }
    size_t pages = whole(n);
    uint8_t *from = mmap(NULL, pages + PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (from == MAP_FAILED || mprotect(from + pages, PAGE, PROT_NONE) != 0)
        unready("no pages for a buffer");
    uint8_t *at = from + (pages - n) / 16 * 16;         /* its end where the page begins that nobody may touch (a buffer's size is a whole number of pages, one that is larger than all may miss it by 15 octets) */
    pthread_mutex_lock(&blocks_lock);
    int i = 0;
    while (i < BLOCKS && blocks[i].at != NULL)
        i++;
    if (i < BLOCKS) {
        blocks[i].at = at;
        blocks[i].size = n;
    }
    pthread_mutex_unlock(&blocks_lock);
    if (i == BLOCKS)
        broken("more than %d buffers are alive", BLOCKS);
    atomic_fetch_add(&alive_of[class], 1);
    atomic_fetch_add(&made_of[class], 1);
    return at;
}

void free(void *p)
{
    size_t n = 0;
    if (p != NULL) {
        pthread_mutex_lock(&blocks_lock);
        for (int i = 0; i < BLOCKS; i++)
            if (blocks[i].at == p) {
                n = blocks[i].size;
                blocks[i].at = NULL;
                break;
            }
        pthread_mutex_unlock(&blocks_lock);
    }
    if (n == 0) {
        __libc_free(p);
        return;
    }
    atomic_fetch_sub(&alive_of[class_of(n)], 1);
    munmap((uint8_t *)p - (whole(n) - n) / 16 * 16, whole(n) + PAGE);
}

void *realloc(void *p, size_t n)
{
    if (p != NULL) {
        pthread_mutex_lock(&blocks_lock);
        for (int i = 0; i < BLOCKS; i++)
            if (blocks[i].at == p)
                broken("a worker's buffer of %zu octets was reallocated, where it is given back and a larger one taken", blocks[i].size);
        pthread_mutex_unlock(&blocks_lock);
    }
    return __libc_realloc(p, n);                /* (a server's connection has no other memory of these sizes that grows) */
}

/* alive: how many buffers there are, held by a connection or kept by a worker. */
static int alive(void)
{
    int n = 0;
    for (int c = 0; c <= CLASSES; c++)
        n += atomic_load(&alive_of[c]);
    return n;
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
 *   r  as e, but relayed: the handler asks a third server for it, whose answer is the answer
 * A handler holds the whole request to that: its target, its field and its content lie in the connection's buffer. */

static httpasm_server *servers[2];              /* in the clear, over TLS */
static uint16_t ports[2];
static httpasm_server *origin;                  /* and the third, to which requests are relayed */
static httpasm_upstream *relay;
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
static _Atomic int gate;                        /* where w's handler is: a worker in it (ENTERED) goes on once the test says so (LET_GO) */
static _Atomic uint32_t nobodys;                /* a request whose client has gone before its turn came: no handler may see it */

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
    if (length != (kind == 'g' || kind == 'w' ? 0 : *n))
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

/* relayed: the third server's answer, which is the client's. */
static void relayed(void *context, httpasm_exchange *exchange, const httpasm_client_response *response, int error)
{
    (void)context;
    if (error != 0 || response->head.status != 200)
        broken("a relayed request was not answered: %d", error);
    if (httpasm_exchange_respond(exchange, 200, NULL, 0, response->body, response->body_length) != 0)
        broken("a relayed answer was refused");
}

static void handler(void *context, httpasm_exchange *exchange)
{
    int secure = context != NULL;               /* (the context is the TLS server's answers, or NULL) */
    uint32_t whose;
    size_t n, length;
    char kind = request_of(exchange, &whose, &n);
    const uint8_t *content = httpasm_exchange_body(exchange, &length);
    atomic_store(&tids[secure], (int)syscall(SYS_gettid));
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
    if (kind == 'r') {
        char target[40], number[16];
        httpasm_field field = { .name = (const uint8_t *)"x-whose", .name_length = 7, .value = (const uint8_t *)number };
        httpasm_request request = { .method = (const uint8_t *)"POST", .method_length = 4, .target = (const uint8_t *)target, .authority = (const uint8_t *)"a", .authority_length = 1, .fields = &field, .field_count = 1 };
        field.value_length = (uint32_t)snprintf(number, sizeof number, "%u", whose);
        request.target_length = (uint32_t)snprintf(target, sizeof target, "/e/%u/%zu", whose, n);
        if (httpasm_exchange_send(exchange, relay, &request, content, length, relayed, NULL) != 0)
            broken("a request was not relayed");
        return;
    }
    if (kind == 'w') {
        atomic_store(&gate, ENTERED);
        while (atomic_load(&gate) != LET_GO)
            pause_ms(1);
        answers_up_to(may_answer_next);
        while (held_up_to(may_answer_next) != 0)
            pause_ms(1);
        atomic_store(&gate, OPEN);
    }
    if (kind == 'g' || kind == 'w') {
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
        if (httpasm_exchange_respond(exchange, 200, NULL, 0, content, length) != 0)
            broken("a held request's answer was refused");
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
    int holds;                  /* so many buffers the server is to hold for it */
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
    struct { uint32_t whose; size_t n, came; } asked[ASKS];     /* the answers that are to come: whose content, how much of it, how much came (HTTP/2) */
    int asks, answered;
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
        frame(l, 8, 0, 0, credit, sizeof credit);       /* and the connection's window: answers of any size go without waiting for us */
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
    free(l);
}

/* ask: a request behind what is to go: its kind as the handler knows it, n octets of content there, back, or both. more: fields of its own besides, whole lines (HTTP/1.1). */
static void ask(struct lane *l, char kind, size_t n, const char *more)
{
    uint32_t whose = ++numbers;
    size_t length = kind == 'g' || kind == 'w' ? 0 : n;
    char head[400];
    uint8_t *content = malloc(length + 1);
    if (content == NULL || l->asks == ASKS)
        unready("no room for a request");
    for (size_t i = 0; i < length; i++)
        content[i] = octet(whose, i);
    if (!l->two) {
        int k = snprintf(head, sizeof head, "%s /%c/%u/%zu HTTP/1.1\r\nHost: a\r\nx-whose: %u\r\n%s", kind == 'g' || kind == 'w' ? "GET" : "POST", kind, whose, n, whose, more);
        if (kind != 'g' && kind != 'w')
            k += snprintf(head + k, sizeof head - (size_t)k, "Content-Length: %zu\r\n", length);
        k += snprintf(head + k, sizeof head - (size_t)k, "\r\n");
        put(l, head, (size_t)k);
        put(l, content, length);
    } else {
        /* HPACK without its tables' help but for the static one: :method, :scheme http, and three literals that nobody adds to a table. */
        char target[40], number[16];
        uint32_t stream = 2 * (uint32_t)l->asks + 1;
        int t = snprintf(target, sizeof target, "/%c/%u/%zu", kind, whose, n), w = snprintf(number, sizeof number, "%u", whose);
        int k = snprintf(head, sizeof head, "%c\x86\x04%c%s\x01\x01" "a%c\x07x-whose%c%s", kind == 'g' || kind == 'w' ? 0x82 : 0x83, t, target, 0x10, w, number);
        frame(l, 1, length == 0 ? 5 : 4, stream, head, (size_t)k);
        for (size_t gone = 0; gone < length;) {
            size_t part = length - gone < 16384 ? length - gone : 16384;
            frame(l, 0, gone + part == length, stream, content + gone, part);
            gone += part;
        }
    }
    free(content);
    l->asked[l->asks].whose = whose;
    l->asked[l->asks].came = 0;
    l->asked[l->asks++].n = kind == 'u' ? 0 : n;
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
        size_t *came = &l->asked[stream / 2].came;
        if (type == 1) {
            if (*came != 0 || n == 0 || f[0] != 0x88)           /* (:status 200, the static table's eighth) */
                gone_wrong(l, "stream %u's head begins with %02x", stream, n == 0 ? 0 : f[0]);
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

/* settled: soon so many buffers are alive and no others, and stay it: what the connections hold, for a worker has given back what it kept by its second look. */
static void settled(int expected)
{
    long until = now() + PATIENCE * 1000;
    while (alive() != expected) {
        if (now() > until)
            broken("%d buffers are alive after %d s, where the connections hold %d (by size: %d %d %d %d %d, larger ones %d)", alive(), PATIENCE, expected,
                alive_of[0], alive_of[1], alive_of[2], alive_of[3], alive_of[4], alive_of[LARGER]);
        pause_ms(5);
    }
    pause_ms(REST * 3 / 2);
    if (alive() != expected)
        broken("%d buffers are alive a look later, where the connections hold %d still", alive(), expected);
}

/* ---- The cases. */

/* wakes: how often a thread went to sleep since it began, which is how often it was woken. */
static long wakes(int tid)
{
    char path[64], line[200];
    long n = -1;
    snprintf(path, sizeof path, "/proc/self/task/%d/status", tid);
    FILE *file = fopen(path, "r");
    if (file == NULL)
        unready("no status of a worker's thread");
    while (fgets(line, sizeof line, file) != NULL)
        if (sscanf(line, "voluntary_ctxt_switches: %ld", &n) == 1)
            break;
    fclose(file);
    return n;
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
    settled(0);
    /* Nothing is there to look at any more, so nothing wakes the workers. (The connections' idle timeout is a minute.) */
    long were[2] = { wakes(tids[0]), wakes(tids[1]) };
    pause_ms(REST * 3 / 2);
    for (int secure = 0; secure < 2; secure++)
        if (wakes(tids[secure]) != were[secure])
            broken("a worker with nothing to do woke up %ld times in %d ms", wakes(tids[secure]) - were[secure], REST * 3 / 2);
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
 *   buffers: so many the server is to hold for it. */
static struct lane *begun(int secure, int two, char kind, size_t n, long cut, int buffers)
{
    struct lane *l = opened(secure, two);
    ask(l, 'g', 1, "");
    driven(l);
    ask(l, kind, n, "");
    sent(l, cut);
    l->holds = buffers;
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
        begun(0, 0, 'g', 10, -1, 1),
        begun(0, 0, 'g', 10, -20, 1),
        begun(0, 0, 'g', 10, 1, 1),
        /* A content of which nothing came, a half, all but an octet. */
        begun(0, 0, 'e', 5000, 5000, 1),
        begun(0, 0, 'e', 5000, 2500, 1),
        begun(0, 0, 'e', 5000, 1, 1),
        /* A large one, whose input outgrew the buffer that has the fields' records: that one stays, for they are in it. */
        begun(0, 0, 'e', 300000, 100000, 2),
        begun(0, 0, 'e', 1500000, 1, 2),
        /* Requests that another thread answers later. */
        begun(0, 0, 'h', 0, 0, 1),
        begun(0, 0, 'h', 9000, 0, 1),
        begun(0, 0, 'h', 200000, 0, 2),
        begun(0, 0, 'h', 100, 0, 1),
        /* An answer that nobody reads. */
        begun(0, 0, 'g', BIGGEST, 0, 1),
        /* HTTP/2: a frame of which a part came, a head's, a content's. A request that waits for its answer is its stream's, not the connection's: it holds nothing. */
        begun(0, 1, 'g', 10, 12, 1),
        begun(0, 1, 'e', 16384, 9000, 1),
        begun(0, 1, 'e', 20000, 3, 1),
        begun(0, 1, 'h', 12000, 0, 0),
        begun(0, 1, 'g', BIGGEST, 0, 1),
        /* Over TLS a handshake holds its engine's memory, also before its client says a word, */
        greeted(0, 1),
        /* and the records' buffer once a part of its hello is there. */
        greeted(100, 2),
        /* After it a record of which a part came holds the records' buffer alone, */
        begun(1, 0, 'g', 10, -3, 1),
        begun(1, 0, 'g', 10, 1, 1),
        begun(1, 1, 'g', 10, 5, 1),
        /* a content of which some records came and a part of one more the input as well; */
        begun(1, 0, 'e', 14000, 700, 2),
        /* a request that is answered later its input alone, over HTTP/2 nothing; */
        begun(1, 0, 'h', 3000, 0, 1),
        begun(1, 1, 'h', 3000, 0, 0),
        /* and an answer that nobody reads its octets, and the records made of the first of them. */
        begun(1, 0, 'g', BIGGEST, 0, 2),
    };
    enum { MANY = sizeof lanes / sizeof lanes[0], WITH_ANOTHER = 11 };
    int holds = 0;
    for (int i = 0; i < MANY; i++)
        holds += lanes[i]->holds;
    ask(lanes[WITH_ANOTHER], 'e', 4000, "");    /* one more request behind one that waits: it lies in the same input */
    sent(lanes[WITH_ANOTHER], 0);
    others(120);
    settled(holds);
    answers_up_to(UINT32_MAX);
    for (int i = 0; i < MANY; i++) {
        driven(lanes[i]);
        ask(lanes[i], 'e', 2000, "");           /* and it goes on */
        driven(lanes[i]);
    }
    settled(0);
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

/* kept_busy: a worker's next request keeps it in the handler until the thread that answers later has given all that it may from now on, the answers to requests with numbers up to `whose`: all of them
 *   are there at once when the worker comes to them. meanwhile: a connection whose client leaves while the worker is kept, or NULL. */
static void kept_busy(int secure, uint32_t whose, struct lane *meanwhile)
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
    if (meanwhile != NULL)
        closed(meanwhile, 0);
    atomic_store(&gate, LET_GO);
    driven(busy);
    closed(busy, 1);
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
    pause_ms(20);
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

/* kept: ten connections in the middle of a request at once, again and again: between two looks of the worker's all ten buffers were needed, so none of them goes, and none has to be made anew. */
static void kept(void)
{
    enum { AT_ONCE = 10, ROUNDS = 9 };
    running = "buffers that are needed again within a second";
    for (int again = 0;; again++) {
        int before = 0;
        long longest = 0, last = 0;
        for (int round = 0; round < ROUNDS; round++) {
            struct lane *lanes[AT_ONCE];
            for (int i = 0; i < AT_ONCE; i++)
                lanes[i] = begun(0, 0, 'e', 3000, 1000, 1);
            pause_ms(20);                       /* (the last of them was read) */
            if (round == 0)
                before = made();
            else if (now() - last > longest)
                longest = now() - last;
            for (int i = 0; i < AT_ONCE; i++) {
                driven(lanes[i]);
                closed(lanes[i], 1);
            }
            last = now();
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

/* without_memory: every buffer that one connection asks for refused in its turn: the first of them, the second, and so on until it asks for no more. Over TLS one of them must not matter, the one of
 * four records that a large answer is sealed into: a smaller one does.
 *   Returns how many there were. */
static int without_memory(int secure, int two)
{
    static char name[100];
    int met = 0, survived = 0;
    for (int k = 0;; k++) {
        snprintf(name, sizeof name, "no memory for buffer %d of a connection over HTTP/%s%s", k + 1, two ? "2" : "1.1", secure ? " and TLS" : "");
        running = name;
        httpasm_server_stop(servers[secure]);   /* its worker's buffers go with it: the next one has to ask for each */
        if (httpasm_server_start(servers[secure]) != 0)
            unready("the server again");
        ports[secure] = httpasm_server_port(servers[secure]);
        refused = 0;
        left_alone = k;
        refusing = 1;
        struct lane *l = opened(secure, two);
        l->may_end = 1;
        ask(l, 'e', 30000, "");
        int whole = driven(l);
        refusing = 0;
        int was = refused;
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

/* on: every case on one backend. */
static void on(int uring, int rounds)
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
    httpasm_upstream_member member = { .address = { .family = AF_INET, .port = httpasm_server_port(origin), .address = { 127, 0, 0, 1 } }, .flags = HTTPASM_UPSTREAM_MEMBER_PLAIN };
    httpasm_upstream_options way = { .members = &member, .member_count = 1, .keepalive_ms = 500 };
    relay = httpasm_upstream_create(&way, &error);
    if (relay == NULL)
        unready("the way to the third server");
    started();
    if (httpasm_server_io(servers[0]) != (uring ? HTTPASM_SERVER_IO_URING : HTTPASM_SERVER_IO_EPOLL))
        unready("the server has another backend than it was asked for");
    frames();                                   /* (first, for what a worker keeps would hide what it asks for) */
    idle();
    holding();
    gathered(0);
    gathered(1);
    crossed();
    kept();
    steady();
    closing();
    for (int i = 0; i < rounds; i++) {
        seed = first + (uint64_t)i;
        mixed();
    }
    seed = first;
    running = "after all of them";
    settled(0);
    int asked[4];
    for (int k = 0; k < 4; k++)
        asked[k] = without_memory(k >> 1, k & 1);
    /* The end of a server whose connections hold something: nothing is left of it. */
    running = "a server that ends";
    struct lane *lanes[4];
    for (int k = 0; k < 4; k++)
        lanes[k] = begun(k >> 1, k & 1, 'e', 40000, 20000, 1);
    for (int secure = 0; secure < 2; secure++)
        httpasm_server_destroy(servers[secure]);
    httpasm_upstream_destroy(relay);
    httpasm_server_destroy(origin);
    if (alive() != 0)
        broken("%d buffers are alive behind their servers", alive());
    for (int k = 0; k < 4; k++)
        closed(lanes[k], 0);
    if (asked[0] < 3 || asked[1] < 3 || asked[2] < 5 || asked[3] < 5)
        broken("too few buffers were refused for anything to be shown: %d, %d, %d, %d", asked[0], asked[1], asked[2], asked[3]);
    printf("buffers: %s: a connection holds one only while something is in it: %d buffers made for %u requests; %d, %d, %d and %d refused in their turn\n", backend, made(), numbers,
        asked[0], asked[1], asked[2], asked[3]);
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
    ours = 1;
    signal(SIGALRM, late);
    alarm(ALARM);
    for (int secure = 0; secure < 2; secure++)
        if ((answers[secure] = malloc(BIGGEST)) == NULL)
            unready("no memory");
    tls_made();
    pthread_t thread;
    if (pthread_create(&thread, NULL, later, NULL) != 0)
        unready("no thread");
    if (strcmp(which, "uring") != 0)
        on(0, rounds);
    if (strcmp(which, "epoll") != 0)
        on(1, rounds);
    return 0;
}
