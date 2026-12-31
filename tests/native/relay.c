/*
 * relay.c - what a reverse proxy tells its client when its worker has no memory, or no descriptor (src/HttpAsm/proxy.asm, exchange.asm): an answer, or the end of the connection, and never nothing.
 *
 * The proxy answers its client from its upstream's done(). What it relays is copied for that, which asks for memory, and where there is none it says 503 instead. Until 2026-12-26 those few words asked for memory too. Where they found
 * none either the request was nobody's any more: its client waited for as long as it cared to, for no deadline of the server's ends such a connection. A worker has room of its own for them now. No test had seen it, since
 * tests/native/faults.c fails one allocation at a time, and it takes two.
 *
 * So here a server runs the proxy before an origin, which is another server of this program's. Once a request is on its way, the proxy's worker loses its next allocations: so many are left alone, and then one, two, three or all of them
 * fail, from the first one on to the last there is. Every request comes over a connection of its own, in HTTP/1.1 or HTTP/2, for a small content, a large one or the head alone (HEAD), and goes to an origin that is spoken to in either,
 * over a connection that was idle in the pool. And a done() that is no proxy's is asked beside them, for what a program gets that relays by itself: a content without a field, and a HEAD's length alone.
 *
 * The client must have, within WAIT seconds, one of these:
 *   - the origin's answer, whole;
 *   - an answer of the proxy's own, a 503 without content;
 *   - over HTTP/2, its stream's reset (INTERNAL_ERROR);
 *   - the connection's end, before anything of an answer came: an answer goes whole or not at all (tests/native/edges.c), and the window is wide enough for all of one here.
 * The last three only where an allocation failed. Then memory is there again, and the next request must have the origin's answer.
 *
 * And since 2026-12-28 an answer lies in the memory that its request has left over, where that is enough, and asks for none (exchange.room). So some of the requests here have as many fields as it takes to leave nothing, and the
 * rest none but their own: what a worker's own room is for shows with the first kind alone. How many that is this program finds out by itself, with an answer from another thread. Such a one never gets the worker's room, for any
 * number of them may wait for one worker at once, which frees each: a status alone, given without memory, is taken beside a request of few fields and refused, for that reason, beside one of many. Then it is given with memory.
 * (Over HTTP/2 the first that is refused has the worker give larger blocks to the streams behind it, for a while. So before each request that is to leave no room come as many as it takes to have small ones again.)
 *
 * And nothing is wrong with the origin where no connection to it can be made: a client is told 503 for that too, once the upstream has tried for as long as it may (TRY). So the proxy's worker gets no socket, for each of the three
 * reasons there are (EMFILE, ENFILE, ENOBUFS). And it loses its allocations in the same way over connections that are still to be made, from the first one of a request's handler on. A connection's own must be among them, or nothing was
 * shown: a request that has none waits for the upstream's next look, and is told or answered behind that.
 *
 * When the servers are gone, every block that the library asked for has been given back. That room of a worker's is none of malloc's: whoever took it for one would give malloc what it never gave, and end this program.
 *
 * Usage: relay [both|epoll|uring]
 *   both    the servers on epoll and, at the same time in a process of its own, on io_uring: what it does unless said
 * Exit status: 0; 1 when a rule was broken (printed: the request, and what came); 2 on a setup error.
 * Build: tests/native/build.sh.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <link.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "httpasm.h"

enum {
    LARGE = 300000,             /* the largest content there is */
    MOST = 60,                  /* more allocations than one request makes on its way: a sweep that has not ended by then never does */
    FIELDS = 128,               /* so many fields a server takes of a request unless it is told otherwise (max_fields), Host among them */
    ALL = 999,                  /* so many failures: every allocation from there on */
    LARGE_FOR = 32,             /* HA_H2_LARGE_FOR of the library's internal/driver.inc (small_blocks) */
    TRY = 200,                  /* ms: a request whose connection to the origin broke waits for another, and where none can be made for so long it is told so (httpasm_upstream_options.try_duration_ms). That it waits is no fault.
                                   (The upstream looks every 250 ms: one look, and it is over) */
    WAIT = 5,                   /* s: a client that hears nothing for so long was forgotten */
    ALARM = 600,                /* s: a run that takes longer hangs */
};

static const int runs_of[] = { 1, 2, 3, ALL };  /* how many fail in a row */

/* What is asked for: a content that fits everywhere, into an input as it is at first and into an output; one for which both have to grow; and that one's head, which declares it and has nothing behind it. The first and the last
 * once by a request that leaves room for a short answer, and once by one that does not. */
typedef struct {
    const char *method;
    size_t n;                   /* the content's octets */
    int full;                   /* 1: the request has as many fields as leave no room beside it (full_of) */
} asking;
static const asking askings[] = { { "GET", 1000, 0 }, { "GET", 1000, 1 }, { "GET", LARGE, 0 }, { "HEAD", LARGE, 0 }, { "HEAD", LARGE, 1 } };
static int fields;                              /* so many fields has the next request besides those that it needs */
static int full_of[3];                          /* and with so many over HTTP/1.1 [1] and over HTTP/2 [2] it leaves room for no answer (answered_later) */

/* follow: so many of the octets that an answer declares come behind its head. */
static size_t follow(const asking *what, long length)
{
    return strcmp(what->method, "HEAD") == 0 ? 0 : (size_t)length;
}

/* ---- What failed. */

static char running[240] = "the beginning";     /* the request, as it is printed when it breaks a rule */

/* broken: a rule was broken; the end, with a sentence. */
static _Noreturn void __attribute__((format(printf, 1, 2))) broken(const char *format, ...)
{
    va_list list;
    va_start(list, format);
    fprintf(stderr, "relay: FAILED: %s: ", running);
    vfprintf(stderr, format, list);
    fprintf(stderr, "\n");
    va_end(list);
    exit(1);
}

/* unready: what this program needs is not there. */
static _Noreturn void unready(const char *what)
{
    fprintf(stderr, "relay: %s: %s (errno %d)\n", running, what, errno);
    exit(2);
}

/* ---- Memory. The library's malloc, calloc, realloc and free are these: libhttpasm.so binds them here, as every program's own come first. Each block has 16 octets in front of it: its size, with a bit for "the library asked for it",
 * and MARK, which stands where a block of the C library's own (aligned_alloc's) has its size, never that number. Only what the library asks for is counted, and only that can fail: the C library's own calls on the same thread go on. */

extern void *__libc_malloc(size_t);
extern void __libc_free(void *);

#define MARK 0x5E1A5E1A5E1A5E1Au

static uintptr_t code_from, code_to;            /* the library's code: who asked is told by the return address */
static _Atomic long live;                       /* so many blocks that it asked for are not given back yet */
enum { NOBODY, WORKER, LATE };                  /* threads whose allocations may fail: the proxy's one worker, as its handler finds, and the one that answers later */
static _Thread_local int who;                   /* which of them this is */
static _Atomic int loses = WORKER;              /* and whose turn it is */
static _Atomic int left_alone, failing;         /* its next allocations: so many of them are left alone, and so many fail then */
static _Atomic int failures;                    /* so many failed, for this request */

/* find_library: (dl_iterate_phdr's) where libhttpasm.so's code lies. */
static int find_library(struct dl_phdr_info *object, size_t size, void *nothing)
{
    (void)size;
    (void)nothing;
    if (strstr(object->dlpi_name, "libhttpasm.so") == NULL)
        return 0;
    for (int i = 0; i < object->dlpi_phnum; i++)
        if (object->dlpi_phdr[i].p_type == PT_LOAD && (object->dlpi_phdr[i].p_flags & PF_X)) {
            code_from = object->dlpi_addr + object->dlpi_phdr[i].p_vaddr;
            code_to = code_from + object->dlpi_phdr[i].p_memsz;
        }
    return 1;
}

/* the_librarys: whether a return address is in its code. */
static int the_librarys(const void *caller)
{
    return (uintptr_t)caller >= code_from && (uintptr_t)caller < code_to;
}

/* fails: whether the library's allocation that is asked for now is to fail. */
static int fails(void)
{
    if (who != loses || failing == 0)
        return 0;
    if (left_alone > 0) {
        left_alone--;
        return 0;
    }
    failing--;
    failures++;
    errno = ENOMEM;
    return 1;
}

/* given: a block of n octets, or NULL where the C library has none. counted: the library asked for it. */
static void *given(size_t n, int counted)
{
    uint64_t *block = __libc_malloc(n + 16);
    if (block == NULL)
        return NULL;
    block[0] = (uint64_t)n << 1 | (uint64_t)counted;
    block[1] = MARK;
    if (counted)
        atomic_fetch_add(&live, 1);
    return block + 2;
}

void *malloc(size_t n)
{
    int counted = the_librarys(__builtin_return_address(0));
    return counted && fails() ? NULL : given(n, counted);
}

void *calloc(size_t count, size_t size)
{
    int counted = the_librarys(__builtin_return_address(0));
    size_t n;
    if (__builtin_mul_overflow(count, size, &n) || (counted && fails()))
        return NULL;
    void *block = given(n, counted);
    return block == NULL ? NULL : memset(block, 0, n);
}

void free(void *p)
{
    if (p == NULL)
        return;
    uint64_t *block = (uint64_t *)p - 2;
    if (block[1] != MARK) {                     /* aligned_alloc's; or what nobody gave, which ends the program there */
        __libc_free(p);
        return;
    }
    block[1] = 0;
    if (block[0] & 1)
        atomic_fetch_sub(&live, 1);
    __libc_free(block);
}

void *realloc(void *p, size_t n)
{
    int counted = the_librarys(__builtin_return_address(0));
    if (counted && fails())
        return NULL;                            /* (p stays as it was) */
    void *block = given(n, counted);
    if (block == NULL || p == NULL)
        return block;
    size_t was = (size_t)(((uint64_t *)p)[-2] >> 1);
    if (((uint64_t *)p)[-1] != MARK)
        broken("a block of nobody's was to grow");
    memcpy(block, p, was < n ? was : n);
    free(p);
    return block;
}

/* ---- The servers. */

static uint8_t content[LARGE];                  /* every content is its first octets */
static uint8_t long_value[1200];                /* a field's of the origin's answers, longer than all of the room that a worker keeps: an answer with fields must never be written there */

/* octets_of: how many octets a request asks for: N for /N. */
static size_t octets_of(const httpasm_request *request)
{
    char target[32];
    snprintf(target, sizeof target, "%.*s", (int)request->target_length, (const char *)request->target);
    size_t n = strtoul(target + 1, NULL, 10);
    if (n > sizeof content)
        broken("nobody asked for %s", target);
    return n;
}

/* origin_handler: the origin's. */
static void origin_handler(void *context, httpasm_exchange *exchange)
{
    (void)context;
    httpasm_field field = { .name = (const uint8_t *)"X-Long", .value = long_value, .name_length = 6, .value_length = sizeof long_value };
    int result = httpasm_exchange_respond(exchange, 200, &field, 1, content, octets_of(httpasm_exchange_request(exchange)));
    if (result != 0)
        broken("the origin could not answer: %d", result);
}

/* The ways to the origin. Four are proxies, each the only route to an upstream of its own: the origin spoken to in HTTP/1.1 or in HTTP/2, over a connection that stays in the pool or over one that has to be made first. The fifth is none: a
 * request is sent on, and own_done answers it. */
enum { KEPT_1, ONCE_1, KEPT_2, ONCE_2, OWN_DONE, WAYS, LATER = WAYS };
static const char *const way_names[WAYS] = { "HTTP/1.1, idle in the pool", "HTTP/1.1, still to be made", "HTTP/2, idle in the pool", "HTTP/2, still to be made", "HTTP/1.1, idle in the pool, a done() of the program's own" };
static httpasm_upstream *upstreams[WAYS];
static httpasm_proxy *proxies[OWN_DONE];
static _Atomic int through;                     /* which of them the next request goes */
static _Atomic int plan_first, plan_fail;       /* and what its worker loses once it is on its way: left_alone and failing then */
static _Atomic int from_start;                  /* that loss begins with its handler, not behind it */
static _Atomic int no_socket;                   /* what a worker's socket() fails with from its first request on, for good; 0: nothing */

/* refuse_sockets: the calling thread's socket() fails with an errno from here on (a seccomp filter: the library makes the call itself, so no function of this program's could stand before it). */
static void refuse_sockets(int error)
{
    struct sock_filter filter[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_socket, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (uint32_t)error),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog program = { sizeof filter / sizeof filter[0], filter };
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 || prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &program) != 0)
        unready("a filter that refuses sockets");
}

/* own_done: a done() that is no proxy's. It has no field to give, so of what it says only a content can lack memory. A HEAD's answer declares one and has none, and a status alone has nothing: neither may be refused, whatever fails.
 * A status that no answer has must be, by its rule and not for want of memory, and the exchange is still to be answered then. */
static void own_done(void *context, httpasm_exchange *exchange, const httpasm_client_response *answer, int error)
{
    (void)context;
    (void)error;
    int result = httpasm_exchange_respond(exchange, 600, NULL, 0, NULL, 0);
    if (result != -(HTTPASM_ERROR_RULE + HTTPASM_ERROR_STATUS))
        broken("a status of 600 was not refused by its rule: %d", result);
    if (answer != NULL) {
        const httpasm_request *request = httpasm_exchange_request(exchange);
        int head = request->method_id == HTTPASM_METHOD_HEAD;
        result = httpasm_exchange_respond(exchange, 200, NULL, 0, head ? NULL : answer->body, octets_of(request));
        if (result == 0)
            return;
        if (head || result != -ENOMEM)
            broken("an answer in a done() was refused: %d", result);
    }
    result = httpasm_exchange_respond(exchange, 503, NULL, 0, NULL, 0);
    if (result != 0)
        broken("a status alone was refused in a done(): %d", result);
}

/* later: (a thread) a deferred request's answer, a status alone, given without memory, and with it where that was refused. */
static _Atomic int later_refused, later_over;   /* whether it was; and that the thread is done, behind which another one may lose its memory */
static void *later(void *exchange)
{
    who = LATE;
    loses = LATE;
    failing = ALL;
    int result = httpasm_exchange_respond(exchange, 503, NULL, 0, NULL, 0);
    failing = 0;
    loses = WORKER;
    if (result != 0 && result != -ENOMEM)
        broken("without memory another thread's answer was refused for something else: %d", result);
    later_refused = result != 0;
    if (result != 0 && (result = httpasm_exchange_respond(exchange, 503, NULL, 0, NULL, 0)) != 0)
        broken("another thread's answer was refused: %d", result);
    later_over = 1;
    return NULL;
}

/* front_handler: the request sent on its way, and then its worker's loss. What comes behind this is a connection's making, if there is none, the answer's coming, and done(). (LATER: nobody's way, a thread of its own answers.) */
static void front_handler(void *context, httpasm_exchange *exchange)
{
    (void)context;
    static _Thread_local int refused;
    who = WORKER;
    if (no_socket != 0 && !refused) {
        refused = 1;
        refuse_sockets(no_socket);
    }
    if (through == LATER) {
        pthread_t thread;
        if (httpasm_exchange_defer(exchange) != 0 || pthread_create(&thread, NULL, later, exchange) != 0 || pthread_detach(thread) != 0)
            broken("nobody is there to answer later");
        return;
    }
    if (from_start) {
        left_alone = plan_first;
        failing = plan_fail;
    }
    if (through == OWN_DONE) {
        const httpasm_request *came = httpasm_exchange_request(exchange);
        httpasm_request request = { .method = came->method, .method_length = came->method_length, .target = came->target, .target_length = came->target_length, .authority = came->authority, .authority_length = came->authority_length };
        int result = httpasm_exchange_send(exchange, upstreams[OWN_DONE], &request, NULL, 0, own_done, NULL);
        if (result != 0)
            broken("a request was not sent on: %d", result);
    } else {
        httpasm_proxy_handler(proxies[through], exchange);
    }
    if (!from_start) {
        left_alone = plan_first;
        failing = plan_fail;
    }
}

/* ---- The client: one connection for each request. */

enum { WHOLE, OWN, RESET, CLOSED, OUTCOMES };
static const char *const outcome_names[OUTCOMES] = { "the origin's answer", "an answer of the proxy's own", "a reset", "the connection's end" };

static uint16_t port;                           /* the proxy's server */
static int fd;
static uint8_t in[LARGE + 65536];               /* what came: an answer, its head and its frames, */
static size_t have;                             /* so many octets of it */

/* opened: a connection to the proxy. */
static void opened(void)
{
    struct sockaddr_in to = { .sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    struct timeval patience = { WAIT, 0 };
    struct linger none = { 1, 0 };              /* a close is a reset: thousands of connections leave no port behind that waits a minute to be used again */
    int one = 1;
    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0 || setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &patience, sizeof patience) != 0 || setsockopt(fd, SOL_SOCKET, SO_LINGER, &none, sizeof none) != 0
        || setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one) != 0 || connect(fd, (struct sockaddr *)&to, sizeof to) != 0)
        unready("no connection to the proxy");
    have = 0;
}

/* sent: octets on their way. */
static void sent(const void *octets, size_t n)
{
    if (send(fd, octets, n, MSG_NOSIGNAL) != (ssize_t)n)
        unready("the request did not go");
}

/* more: waits for more octets. Returns 1, or 0 when the server closed; nothing for WAIT seconds is what this program looks for. */
static int more(void)
{
    if (have == sizeof in)
        broken("more than %zu octets came", have);
    ssize_t k;
    do                                          /* this thread made the servers, and so an io_uring server's ring: the kernel tells it when that ring goes, some time behind the server's stop, */
        k = recv(fd, in + have, sizeof in - have, 0);
    while (k < 0 && errno == EINTR);            /* and a receive with a time limit of its own ends for it, without a signal and without a handler */
    if (k < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
        broken("nobody answered for %d s, %d allocations had failed, and %zu octets had come", WAIT, failures, have);
    if (k <= 0)
        return 0;
    have += (size_t)k;
    return 1;
}

/* judged: an answer's status and length against what may come for n octets: WHOLE or OWN. */
static int judged(int status, long length, size_t n)
{
    if (status == 200 && length == (long)n)
        return WHOLE;
    if (status != 503 || length != 0)
        broken("an answer that nobody should give: status %d, a length of %ld", status, length);
    return OWN;
}

/* over_1: a request over HTTP/1.1. Returns what came of it. */
static int over_1(const asking *what)
{
    char request[64 + 6 * FIELDS];
    uint8_t *end;
    size_t k = (size_t)snprintf(request, sizeof request, "%s /%zu HTTP/1.1\r\nHost: a\r\n", what->method, what->n);
    for (int i = 0; i < fields; i++, k += 6)
        memcpy(request + k, "f: 1\r\n", 6);
    memcpy(request + k, "\r\n", 2);
    opened();
    sent(request, k + 2);
    while ((end = memmem(in, have, "\r\n\r\n", 4)) == NULL)
        if (!more()) {
            if (have != 0)
                broken("the server closed within an answer's head, behind %zu octets", have);
            close(fd);
            return CLOSED;
        }
    end += 4;
    *(end - 2) = 0;                             /* (the head is a string from here on) */
    const char *length = strcasestr((const char *)in, "\r\nContent-Length: ");
    if (have < 12 || memcmp(in, "HTTP/1.1 ", 9) != 0 || length == NULL)
        broken("no answer: %.60s", (const char *)in);
    long declared = atol(length + 18);
    int outcome = judged(atoi((const char *)in + 9), declared, what->n);
    size_t due = follow(what, declared);
    while (have - (size_t)(end - in) < due)
        if (!more())
            broken("an answer cut off: %zu octets of its %zu", have - (size_t)(end - in), due);
    if (have - (size_t)(end - in) != due || memcmp(end, content, due) != 0)
        broken("not the origin's content, or something behind it");
    close(fd);
    return outcome;
}

enum { DATA = 0, HEADERS = 1, RST_STREAM = 3, SETTINGS = 4, PING = 6, GOAWAY = 7, WINDOW_UPDATE = 8, END_STREAM = 1, END_HEADERS = 4, INTERNAL_ERROR = 2 };

static httpasm_hpack *table;                    /* the client's side of a connection's HPACK table */

/* number: four octets, big-endian. */
static uint32_t number(const uint8_t *p)
{
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}

/* value_of: a decoded field's number. (Not atol's: the next string lies right behind it in the decoder's room, and a date's day is a number too.) */
static long value_of(const httpasm_field *field)
{
    long value = 0;
    for (uint32_t i = 0; i < field->value_length; i++) {
        if (field->value[i] < '0' || field->value[i] > '9')
            broken("no number: %.*s: %.*s", (int)field->name_length, field->name, (int)field->value_length, field->value);
        value = value * 10 + field->value[i] - '0';
    }
    return value;
}

/* over_2: a request over HTTP/2, whose windows take any content at once. Returns what came of it. */
static int over_2(const asking *what)
{
    /* The preface; SETTINGS: INITIAL_WINDOW_SIZE 2^20; WINDOW_UPDATE of the connection's by as much; and the request, its fields by RFC 7541's static names (2 :method, 6 :scheme http, 4 :path, 1 :authority), those besides as
     * literals that no table takes. */
    static const uint8_t opening[] = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" "\0\0\x06\x04\0\0\0\0\0" "\0\x04\0\x10\0\0" "\0\0\x04\x08\0\0\0\0\0" "\0\x10\0";
    uint8_t request[sizeof opening + 64 + 5 * FIELDS], *p = request;
    char path[16];
    int k = snprintf(path, sizeof path, "/%zu", what->n), m = (int)strlen(what->method), length_of_head = 2 + m + 1 + 2 + k + 3 + 5 * fields;
    memcpy(p, opening, sizeof opening), p += sizeof opening;       /* (its last octet, a string's 0, is the WINDOW_UPDATE's) */
    const uint8_t head[9] = { 0, (uint8_t)(length_of_head >> 8), (uint8_t)length_of_head, HEADERS, END_STREAM | END_HEADERS, 0, 0, 0, 1 };
    memcpy(p, head, 9), p += 9;
    *p++ = 0x02, *p++ = (uint8_t)m;
    memcpy(p, what->method, (size_t)m), p += m;
    *p++ = 0x86, *p++ = 0x04, *p++ = (uint8_t)k;
    memcpy(p, path, (size_t)k), p += k;
    memcpy(p, "\x01\x01" "a", 3), p += 3;
    for (int i = 0; i < fields; i++, p += 5)
        memcpy(p, "\0\1f\0011", 5);
    if (httpasm_hpack_init(table, httpasm_hpack_size(4096), 4096, 0) != 0)
        unready("the client's HPACK table");
    opened();
    sent(request, (size_t)(p - request));

    int outcome = CLOSED, over = 0;             /* what is known of the answer, and whether it is all here */
    size_t at = 0, got = 0;                     /* read up to here; so much of the content */
    long length = 0;
    while (!over) {
        size_t size = have - at < 9 ? 0 : (size_t)in[at] << 16 | (size_t)in[at + 1] << 8 | in[at + 2];
        if (have - at < 9 || have - at < 9 + size) {
            if (more())
                continue;
            if (outcome != CLOSED)
                broken("an answer cut off: %zu octets of its %ld", got, length);
            break;
        }
        int type = in[at + 3], flags = in[at + 4];
        const uint8_t *payload = in + at + 9;
        uint32_t stream = number(in + at + 5) & 0x7fffffff;
        at += 9 + size;
        if ((type == HEADERS || type == DATA || type == RST_STREAM) && stream != 1)
            broken("a frame of type %d on stream %u", type, stream);
        switch (type) {
        case HEADERS: {
            httpasm_field fields[16];
            uint8_t space[4096];
            httpasm_hpack_output output = { .fields = fields, .space = space, .space_size = sizeof space, .max_fields = 16 };
            int status = 0;
            if (outcome != CLOSED || (flags & END_HEADERS) == 0 || httpasm_hpack_decode(table, payload, size, &output) != 0)
                broken("a head that nobody can read, or a second one");
            length = -1;
            for (uint32_t i = 0; i < output.count; i++)
                if (fields[i].name_length == 7 && memcmp(fields[i].name, ":status", 7) == 0)
                    status = (int)value_of(&fields[i]);
                else if (fields[i].name_length == 14 && memcmp(fields[i].name, "content-length", 14) == 0)
                    length = value_of(&fields[i]);
            outcome = judged(status, length, what->n);
            over = (flags & END_STREAM) != 0;
            break;
        }
        case DATA:
            if (outcome == CLOSED || size > follow(what, length) - got || memcmp(payload, content + got, size) != 0)
                broken("not the origin's content, at octet %zu", got);
            got += size;
            over = (flags & END_STREAM) != 0;
            break;
        case RST_STREAM:
            if (outcome != CLOSED || number(payload) != INTERNAL_ERROR)
                broken("a reset with %u, behind %zu octets of an answer", number(payload), got);
            outcome = RESET;
            over = 1;
            break;
        case GOAWAY:
            if (number(payload + 4) != INTERNAL_ERROR)
                broken("a GOAWAY with %u", number(payload + 4));
            break;                              /* (and the close behind it) */
        case SETTINGS:
        case PING:
        case WINDOW_UPDATE:
            break;
        default:
            broken("a frame of type %d", type);
        }
    }
    if ((outcome == WHOLE || outcome == OWN) && got != follow(what, length))
        broken("%zu octets of a content of %ld, and its end", got, length);
    close(fd);
    return outcome;
}

/* ---- The sweeps. */

static long seen[OUTCOMES], requests;           /* what came; how many requests were asked */
static long waited;                             /* and how many waited for a connection, as far as their time tells: one without that is a matter of a millisecond */
static int deepest;                             /* the most allocations that one request met behind its proxy's handler */

/* now: milliseconds of a clock that only goes on. */
static long now(clockid_t clock)
{
    struct timespec t;
    clock_gettime(clock, &t);
    return t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

/* outlived: waits for what lasts a millisecond to be over, a connection's lifetime (lifetime_ms) or an origin's rest behind a failed dial (fail_duration_ms). The workers count both on the coarse clock, which goes on in steps of up to ten:
 * a sleep of two may leave it where it was. */
static void outlived(void)
{
    long from = now(CLOCK_MONOTONIC_COARSE);
    while (now(CLOCK_MONOTONIC_COARSE) == from)
        usleep(500);
}

/* by_another_thread: a request over a version, with as many fields as are set, that another thread answers. Returns once that thread is done. */
static void by_another_thread(int version)
{
    later_over = 0;
    int outcome = version == 1 ? over_1(&askings[0]) : over_2(&askings[0]);
    if (outcome != OWN)
        broken("it had %s, not its 503", outcome_names[outcome]);
    while (!later_over)
        usleep(20);
}

/* small_blocks: the streams that begin at the proxy's worker from here on have blocks of 2 KiB. Behind an answer that found no room beside its request they get larger ones, until so many answers in a row did without, and in a larger one
 * there is room beside every request of this program's: one that is to leave none must not meet it. (Since 2026-12-30.) */
static void small_blocks(void)
{
    snprintf(running, sizeof running, "one of %d requests over HTTP/2 that another thread answers, for small blocks", LARGE_FOR);
    through = LATER;
    fields = 0;
    for (int i = 0; i < LARGE_FOR; i++)
        by_another_thread(2);
}

/* asked: one request, the plan its worker follows, and then one more with memory there again. */
static int asked(int version, int which, const asking *what, int first, int fail)
{
    if (what->full && version == 2)
        small_blocks();
    fields = what->full ? full_of[version] : 0;
    snprintf(running, sizeof running, "%s /%zu over HTTP/%s with %d fields more, the origin over %s; %d allocations left alone, then %d fail", what->method, what->n, version == 1 ? "1.1" : "2", fields, way_names[which], first, fail);
    through = which;
    plan_first = first;
    plan_fail = fail;
    failures = 0;
    if (from_start)
        outlived();                             /* (the last connection to the origin: this request must not find it) */
    long began = now(CLOCK_MONOTONIC);
    int outcome = version == 1 ? over_1(what) : over_2(what);
    waited += now(CLOCK_MONOTONIC) - began >= TRY / 2;
    int failed = failures;
    left_alone = failing = plan_first = plan_fail = 0;
    if (failed == 0 && outcome != WHOLE)
        broken("it had %s, and no allocation had failed", outcome_names[outcome]);
    seen[outcome]++;
    requests++;
    if (fail != 0) {
        if (outcome != WHOLE)
            outlived();                         /* (the origin's rest, where its dial had failed) */
        int next = version == 1 ? over_1(what) : over_2(what);
        if (next != WHOLE)
            broken("it had %s; the next one, with memory again, had %s", outcome_names[outcome], outcome_names[next]);
    }
    return failed;
}

/* swept: requests that lose so many allocations behind each of those that the one before had left alone, until one loses none. Returns how many were left alone then: none only where a short answer has room beside its request,
 * for nothing else on its way needs any. */
static int swept(int version, int which, const asking *what, int fail)
{
    int first = 0;
    while (asked(version, which, what, first, fail) != 0)
        if (++first == MOST)
            broken("%d allocations were left alone, and there was still one to fail", first);
    if (first == 0 && (what->full || follow(what, (long)what->n) == LARGE))
        broken("no allocation failed: nothing was shown");
    return first;
}

/* over_new_connections: the same from a request's handler on, its connection to the origin still to be made. (For one content alone: a request whose connection lacks memory waits for the upstream's next look, up to a quarter of a second.) */
static void over_new_connections(int version, int which)
{
    from_start = 1;
    for (size_t r = 0; r < sizeof runs_of / sizeof runs_of[0]; r++) {
        waited = 0;
        int first = swept(version, which, &askings[0], runs_of[r]);
        if (first > deepest)
            deepest = first;
        if (waited == 0)
            broken("no connection to the origin lacked memory: nothing was shown");
    }
    from_start = 0;
}

/* answered_later: requests that another thread answers, over each version, with ever more fields. It finds out with how many of them a request has left room for not even a status (full_of): the least number, by which there is
 * room for nothing else either. (Over HTTP/2 more than those leave some again, for a head that is too long for its stream's block gets one of its own, and the streams behind the first of them have larger blocks: small_blocks.) */
static void answered_later(void)
{
    through = LATER;
    for (int version = 1; version <= 2; version++) {
        full_of[version] = 0;
        for (fields = 0; fields + (version == 1 ? 1 : 4) <= FIELDS; fields++) {        /* (besides its own: Host, or the four that begin with a colon) */
            snprintf(running, sizeof running, "a request over HTTP/%s with %d fields more that another thread answers", version == 1 ? "1.1" : "2", fields);
            by_another_thread(version);
            if (later_refused && fields == 0)
                broken("a status alone was refused for want of memory, beside a request that has hardly a field");
            if (later_refused && full_of[version] == 0)
                full_of[version] = fields;
        }
        if (full_of[version] == 0)
            broken("there is room for an answer beside every request: nothing would be shown");
    }
    fields = 0;
}

/* a_server: a server of one worker, listening. most: the fields that it takes of a request, 0 for what is said nowhere. */
static httpasm_server *a_server(httpasm_handler handler, int uring, uint32_t most)
{
    int error = 0;
    httpasm_server_options options = { .handler = handler, .workers = 1, .address4 = htonl(INADDR_LOOPBACK), .flags = uring ? HTTPASM_SERVER_URING : 0, .limits.max_fields = most };
    httpasm_server *server = httpasm_server_create(&options, &error);
    if (server == NULL || httpasm_server_start(server) != 0)
        unready("a server");
    return server;
}

/* without_sockets: a request through a proxy whose worker gets no socket, for each reason. (Each has a server of its own: a filter stays with its thread.) */
static void without_sockets(int uring)
{
    static const int reasons[] = { EMFILE, ENFILE, ENOBUFS };
    through = ONCE_1;
    for (size_t i = 0; i < sizeof reasons / sizeof reasons[0]; i++) {
        snprintf(running, sizeof running, "a request through a proxy that gets no socket (errno %d)", reasons[i]);
        httpasm_server *front = a_server(front_handler, uring, 0);
        port = httpasm_server_port(front);
        no_socket = reasons[i];
        int outcome = over_1(&askings[0]);
        no_socket = 0;
        if (outcome != OWN)
            broken("it had %s, not its 503", outcome_names[outcome]);
        httpasm_server_stop(front);
        httpasm_server_destroy(front);
    }
}

/* backend: every request there is, on one backend. */
static void backend(int uring)
{
    long before = live;
    int error = 0;
    httpasm_server *origin = a_server(origin_handler, uring, 2 * FIELDS), *front = a_server(front_handler, uring, 0);      /* (the origin gets the client's fields and the proxy's own) */
    port = httpasm_server_port(front);
    for (int i = 0; i < WAYS; i++) {
        httpasm_upstream_member member = { .flags = i == KEPT_2 || i == ONCE_2 ? HTTPASM_UPSTREAM_MEMBER_H2C : HTTPASM_UPSTREAM_MEMBER_PLAIN };
        member.address.family = AF_INET;
        member.address.port = httpasm_server_port(origin);
        member.address.address[0] = 127, member.address.address[3] = 1;
        httpasm_upstream_options o = { .members = &member, .member_count = 1, .keepalive_ms = 60000, .fail_duration_ms = 1, .try_duration_ms = TRY };
        o.lifetime_ms = i == ONCE_1 || i == ONCE_2;                 /* a millisecond: a request that begins later finds no connection (outlived) */
        upstreams[i] = httpasm_upstream_create(&o, &error);
        if (upstreams[i] == NULL)
            unready("an upstream");
        if (i == OWN_DONE)
            continue;
        httpasm_proxy_route route = { .upstream = upstreams[i] };
        httpasm_proxy_options po = { .routes = &route, .route_count = 1 };
        proxies[i] = httpasm_proxy_create(&po, &error);
        if (proxies[i] == NULL)
            unready("a proxy");
    }

    memset(seen, 0, sizeof seen);
    requests = deepest = 0;
    answered_later();                           /* (first: it says what a full request is) */
    for (int version = 1; version <= 2; version++)
        for (int which = 0; which < WAYS; which++) {
            if (which == ONCE_1 || which == ONCE_2) {
                over_new_connections(version, which);
                continue;
            }
            for (size_t a = 0; a < sizeof askings / sizeof askings[0]; a++) {
                (void)asked(version, which, &askings[a], 0, 0);     /* (the pool has its connection behind this one) */
                for (size_t r = 0; r < sizeof runs_of / sizeof runs_of[0]; r++) {
                    int first = swept(version, which, &askings[a], runs_of[r]);
                    if (first > deepest)
                        deepest = first;
                }
            }
        }

    fields = 0;
    without_sockets(uring);

    httpasm_server_stop(front);
    httpasm_server_stop(origin);
    httpasm_server_destroy(front);
    httpasm_server_destroy(origin);
    for (int i = 0; i < OWN_DONE; i++)
        httpasm_proxy_destroy(proxies[i]);
    for (int i = 0; i < WAYS; i++)
        httpasm_upstream_destroy(upstreams[i]);
    snprintf(running, sizeof running, "%s, the servers gone", uring ? "io_uring" : "epoll");
    if (live != before)
        broken("%ld blocks of the library's are left behind", live - before);
    if (seen[OWN] == 0)
        broken("the proxy never had to answer by itself: nothing was shown");
    printf("relay: %s: %ld requests, up to %d allocations behind each: %ld had the origin's answer, %ld a 503, %ld a reset, %ld the connection's end; nobody waited. %d fields over HTTP/1.1 and %d over HTTP/2 leave no room for an answer\n",
           uring ? "io_uring" : "epoll", requests, deepest, seen[WHOLE], seen[OWN], seen[RESET], seen[CLOSED], full_of[1], full_of[2]);
}

int main(int argc, char **argv)
{
    const char *which = argc > 1 ? argv[1] : "both";
    int epoll = strcmp(which, "uring") != 0, uring = strcmp(which, "epoll") != 0;
    if (epoll && uring && strcmp(which, "both") != 0) {
        fprintf(stderr, "usage: relay [both|epoll|uring]\n");
        return 2;
    }
    pid_t other = 0;
    if (epoll && uring) {                       /* (most of a run is waiting, some seventy times for the upstream's next look: the two wait at once) */
        other = fork();
        if (other < 0)
            unready("a second process");
        epoll = other != 0;
        uring = other == 0;
    }
    alarm(ALARM);                               /* (each its own: a child does not inherit one) */
    if (dl_iterate_phdr(find_library, NULL) != 1 || code_to == 0)
        unready("libhttpasm.so's code was not found");
    for (int i = 0; i < LARGE; i++)
        content[i] = (uint8_t)('a' + (i * 7 + i / 251) % 26);
    memset(long_value, 'v', sizeof long_value);
    table = aligned_alloc(64, (httpasm_hpack_size(4096) + 63) & ~(size_t)63);
    if (table == NULL)
        unready("this program's own");
    if (epoll)
        backend(0);
    if (uring)
        backend(1);
    int status = 0;
    if (other != 0 && waitpid(other, &status, 0) != other)
        unready("the other process");
    return WIFEXITED(status) ? WEXITSTATUS(status) : 1;     /* (a signal ended it: malloc's word on a block that it never gave, or the alarm's) */
}
