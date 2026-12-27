/*
 * edges.c - answers where the output's memory ends: an answer goes whole or not at all (src/HttpAsm/connection.asm, h2.asm).
 *
 * What a server answers in one turn it gathers in its connection's output, 20 KiB to begin with, and the output grows when an answer has no room in it. When that finds no memory, the answer cannot
 * go: httpasm_exchange_respond says -ENOMEM, and the handler answers again, with less, or gives up. What the client reads must be one of those answers, whole. Anything left behind of the one that
 * failed is read as a part of the next: a head without its content takes the next answer for it, a field block that moved HPACK's table but was not sent gives the connection's later answers the
 * fields of others - and an answer that is missing altogether, on a connection that goes on, gives a request the next one's.
 *
 * So here every kind of answer meets that end, at each of its octets. A connection's requests come in one segment. The first says which of the worker's large allocations are to fail from then on (this
 * program's own malloc and realloc: the next one, two, three, four or all of them, at once or after the first one or two); the second asks for so many octets that the output is nearly full; and the
 * octets of that second answer are counted up from one connection to the next, so that the end moves through all that follows: answers with fields of their own, the server's 500 for a handler that says
 * nothing, its 400 and its 413, a 100 (Continue), and over HTTP/2 the ACKs of PING and of SETTINGS and the resets; an answer larger than the client's window, whose rest needs a block of its own, and room
 * again when the window opens; and one that another thread gives later.
 *
 * What comes is read strictly. Each answer is the one its handler was told had gone: the 200 with its own field and content, or the 503 it gave when it heard -ENOMEM, or, where it heard that twice, the
 * server's 500. Over HTTP/2 every field block is decoded, with one table for the connection; on every other connection that table is so small that each block changes it. Nothing else may come, and
 * nothing may be missing, but for this: a server without memory to say anything may close the connection (HTTP/1.1), or reset the stream (HTTP/2, INTERNAL_ERROR), and end a connection whose control
 * frame found none. And that only where an allocation failed. Every large block has a guard behind it and moves whenever it grows, and none may be left when the server is gone.
 *
 * An output is one of its worker's buffers, and so is the larger one that it grows into (src/HttpAsm/buffers.asm): one that the worker has kept asks for no memory, and nothing could fail. A worker
 * gives up all it keeps as it ends, so every connection comes to a server that was stopped and started again (opened).
 *
 * At the end each kind of answer must have met the output's end, or nothing was shown.
 *
 * Usage: edges [both|epoll|uring [STEP]]
 *   both    the server on epoll, then on io_uring: what it does unless said
 *   STEP    the second answer grows by so many octets from one connection to the next, 5 unless said: the smallest thing that goes, the ACK of a SETTINGS frame, takes 9
 * Exit status: 0; 1 when a rule was broken (printed: the connection's numbers, the request, what came); 2 on a setup error.
 * Build: tests/native/build.sh.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <malloc.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <semaphore.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#include "httpasm.h"

enum {
    GUARDED = 16384,            /* a block of so many octets is guarded: a connection's output, from its first size on, is one, */
    LARGE = 32768,              /* and an allocation of so many fails when its thread is told to: the output's first growth is one, and so is a large answer's rest */
    BIG = 300000,               /* the large answers' content. HTTP/2's first window lets 65,535 octets of it go; the rest is more than the output holds by then, twice what those needed */
    MAX_BODY = 1000,            /* the server's max_body: a request that declares more gets 413 */
    REQUESTS = 32,              /* a request's number stays below this (over HTTP/2 it is its stream's) */
    PAD_FIRST = 17896,          /* the second answer's content, from one connection to the next: with so many octets the output's end lies behind all the small answers of a segment, */
    PAD_LAST = 20396,           /* and with so many the second answer itself has no room */
    ALL = 999,                  /* so many failures: more than a connection has large allocations */
    ALARM = 900,                /* s: a run that takes longer hangs */
    WAIT = 10,                  /* s: a server that says nothing for so long hangs */
};

/* Which of the worker's large allocations fail: so many are left alone first, and then so many fail. */
static const struct { int first, fail; } ways[] = { { 0, 0 }, { 0, 1 }, { 0, 2 }, { 0, 3 }, { 0, 4 }, { 0, ALL }, { 1, 1 }, { 1, 2 }, { 2, 1 }, { 2, ALL } };
enum { WAYS = sizeof ways / sizeof ways[0] };

/* ---- What failed. */

static char running[200] = "the beginning";     /* the connection, as it is printed when it breaks a rule */

/* broken: a rule was broken; the end, with a sentence. */
static _Noreturn void __attribute__((format(printf, 1, 2))) broken(const char *format, ...)
{
    va_list list;
    va_start(list, format);
    fprintf(stderr, "edges: FAILED: %s: ", running);
    vfprintf(stderr, format, list);
    fprintf(stderr, "\n");
    va_end(list);
    exit(1);
}

/* unready: what this program needs is not there. */
static _Noreturn void unready(const char *what)
{
    fprintf(stderr, "edges: %s: %s (errno %d)\n", running, what, errno);
    exit(2);
}

/* ---- Memory. The library's malloc, realloc and free are these: libhttpasm.so binds them here, as every program's own come first. A guarded block is GUARD octets longer at either end: its size and
 * MARK in front - where the C library has a block's own size, which is never that number -, and MARK behind. */

extern void *__libc_malloc(size_t);
extern void *__libc_realloc(void *, size_t);
extern void __libc_free(void *);

enum { GUARD = 16 };
#define MARK 0xE1DCE1DCE1DCE1DCu

static _Thread_local int worker;                /* 1 on the server's one worker, as its handler finds: no other thread's allocations fail */
static _Atomic int left_alone, failing;         /* its next large allocations: so many of them are left alone, and so many fail then */
static _Atomic int failures;                    /* so many failed, on this connection */
static _Atomic long guarded;                    /* so many guarded blocks are alive */

/* fails: whether an allocation of n octets is to fail. */
static int fails(size_t n)
{
    if (n < LARGE || !worker || failing == 0)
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

/* is_guarded: whether a block is one of ours. (What stands there of another's is its size, which can always be read.) */
static int is_guarded(const void *p)
{
    return ((const uint64_t *)p)[-1] == MARK;
}

/* guarded_size: a guarded block's size, its guard behind it looked at. */
static size_t guarded_size(const void *p)
{
    size_t n = (size_t)((const uint64_t *)p)[-2];
    uint64_t behind[2];
    memcpy(behind, (const uint8_t *)p + n, sizeof behind);
    if (behind[0] != MARK || behind[1] != MARK)
        broken("a block of %zu octets was written behind its end", n);
    return n;
}

void *malloc(size_t n)
{
    static const uint64_t behind[2] = { MARK, MARK };
    if (fails(n))
        return NULL;
    if (n < GUARDED)
        return __libc_malloc(n);
    uint64_t *block = __libc_malloc(n + 2 * GUARD);
    if (block == NULL)
        return NULL;
    block[0] = n;
    block[1] = MARK;
    memcpy((uint8_t *)(block + 2) + n, behind, sizeof behind);
    atomic_fetch_add(&guarded, 1);
    return block + 2;
}

void free(void *p)
{
    if (p == NULL || !is_guarded(p)) {
        __libc_free(p);
        return;
    }
    size_t n = guarded_size(p);
    ((uint64_t *)p)[-1] = 0;
    memset(p, 0xdb, n);                         /* whoever reads it still reads this */
    atomic_fetch_sub(&guarded, 1);
    __libc_free((uint64_t *)p - 2);
}

void *realloc(void *p, size_t n)
{
    int ours = p != NULL && is_guarded(p);
    if (!ours && n < GUARDED)
        return __libc_realloc(p, n);
    size_t was = p == NULL ? 0 : ours ? guarded_size(p) : malloc_usable_size(p);
    void *q = malloc(n);                        /* (always another place: a pointer that somebody kept points at 0xdb now) */
    if (q == NULL)
        return NULL;
    if (p != NULL)
        memcpy(q, p, was < n ? was : n);
    free(p);
    return q;
}

/* ---- The server's side. A request's target is /KIND/NUMBER/ARGUMENT:
 *   a  which of the worker's large allocations fail from now on: ARGUMENT is ways' index
 *   p  an answer of ARGUMENT octets
 *   f  a small answer: some hundred octets, more or fewer from one request to the next, for a head finds its room before its content does
 *   b  an answer of BIG octets
 *   h  the same to a HEAD: its head alone
 *   d  the same, given by another thread after the handler returned
 *   s  no answer: the server's 500
 * An answer names its request in a field of its own, x-n, so that each adds an entry to HPACK's table. One that finds no memory is followed by a 503 that names it in x-short. */

enum { NOTHING, WENT, SHORT, POSTED, SILENT };  /* what a handler was told: nothing of its went (it heard -ENOMEM twice), its 200 went, its 503, its 200 was posted; or it said nothing */
static _Atomic int told[REQUESTS];
static _Atomic int heard_of[REQUESTS];          /* how many times a handler was given a request: a second time is one too many, whatever became of its answer */

static uint8_t content[BIG];                    /* every answer's content is its first octets */
static const char no_memory[] = "no memory";

static httpasm_exchange *posted;                /* for the thread that answers later, */
static sem_t post;                              /* which waits for this */

/* named: an answer's field that says whose it is. */
static httpasm_field named(const char *name, const char *number)
{
    return (httpasm_field){ .name = (const uint8_t *)name, .value = (const uint8_t *)number, .name_length = (uint32_t)strlen(name), .value_length = (uint32_t)strlen(number) };
}

/* length_of: a 200's content. */
static size_t length_of(char kind, int n, int argument)
{
    return kind == 'p' ? (size_t)argument : kind == 'b' || kind == 'd' || kind == 'h' ? BIG : 10 + 97 * (size_t)(n % 8);
}

static void handler(void *context, httpasm_exchange *exchange)
{
    (void)context;
    const httpasm_request *request = httpasm_exchange_request(exchange);
    char target[64], number[8];
    unsigned n, argument;
    char kind;
    snprintf(target, sizeof target, "%.*s", (int)request->target_length, (const char *)request->target);
    if (sscanf(target, "/%c/%u/%u", &kind, &n, &argument) != 3 || n >= REQUESTS || (kind == 'a' && argument >= WAYS))
        broken("the handler got a target of nobody's: %s", target);
    if (heard_of[n]++ != 0)
        broken("a handler was given request %u twice", n);
    snprintf(number, sizeof number, "%u", n);
    worker = 1;
    if (kind == 'a') {
        left_alone = ways[argument].first;
        failing = ways[argument].fail;
    }
    if (kind == 's') {
        told[n] = SILENT;
        return;
    }
    if (kind == 'd') {
        told[n] = POSTED;
        if (httpasm_exchange_defer(exchange) != 0)
            broken("httpasm_exchange_defer refused");
        posted = exchange;
        sem_post(&post);
        return;
    }
    httpasm_field field = named("x-n", number);
    int r = httpasm_exchange_respond(exchange, 200, &field, 1, content, length_of(kind, (int)n, (int)argument));
    if (r == 0) {
        told[n] = WENT;
        return;
    }
    if (r != -ENOMEM)
        broken("an answer was refused: %d", r);
    field = named("x-short", number);
    r = httpasm_exchange_respond(exchange, 503, &field, 1, (const uint8_t *)no_memory, sizeof no_memory - 1);
    if (r != 0 && r != -ENOMEM)
        broken("the second answer was refused: %d", r);
    told[n] = r == 0 ? SHORT : NOTHING;
}

/* later: the thread that gives the deferred answers. */
static void *later(void *nothing)
{
    for (;;) {
        while (sem_wait(&post) != 0) { }
        const httpasm_request *request = httpasm_exchange_request(posted);
        char number[8];
        snprintf(number, sizeof number, "%d", atoi((const char *)request->target + 3));
        httpasm_field field = named("x-n", number);
        if (httpasm_exchange_respond(posted, 200, &field, 1, content, BIG) != 0)
            broken("a deferred answer was refused");
    }
    return nothing;
}

/* ---- The client's side: one connection at a time. */

static httpasm_server *server;
static uint16_t port;
static int fd;
static uint8_t in[1 << 20];                     /* what came, */
static size_t have, at;                         /* so many octets of it, read up to here */
static int ended;                               /* 1: the server closed */

/* What met the output's end, for the last words: the answers that went as a 503 instead, and those of which nothing went, or not all. HTTP/1.1 has the first MET_FIRST of them. */
enum { MET_SMALL, MET_LARGE, MET_500, MET_400, MET_413, MET_100, MET_LATER, MET_REST, MET_CONTROL, MET_KINDS, MET_FIRST = MET_REST };
static const char *const met_names[MET_KINDS] = { "a small answer", "a large one", "a 500", "a 400", "a 413", "a 100", "a later answer", "a large one's rest", "a control frame" };
static long met[MET_KINDS];

/* renewed: the server stopped and started again: its worker, another thread now, has none of the buffers that the connection before left it. (That one was reset, so the stop does not wait for it.) */
static void renewed(void)
{
    failing = 0;                                /* (a start asks for memory too) */
    httpasm_server_stop(server);
    if (httpasm_server_start(server) != 0)
        unready("the server again");
    port = httpasm_server_port(server);
}

/* interrupted: 1 when a call of this thread ended for nothing (EINTR) and has to be made again. On io_uring that follows a renewed() about once in twenty times, with any library:
   the kernel ends a ring some moments after its server stopped, by interrupting the thread that made it, which is this one, whatever it waits for by then. */
static int interrupted(ssize_t result)
{
    return result < 0 && errno == EINTR;
}

/* connected: the next connection, to the server as it is. */
static void connected(void)
{
    struct sockaddr_in to = { .sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    struct timeval patience = { WAIT, 0 };
    struct linger none = { 1, 0 };              /* a close is a reset: tens of thousands of connections leave no port behind that waits a minute to be used again */
    int one = 1, refused;
    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0 || setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &patience, sizeof patience) != 0 || setsockopt(fd, SOL_SOCKET, SO_LINGER, &none, sizeof none) != 0
        || setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one) != 0)
        unready("no socket for a connection");
    do
        refused = connect(fd, (struct sockaddr *)&to, sizeof to);       /* (made again, it waits for the connection that is under way) */
    while (interrupted(refused));
    if (refused != 0)
        unready("no connection to the server");
    have = at = 0;
    ended = 0;
    left_alone = failing = failures = 0;        /* (what the connection before left armed is not this one's: the worker looks at no other now) */
    for (int i = 0; i < REQUESTS; i++) {
        told[i] = NOTHING;
        heard_of[i] = 0;
    }
}

/* opened: the next connection, to a worker that keeps nothing. */
static void opened(void)
{
    renewed();
    connected();
}

/* sent: octets on their way. A server that closed already takes none; what it said before is read all the same. */
static void sent(const void *octets, size_t n)
{
    for (size_t gone = 0; gone < n;) {
        ssize_t k = send(fd, (const uint8_t *)octets + gone, n - gone, MSG_NOSIGNAL);
        if (interrupted(k))
            continue;
        if (k <= 0)
            return;
        gone += (size_t)k;
    }
}

/* more: waits for more octets; 0 when the server closed. */
static int more(const char *for_what)
{
    if (ended)
        return 0;
    if (have == sizeof in)
        broken("more than %zu octets came", have);
    ssize_t k;
    do
        k = recv(fd, in + have, sizeof in - have, 0);
    while (interrupted(k));
    if (k < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
        broken("nothing came for %d s, waiting for %s", WAIT, for_what);
    if (k <= 0) {
        ended = 1;
        return 0;
    }
    have += (size_t)k;
    return 1;
}

/* shown: octets that should not be there, for a report. */
static const char *shown(const uint8_t *octets, size_t n)
{
    static char text[400];
    size_t k = 0;
    for (size_t i = 0; i < n && i < 90; i++)
        k += (size_t)snprintf(text + k, sizeof text - k, octets[i] >= 32 && octets[i] < 127 ? "%c" : "\\x%02x", octets[i]);
    return n == 0 ? "nothing" : text;
}

/* ---- HTTP/1.1. */

/* The last request of a connection's first segment, and what the second segment brings. */
enum { TAIL_LARGE, TAIL_SILENT, TAIL_MALFORMED, TAIL_TOO_LARGE, TAIL_EXPECT, TAIL_LATER, TAILS };
static const char *const tail_names[TAILS] = { "a large answer", "a handler that says nothing", "a malformed request", "a content too large", "a content that waits for a 100", "a later answer" };

/* line: whether a head has a line, exactly once. head_length counts the empty line too. */
static int line(const char *head, size_t head_length, const char *wanted)
{
    size_t n = strlen(wanted);
    int found = 0;
    for (const char *l = head; l < head + head_length - 2;) {
        const char *end = memmem(l, (size_t)(head + head_length - l), "\r\n", 2);
        if ((size_t)(end - l) == n && memcmp(l, wanted, n) == 0)
            found++;
        l = end + 2;
    }
    return found == 1;
}

/* answer_1: reads one answer over HTTP/1.1 and holds it against what is expected.
 *   n         its request's number; length: what its 200 has for a content
 *   interim   NULL, or where a 100 that comes before it is told of
 * Returns its status, or 0 when the server closed instead, with nothing of an answer said. */
static int answer_1(int n, size_t length, int *interim)
{
    char wanted[80];
    uint8_t *end;
    for (;;) {
        while ((end = have > at ? memmem(in + at, have - at, "\r\n\r\n", 4) : NULL) == NULL) {
            if (!more("an answer")) {
                if (have != at)
                    broken("request %d: the server closed within an answer's head: %s", n, shown(in + at, have - at));
                return 0;
            }
        }
        if (interim == NULL || end + 4 - (in + at) != 25 || memcmp(in + at, "HTTP/1.1 100 Continue\r\n\r\n", 25) != 0)
            break;
        if (*interim)
            broken("request %d: a second 100", n);
        *interim = 1;
        at += 25;
    }
    const char *head = (const char *)in + at;
    size_t head_length = (size_t)(end + 4 - (in + at));
    if (head_length < 17 || memcmp(head, "HTTP/1.1 ", 9) != 0)
        broken("request %d: no answer begins here: %s", n, shown(in + at, have - at));
    int status = atoi(head + 9);
    /* What it must be. The fields are counted too: Date and Content-Length always, one of the handler's or Content-Type, and Connection where the server closes. */
    const uint8_t *body = content;
    size_t fields = 3;
    if (status == 200) {
        snprintf(wanted, sizeof wanted, "x-n: %d", n);
    } else if (status == 503) {
        snprintf(wanted, sizeof wanted, "x-short: %d", n);
        body = (const uint8_t *)no_memory;
        length = sizeof no_memory - 1;
    } else {
        const char *phrase = status == 500 ? "Internal Server Error" : status == 400 ? "Bad Request" : status == 413 ? "Content Too Large" : NULL;
        if (phrase == NULL)
            broken("request %d: status %d", n, status);
        snprintf(wanted, sizeof wanted, "Content-Type: text/plain");
        body = (const uint8_t *)phrase;
        length = strlen(phrase);
        fields = 4;
        if (!line(head, head_length, "Connection: close"))
            broken("request %d: a %d that does not say that the connection closes", n, status);
    }
    size_t lines = 0;
    for (const char *l = head; l < head + head_length - 2; l = (const char *)memmem(l, (size_t)(head + head_length - l), "\r\n", 2) + 2)
        lines++;
    if (!line(head, head_length, wanted) || lines != fields + 1 || memmem(head, head_length, "Date: ", 6) == NULL)
        broken("request %d: not its answer's head (%s wanted): %s", n, wanted, shown((const uint8_t *)head, head_length));
    snprintf(wanted, sizeof wanted, "Content-Length: %zu", length);
    if (!line(head, head_length, wanted))
        broken("request %d: status %d without its %s", n, status, wanted);
    at += head_length;
    while (have - at < length)
        if (!more("an answer's content"))
            broken("request %d: the server closed %zu octets before its %d's end", n, length - (have - at), status);
    if (memcmp(in + at, body, length) != 0)
        broken("request %d: not its content: %s", n, shown(in + at, length));
    at += length;
    return status;
}

/* over_1: one connection over HTTP/1.1. */
static void over_1(int way, int pad, int tail)
{
    char first[1200], second[200];
    int k = 0, last = 5;
    snprintf(running, sizeof running, "HTTP/1.1, %d of the large allocations fail behind the first %d, a second answer of %d octets, at last %s", ways[way].fail, ways[way].first, pad, tail_names[tail]);
    opened();
    k += snprintf(first + k, sizeof first - (size_t)k, "GET /a/1/%d HTTP/1.1\r\nHost: a\r\n\r\nGET /p/2/%d HTTP/1.1\r\nHost: a\r\n\r\n", way, pad);
    for (int n = 3; n <= last; n++)
        k += snprintf(first + k, sizeof first - (size_t)k, "GET /f/%d/0 HTTP/1.1\r\nHost: a\r\n\r\n", n);
    /* Where the sixth closes the connection a seventh stands behind it at once: answered, it would pass for the sixth's. */
    static const char *const tails[TAILS] = {
        "GET /b/6/0 HTTP/1.1\r\nHost: a\r\n\r\n",
        "GET /s/6/0 HTTP/1.1\r\nHost: a\r\n\r\nGET /f/7/0 HTTP/1.1\r\nHost: a\r\n\r\n",
        "GET /f/6/0 HTTP/1.1\r\nHost: a\r\nBad Field: x\r\n\r\nGET /f/7/0 HTTP/1.1\r\nHost: a\r\n\r\n",
        "POST /f/6/0 HTTP/1.1\r\nHost: a\r\nContent-Length: 5000\r\n\r\nGET /f/7/0 HTTP/1.1\r\nHost: a\r\n\r\n",
        "POST /f/6/0 HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\nExpect: 100-continue\r\n\r\n",
        "GET /d/6/0 HTTP/1.1\r\nHost: a\r\n\r\n",
    };
    k += snprintf(first + k, sizeof first - (size_t)k, "%s", tails[tail]);
    sent(first, (size_t)k);
    int own = tail == TAIL_SILENT ? 500 : tail == TAIL_MALFORMED ? 400 : tail == TAIL_TOO_LARGE ? 413 : 0;    /* what the server itself says to the sixth, and closes */
    int interim = 0;
    for (int n = 1; n <= 7; n++) {
        if (n == 6 && own == 0) {
            int j = snprintf(second, sizeof second, "%sGET /f/7/0 HTTP/1.1\r\nHost: a\r\n\r\n", tail == TAIL_EXPECT ? "body" : "");
            sent(second, (size_t)j);
        }
        char kind = n == 1 ? 'a' : n == 2 ? 'p' : n == 6 && tail == TAIL_LARGE ? 'b' : n == 6 && tail == TAIL_LATER ? 'd' : 'f';
        int status = answer_1(n, length_of(kind, n, pad), n == 6 && tail == TAIL_EXPECT ? &interim : NULL);
        int heard = told[n];
        /* The answer the handler was told had gone, and no other. */
        int right = n == 6 && own != 0 ? status == own || (status == 0 && failures != 0)
                    : heard == WENT ? status == 200
                    : heard == SHORT ? status == 503
                    : heard == POSTED ? status == 200 || (status == 0 && failures != 0)
                    : failures >= 2 && (status == 500 || (status == 0 && failures >= 3));
        if (!right)
            broken("request %d: status %d (0: the server closed), where its handler was told %d and %d allocations had failed", n, status, heard, failures);
        if (status == 503)
            met[kind == 'b' ? MET_LARGE : MET_SMALL]++;
        if (n == 6 && status == 0)
            met[own == 500 ? MET_500 : own == 400 ? MET_400 : own == 413 ? MET_413 : MET_LATER]++;
        if (n == 6 && tail == TAIL_EXPECT && !interim) {
            if (failures == 0)
                broken("no 100 came, and no allocation had failed");
            met[MET_100]++;
        }
        if (status == 0 || status == 500 || status == 400 || status == 413) {
            /* Nothing behind it, whatever was asked. */
            while (more("the close")) { }
            if (have != at)
                broken("behind the last answer (%d, to request %d) came more: %s", status, n, shown(in + at, have - at));
            break;
        }
    }
    close(fd);
}

/* ---- HTTP/2. */

enum { DATA, HEADERS, PRIORITY, RST_STREAM, SETTINGS, PUSH_PROMISE, PING, GOAWAY, WINDOW_UPDATE, CONTINUATION };
enum { END_STREAM = 1, ACK = 1, END_HEADERS = 4 };
enum { NO_ERROR = 0, PROTOCOL_ERROR = 1, INTERNAL_ERROR = 2 };

/* What a connection asks for: the streams, in this order, the first eleven in its first segment; and so many PINGs before each. An answer asks for all the room that its field block could take, some
 * hundred octets more than it does, and leaves so many behind it; the ACK of a PING takes its 17 octets and no more. So the PINGs bring what is smaller than an answer to the output's end: the 400, a
 * 100, a reset, and themselves. */
static const struct { int id; char kind; int pings; } streams[] = {
    { 1, 'a', 0 }, { 3, 'p', 0 }, { 5, 'f', 0 }, { 7, 'f', 0 }, { 9, 'm', 14 }, { 11, 'e', 6 }, { 13, 's', 0 }, { 15, 't', 1 }, { 17, 'h', 0 }, { 19, 'b', 0 }, { 21, 'f', 0 },
    { 23, 'a', 0 }, { 25, 'd', 0 }, { 27, 'f', 1 }, { 29, 'f', 0 },
};
enum { STREAMS = sizeof streams / sizeof streams[0], FIRST_SEGMENT = 11, PINGS = 14 + 6 + 1 + 1, SETTINGS_SENT = 4 };

static struct {
    int status;                 /* its final answer's, or 0 */
    int interim;                /* 1: a 100 came */
    size_t length, got;         /* its content: what is to come, what came */
    int over;                   /* 1: END_STREAM came */
    int reset;                  /* 1: RST_STREAM came, */
    uint32_t code;              /* with this */
} answers[REQUESTS];
static int settings_acked, ping_acked;          /* the ACKs that came */
static int padded;                              /* the second answer's content */
static void *table;                             /* HPACK's, the client's side of the server's encoder */

static uint8_t out[4096];
static size_t out_length;

/* frame: a frame more for the segment that is being made. */
static void frame(int type, int flags, int stream, const void *payload, size_t length)
{
    uint8_t *f = out + out_length;
    if (out_length + 9 + length > sizeof out)
        unready("the segment's room");
    f[0] = (uint8_t)(length >> 16), f[1] = (uint8_t)(length >> 8), f[2] = (uint8_t)length, f[3] = (uint8_t)type, f[4] = (uint8_t)flags;
    f[5] = 0, f[6] = 0, f[7] = 0, f[8] = (uint8_t)stream;
    if (length != 0)
        memcpy(f + 9, payload, length);
    out_length += 9 + length;
}

/* four: a number of four octets, big-endian: a WINDOW_UPDATE's payload, or behind a setting's name. */
static void four(uint8_t *to, uint32_t value)
{
    to[0] = (uint8_t)(value >> 24), to[1] = (uint8_t)(value >> 16), to[2] = (uint8_t)(value >> 8), to[3] = (uint8_t)value;
}

/* widened: a WINDOW_UPDATE. setting: a SETTINGS frame of one setting. */
static void widened(int stream, uint32_t octets)
{
    uint8_t payload[4];
    four(payload, octets);
    frame(WINDOW_UPDATE, 0, stream, payload, sizeof payload);
}

static void setting(uint8_t name, uint32_t value)
{
    uint8_t payload[6] = { 0, name };
    four(payload + 2, value);
    frame(SETTINGS, 0, 0, payload, sizeof payload);
}

/* asked: a stream's HEADERS, behind its PINGs. Its block is written by hand, nothing in it for the server's table (RFC 7541's static names: 2 :method (GET its value), 3 the same (POST), 6 http, 4 :path,
 * 1 :authority, 28 content-length, 35 expect). An 'm' has a field name with a capital, which makes it malformed (RFC 9113 8.2.1); a 't' declares a content past max_body; an 'e' waits for a 100. */
static void asked(int i, int argument)
{
    int id = streams[i].id;
    char kind = streams[i].kind;
    for (int p = 0; p < streams[i].pings; p++)
        frame(PING, 0, 0, "theedges", 8);
    uint8_t block[128];
    size_t k = 0;
    int content_follows = kind == 'e' || kind == 't';
    char path[32];
    int n = snprintf(path, sizeof path, "/%c/%d/%d", kind == 'm' || kind == 'e' || kind == 't' ? 'f' : kind, id, argument);
    if (kind == 'h')
        memcpy(block, "\x02\x04" "HEAD", 6), k = 6;
    else
        block[k++] = content_follows ? 0x83 : 0x82;
    block[k++] = 0x86;
    block[k++] = 0x04;
    block[k++] = (uint8_t)n;
    memcpy(block + k, path, (size_t)n), k += (size_t)n;
    memcpy(block + k, "\x01\x01" "a", 3), k += 3;
    if (kind == 'm')
        memcpy(block + k, "\x00\x03" "Bad" "\x01" "x", 7), k += 7;
    if (kind == 't')
        memcpy(block + k, "\x0f\x0d\x04" "5000", 7), k += 7;
    if (kind == 'e')
        memcpy(block + k, "\x0f\x0d\x01" "4" "\x0f\x14\x0c" "100-continue", 19), k += 19;
    frame(HEADERS, END_HEADERS | (content_follows ? 0 : END_STREAM), id, block, k);
}

static char kind_of(int id)
{
    for (int i = 0; i < STREAMS; i++)
        if (streams[i].id == id)
            return streams[i].kind;
    broken("a frame on stream %d, which nobody opened", id);
}

/* body_of: what an answer with a status has for a content, and how much. */
static const uint8_t *body_of(int id, int status, size_t *length)
{
    const char *text = status == 503 ? no_memory : status == 500 ? "Internal Server Error" : status == 413 ? "Content Too Large" : "";
    *length = status == 200 ? length_of(kind_of(id), id, padded) : strlen(text);
    return status == 200 ? content : (const uint8_t *)text;
}

/* head: a HEADERS frame of the server's. Its block goes through the connection's one table, and its fields are what the answer has, no more and no less. */
static void head(int id, int flags, const uint8_t *block, size_t length)
{
    httpasm_field fields[16];
    uint8_t space[4096];
    httpasm_hpack_output output = { .fields = fields, .space = space, .space_size = sizeof space, .max_fields = 16 };
    int status = 0, dated = 0, named_right = 0, typed = 0;
    long declared = -1;
    char number[12];                        // (any int)
    char kind = kind_of(id);
    int64_t r = httpasm_hpack_decode(table, block, length, &output);
    if (r != 0)
        broken("stream %d: its field block cannot be decoded (%lld): %s", id, (long long)r, shown(block, length));
    if ((flags & END_HEADERS) == 0)
        broken("stream %d: a head of %zu octets that goes on", id, length);
    if (answers[id].status != 0 || answers[id].reset)
        broken("stream %d: a second answer, behind its %d", id, answers[id].status);
    snprintf(number, sizeof number, "%d", id);
    for (uint32_t i = 0; i < output.count; i++) {
        const httpasm_field *f = &fields[i];
#define IS(text) (f->name_length == sizeof text - 1 && memcmp(f->name, text, sizeof text - 1) == 0)
        int its_number = f->value_length == strlen(number) && memcmp(f->value, number, f->value_length) == 0;
        if (i == 0 && IS(":status"))
            status = atoi((const char *)f->value);
        else if (IS("date") && f->value_length == 29)
            dated++;
        else if (IS("content-length") && declared < 0)
            declared = atol((const char *)f->value);
        else if (IS("content-type") && f->value_length == 10)
            typed++;
        else if ((IS("x-n") && status == 200 && its_number) || (IS("x-short") && status == 503 && its_number))
            named_right++;
        else
            broken("stream %d: a field that is not its %d's: %.*s: %.*s", id, status, (int)f->name_length, f->name, (int)f->value_length, f->value);
#undef IS
    }
    if (status == 100 && output.count == 1 && kind == 'e' && !answers[id].interim && (flags & END_STREAM) == 0) {
        answers[id].interim = 1;
        return;
    }
    int handlers = status == 200 || status == 503;
    size_t is;
    (void)body_of(id, status, &is);
    if (dated != 1 || named_right != handlers || typed != (status == 500 || status == 413) || (!handlers && status != 500 && status != 413 && status != 400) || declared != (status == 400 ? -1 : (long)is))
        broken("stream %d: a %d with %u fields: %d dates, %d of its own, %d types, a length of %ld", id, status, output.count, dated, named_right, typed, declared);
    answers[id].status = status;
    answers[id].length = status == 400 || kind == 'h' ? 0 : is;
    if (flags & END_STREAM)
        answers[id].over = 1;
}

/* frames: takes the whole frames that came. */
static void frames(void)
{
    while (have - at >= 9) {
        const uint8_t *f = in + at;
        size_t length = (size_t)f[0] << 16 | (size_t)f[1] << 8 | f[2];
        if (have - at < 9 + length)
            return;
        int type = f[3], flags = f[4], id = (int)((uint32_t)(f[5] & 0x7f) << 24 | (uint32_t)f[6] << 16 | (uint32_t)f[7] << 8 | f[8]);
        const uint8_t *payload = f + 9;
        at += 9 + length;
        if (id >= REQUESTS)
            broken("a frame of type %d on stream %d", type, id);
        switch (type) {
        case SETTINGS:
            settings_acked += (flags & ACK) != 0;
            break;
        case WINDOW_UPDATE:
            break;
        case PING:
            if ((flags & ACK) == 0 || length != 8 || memcmp(payload, "theedges", 8) != 0)
                broken("a PING that is no ACK of ours");
            ping_acked++;
            break;
        case GOAWAY:
            if (length < 8 || memcmp(payload + 4, "\0\0\0\x02", 4) != 0)
                broken("a GOAWAY that does not say INTERNAL_ERROR: %s", shown(payload, length));
            break;
        case HEADERS:
            head(id, flags, payload, length);
            break;
        case RST_STREAM:
            (void)kind_of(id);
            if (answers[id].reset)
                broken("stream %d: reset twice", id);
            answers[id].reset = 1;
            answers[id].code = (uint32_t)payload[0] << 24 | (uint32_t)payload[1] << 16 | (uint32_t)payload[2] << 8 | payload[3];
            break;
        case DATA: {
            (void)kind_of(id);
            size_t whole;
            const uint8_t *body = body_of(id, answers[id].status, &whole);
            if (answers[id].status == 0 || answers[id].over || answers[id].reset)
                broken("stream %d: DATA where none may come (status %d)", id, answers[id].status);
            if (length > answers[id].length - answers[id].got || memcmp(payload, body + answers[id].got, length) != 0)
                broken("stream %d: not its %d's content, at octet %zu: %s", id, answers[id].status, answers[id].got, shown(payload, length));
            answers[id].got += length;
            if (flags & END_STREAM)
                answers[id].over = 1;
            break;
        }
        default:
            broken("a frame of type %d", type);
        }
    }
}

/* over_2_unstarted: a worker's first HTTP/2 connection, which makes the room it decodes in, finds no memory for it: the connection closes, and nothing is said in a protocol that is not its own. */
static void over_2_unstarted(void)
{
    snprintf(running, sizeof running, "HTTP/2, the first connection, without memory for its worker's room to decode in");
    opened();
    sent("GET /f/1/0 HTTP/1.1\r\nHost: a\r\n\r\n", 34);         /* (a handler's call, by which the worker's thread is known: only its allocations fail) */
    if (answer_1(1, length_of('f', 1, 0), NULL) != 200)
        broken("the request before it");
    close(fd);
    connected();
    failing = 1;
    out_length = 0;
    memcpy(out, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", 24), out_length = 24;
    frame(SETTINGS, 0, 0, NULL, 0);
    sent(out, out_length);
    while (more("the close")) { }
    if (failures != 1)
        broken("%d allocations had failed", failures);
    if (have != 0)
        broken("before it closed came: %s", shown(in, have));
    close(fd);
}

/* finished: whether a stream needs nothing more. An early answer (the 413's) and a malformed request's 400 are followed by a reset. */
static int finished(int id)
{
    return answers[id].reset || (answers[id].over && answers[id].status != 413);
}

/* over_2: one connection over HTTP/2. small: its table is so small that an answer's date and its own field put each other out, so that every block changes it. */
static void over_2(int way, int pad, int small)
{
    snprintf(running, sizeof running, "HTTP/2, %d of the large allocations fail behind the first %d, a second answer of %d octets, a %s table", ways[way].fail, ways[way].first, pad, small ? "small" : "whole");
    opened();
    memset(answers, 0, sizeof answers);
    settings_acked = ping_acked = 0;
    padded = pad;
    if (httpasm_hpack_init(table, httpasm_hpack_size(4096), small ? 100 : 4096, 0) != 0)
        unready("the client's HPACK table");
    out_length = 0;
    memcpy(out, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", 24), out_length = 24;
    setting(1, small ? 100 : 4096);             /* (SETTINGS_HEADER_TABLE_SIZE) */
    widened(0, 1 << 24);
    for (int i = 0; i < FIRST_SEGMENT; i++) {
        asked(i, streams[i].kind == 'a' ? way : streams[i].kind == 'p' ? pad : 0);
        if (streams[i].id == 15)
            setting(3, 100);                    /* (a second SETTINGS, whose ACK stands among the answers) */
    }
    sent(out, out_length);
    frames();
    while (!finished(21) && more("the first segment's last answer"))
        frames();
    /* The second segment: the content that waited for a 100; failures anew; the large answer's window, below zero first - its first 65,535 octets are gone, and the SETTINGS take them back -, where a
     * thousand octets more let nothing go, then open for the rest, which needs room of its own; and more requests, whose answers' fields show whether the two tables still agree. */
    out_length = 0;
    frame(DATA, END_STREAM, 11, "body", 4);
    asked(FIRST_SEGMENT, way);
    setting(4, 0);                              /* (SETTINGS_INITIAL_WINDOW_SIZE) */
    widened(19, 1000);
    setting(4, 65535);
    widened(19, 1 << 20);
    for (int i = FIRST_SEGMENT + 1; i < STREAMS; i++)
        asked(i, 0);
    widened(25, 1 << 20);
    sent(out, out_length);
    for (;;) {
        int open = settings_acked < SETTINGS_SENT || ping_acked < PINGS;
        for (int i = 0; i < STREAMS; i++)
            open += !finished(streams[i].id);
        if (open == 0)
            break;
        if (!more("the last of its answers"))
            break;
        frames();
    }
    /* The connection ended before all was said: only where a frame that must be heard found no memory. Nothing can have failed before the first answer, which says what is to fail. */
    if (ended && failures == 0)
        broken("the server closed, and no allocation had failed");
    if (answers[1].status != 200)
        broken("the first answer is missing");
    if (ways[way].fail == 0 && failures != 0)
        broken("%d allocations failed that were to be left alone", failures);
    if (ended)
        met[MET_CONTROL]++;
    for (int i = 0; i < STREAMS; i++) {
        int id = streams[i].id, status = answers[id].status, heard = told[id];
        char kind = streams[i].kind;
        int whole = answers[id].over && answers[id].got == answers[id].length;
        int no_memory_reset = answers[id].reset && answers[id].code == INTERNAL_ERROR && failures != 0;
        int nothing = no_memory_reset && status == 0;                       /* nothing of it went */
        int cut = no_memory_reset && status == 200 && !answers[id].over && (kind == 'b' || kind == 'd');    /* what the window let go of a large one went, and its rest found no memory */
        if (answers[id].over && !whole)
            broken("stream %d: %zu of its %zu octets, and its end", id, answers[id].got, answers[id].length);
        if (!finished(id))
            continue;                           /* (the connection ended first) */
        int right;
        whole = whole && !answers[id].reset;
        switch (kind) {
        case 'm':
            right = answers[id].reset && answers[id].code == PROTOCOL_ERROR && !answers[id].over && (status == 400 || (status == 0 && failures != 0));
            met[MET_400] += status == 0;
            break;
        case 't':
            right = (answers[id].over && status == 413 && answers[id].reset && answers[id].code == NO_ERROR) || nothing;
            met[MET_413] += status == 0;
            break;
        case 's':
            right = (whole && status == 500) || nothing;
            met[MET_500] += status == 0;
            break;
        case 'd':
            right = (whole && status == 200) || nothing || cut;
            met[MET_LATER] += status == 0;
            break;
        default:
            right = heard == WENT ? (whole && status == 200) || cut : heard == SHORT ? whole && status == 503 : failures >= 2 && ((whole && status == 500) || (nothing && failures >= 3));
            met[kind == 'b' ? MET_LARGE : MET_SMALL] += heard == SHORT;
        }
        met[MET_REST] += cut;
        if (!right)
            broken("stream %d (%c): status %d%s%s (its code %u), where its handler was told %d and %d allocations had failed", id, kind, status, whole ? ", whole" : "",
                   answers[id].reset ? ", reset" : "", answers[id].code, heard, failures);
        if (kind == 'e' && !answers[id].interim) {
            if (failures == 0)
                broken("no 100 came, and no allocation had failed");
            met[MET_100]++;
        }
    }
    close(fd);
}

/* told_of: what met the output's end, in a line; every kind must have. */
static void told_of(const char *what, long connections, int kinds)
{
    printf("edges: %s: %ld connections; the output's end met", what, connections);
    for (int i = 0; i < kinds; i++)
        printf("%s %s %ld times", i == 0 ? "" : ",", met_names[i], met[i]);
    printf("\n");
    snprintf(running, sizeof running, "%s", what);
    for (int i = 0; i < kinds; i++)
        if (met[i] == 0)
            broken("%s never met it: nothing was shown", met_names[i]);
    memset(met, 0, sizeof met);
}

/* backend: every connection there is, on one backend. */
static void backend(int uring, int step)
{
    httpasm_server_options options = { .handler = handler, .workers = 1, .address4 = htonl(INADDR_LOOPBACK), .max_body = MAX_BODY, .flags = uring ? HTTPASM_SERVER_URING : 0 };
    int error = 0;
    long before = guarded;
    server = httpasm_server_create(&options, &error);
    if (server == NULL || httpasm_server_start(server) != 0)
        unready("the server");

    long connections = 0;
    for (int way = 0; way < WAYS; way++)
        for (int pad = PAD_FIRST; pad <= PAD_LAST; pad += way == 0 ? 100 : step)
            for (int tail = 0; tail < TAILS; tail++, connections++)
                over_1(way, pad, tail);
    told_of("HTTP/1.1", connections, MET_FIRST);
    over_2_unstarted();
    connections = 0;
    for (int way = 0; way < WAYS; way++)
        for (int pad = PAD_FIRST; pad <= PAD_LAST; pad += way == 0 ? 100 : step, connections++)
            over_2(way, pad, (int)(connections & 1));
    told_of("HTTP/2", connections, MET_KINDS);

    httpasm_server_stop(server);
    httpasm_server_destroy(server);
    if (guarded != before)
        broken("%ld large blocks are left behind by the server", guarded - before);
    printf("edges: every answer went whole, or not at all (%s)\n", uring ? "io_uring" : "epoll");
}

int main(int argc, char **argv)
{
    const char *which = argc > 1 ? argv[1] : "both";
    int step = argc > 2 ? atoi(argv[2]) : 5;
    int epoll = strcmp(which, "uring") != 0, uring = strcmp(which, "epoll") != 0;
    if ((epoll && uring && strcmp(which, "both") != 0) || step < 1) {
        fprintf(stderr, "usage: edges [both|epoll|uring [STEP]]\n");
        return 2;
    }
    alarm(ALARM);
    for (int i = 0; i < BIG; i++)
        content[i] = (uint8_t)('a' + (i * 7 + i / 251) % 26);
    table = aligned_alloc(64, (httpasm_hpack_size(4096) + 63) & ~(size_t)63);
    pthread_t thread;
    if (table == NULL || sem_init(&post, 0, 0) != 0 || pthread_create(&thread, NULL, later, NULL) != 0)
        unready("this program's own");
    if (epoll)
        backend(0, step);
    if (uring)
        backend(1, step);
    return 0;
}
