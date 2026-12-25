/*
 * leftovers.c - (M5's client, C5) what a secret leaves behind in this process's memory: a proxy's credentials and a request's own, given
 * to the library in every way there is and used, are looked for in every octet the process can read and write - the heap, freed blocks
 * among it, the stacks of threads that ended, the library's data - once the upstream that held them is gone. None may be left; and
 * while the upstream lives exactly one copy of a proxy's may be there, whatever its dials and requests went through, and none of a request's
 * once that ended, whatever became of it.
 *
 * The secret is 36 letters drawn anew for each case. This program knows it only masked (secret_masked), and looks for it in
 * three pieces of 12, any of which counts: free() writes into a freed block's first octets, so a block that was not wiped may have
 * lost its first piece and still hold the others. And no freed block is handed out again before it was looked at (free, below). What the caller hands in is wiped the moment the call that took it returned, as
 * httpasm.h has a caller do; the proxy that hears the secret forgets it (pp_forget) before anyone looks.
 *
 * The cases: CONNECT with the options' credentials, granted at once and after a refusal, in the clear and over TLS to the proxy; CONNECT
 * whose value on_tunnel brings, from inside the call; an answer nobody waits for (a wrong number), and one the stop finds on
 * its way; SOCKS 5's password and SOCKS 4's user id; requests to a proxy that reads them, with the options' credentials and with one of
 * their own, answered, streamed, uploaded, refused for a field no request may have, given up for want of memory at each of their allocations - a gateway's among them -,
 * cancelled while their answer was awaited, and posted when the worker had ended, as were answers for on_tunnel; and an upstream whose create refused an origin after it had
 * copied everything.
 *
 * Then a request's own Authorization, over HTTP/1.1, HTTP/2 and HTTP/3, in the clear and over TLS: in requests answered, wide enough to be cut into frames
 * or to outgrow what they are written into, with a body copied, lent or in pieces, streamed, refused by the server before they were whole, answered by one that does not
 * wait for them, refused unread and sent again, many at once, refused by the writer, short of memory, cancelled; to a server that never reads, whose connections end with
 * requests still in their output, and to one that reads a part, so that the rest moves; and through the blocking client. Their origin is meant to read them, so it is
 * another process. HTTP/3 writes them in Huffman's code, which is looked for as well.
 *
 * Each case runs in a process of its own, where everything happens for the first time - as many of them at once as there are CPUs -, and then all of them in one,
 * where they find what the others left. A control comes first in each: a copy freed without a wipe must be found, or a clean run would prove nothing.
 *
 * What this cannot see: registers. The library's own functions are bound when it is loaded (BIND_NOW), so none of its calls goes through the
 * dynamic linker's resolver, which would write every vector register to the stack; this program is linked alike (build.sh says why).
 *
 * Usage: leftovers [epoll|uring] [CASE]: every case, on epoll unless told otherwise; or one of them alone, by its number from 0.
 * Exit status: 0 when nothing was left; 1 when a case left something, or its requests went otherwise than they should (printed).
 * Build: tests/native/build.sh.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <malloc.h>
#include <pthread.h>
#include <sched.h>
#include <semaphore.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>

#include "httpasm.h"
#include "proxy_peer.h"
#include "quic_peer.h"

/* The secret: its octets, and the pieces it is looked for in. */
#define SECRET 36
#define PIECE 12
#define PIECES (SECRET / PIECE)

/* The secret as this program keeps it: each octet with every bit turned (no letter's is a letter then). */
static uint8_t secret_masked[SECRET];

/* And as HTTP/3 writes it: "Bearer " and the secret in Huffman's code (RFC 7541 appendix B; RFC 9204 4.1.2 takes it over). The code begins with 40 bits for
 * "Bearer " and has 180 at least for the secret, 5 a letter: whatever the letters, its octets from the 6th to the 26th are the secret's alone. They are kept masked
 * like it, and looked for in three pieces of 7 while coded is set (code), as the cases do that send the secret so. */
#define BEARER 7                /* "Bearer "'s octets, */
#define CODED_FROM 5            /* and its code's */
#define CODED 21
static uint8_t coded_masked[CODED];
static int coded;

/* malloc and calloc: the C library's, but for the one of this thread's calls that fail_in counts down to (0: none), which finds no memory. (They interpose on every
 * call of the process, libhttpasm.so's too, and the blocks are the C library's own, which gets them back.) */
extern void *__libc_malloc(size_t n);
extern void *__libc_calloc(size_t n, size_t size);
static _Thread_local int fail_in;
static _Atomic size_t grown;    /* the last block of more than a megabyte that anybody asked for: what an HTTP/2 output with secrets in it has grown to (own_moved) */
void *malloc(size_t n)
{
    if (fail_in > 0 && --fail_in == 0) {
        errno = ENOMEM;
        return NULL;
    }
    if (n > 1 << 20)
        atomic_store(&grown, n);
    return __libc_malloc(n);
}

void *calloc(size_t n, size_t size)
{
    if (fail_in > 0 && --fail_in == 0) {
        errno = ENOMEM;
        return NULL;
    }
    return __libc_calloc(n, size);
}

/* free and realloc: a freed block keeps what it held until the next look at memory is over (expect). The C library hands it out again at the first chance, and its next owner
 * writes over what is there, so it hung on that whether one that had gone back as it was would be found: until 2026-12-25 this program passed though the requests to a
 * proxy were wiped nowhere. realloc always moves its block, as the C library's may at any time: what it leaves behind is looked at as well. */
extern void __libc_free(void *p);
#define KEPT 65536
static void *kept[KEPT];        /* the blocks freed since the last look, in turn */
static size_t kept_count;
static int kept_over;           /* there were more: one went back that nobody looked at */
static pthread_mutex_t kept_lock = PTHREAD_MUTEX_INITIALIZER;
void free(void *p)
{
    if (p == NULL)
        return;
    pthread_mutex_lock(&kept_lock);
    const int keeps = kept_count < KEPT;
    if (keeps)
        kept[kept_count++] = p;
    else
        kept_over = 1;
    pthread_mutex_unlock(&kept_lock);
    if (!keeps)
        __libc_free(p);
}

void *realloc(void *p, size_t n)
{
    void *moved = NULL;
    if (n > 0 || p == NULL) {
        moved = __libc_malloc(n);
        if (moved == NULL)
            return NULL;                        /* (the old block stays its owner's) */
        if (p != NULL)
            memcpy(moved, p, malloc_usable_size(p) < n ? malloc_usable_size(p) : n);
    }
    free(p);
    return moved;
}

/* kept_now: how many blocks wait. kept_go: the first n of them go back to the C library: they were looked at. */
static size_t kept_now(void)
{
    pthread_mutex_lock(&kept_lock);
    const size_t n = kept_count;
    pthread_mutex_unlock(&kept_lock);
    return n;
}
static void kept_go(size_t n)
{
    pthread_mutex_lock(&kept_lock);
    for (size_t i = 0; i < n; i++)
        __libc_free(kept[i]);
    kept_count -= n;
    memmove(kept, kept + n, kept_count * sizeof kept[0]);
    pthread_mutex_unlock(&kept_lock);
}

/* The scenario's servers' flags: HTTPASM_SERVER_URING, or 0. */
static uint16_t io_flags;

/* The case that runs, for the reports, and how many failed. alone: it has the process to itself; then it lets its worker end with requests on their way, for whose
 * answers the stop waits its 5 s. */
static const char *case_name;
static int failures;
static int alone;

/* fail: the running case failed, and why. */
static void fail(const char *why, long number)
{
    printf("leftovers: FAILED: %s: %s (%ld)\n", case_name, why, number);
    failures++;
}

/* wipe: octets[0..n) zeroed, as no compiler may leave out. */
static void wipe(void *octets, size_t n)
{
    volatile uint8_t *p = octets;
    while (n-- > 0)
        *p++ = 0;
}

/* draw: a new secret, masked from its first moment on. */
static void draw(void)
{
    if (httpasm_random(secret_masked, sizeof secret_masked) != 0)
        abort();
    for (size_t i = 0; i < SECRET; i++)
        secret_masked[i] = (uint8_t)~('a' + secret_masked[i] % 26);
    coded = 0;
}

/* reveal: the secret written to out[0..SECRET), octet by octet: no copy of it is made on the way. */
static void reveal(uint8_t *out)
{
    volatile uint8_t *o = out;
    for (size_t i = 0; i < SECRET; i++)
        o[i] = (uint8_t)~secret_masked[i];
}

/* revealed: the secret after prefix, in a block of its own that hidden() takes back: what a caller hands to the library. */
static uint8_t *revealed(const char *prefix)
{
    size_t n = strlen(prefix);
    uint8_t *p = malloc(n + SECRET);
    if (p == NULL)
        abort();
    memcpy(p, prefix, n);
    reveal(p + n);
    return p;
}

/* hidden: a block of revealed()'s wiped and freed: the caller's own copy is gone. */
static void hidden(uint8_t *block, const char *prefix)
{
    wipe(block, strlen(prefix) + SECRET);
    free(block);
}

/* code: the secret's other form, from value - "Bearer " and the secret -, by the library's own HPACK encoder: a literal that is never indexed (RFC 7541 6.2.3)
 * under the static table's name 23, whose value's octets come last. */
static void code(const uint8_t *value)
{
    static _Alignas(64) uint8_t table[1024];
    static uint8_t block[256];
    httpasm_field field = { (const uint8_t *)"authorization", value, 13, BEARER + SECRET, 0, 0, 0 };
    if (httpasm_hpack_size(0) > sizeof table || httpasm_hpack_init(table, sizeof table, 0, HTTPASM_HPACK_HUFFMAN) != 0)
        abort();
    const int64_t n = httpasm_hpack_encode((httpasm_hpack *)table, &field, 1, block, sizeof block);
    const uint8_t *head = block[0] == 0x20 ? block + 1 : block;     /* (a table of no octets says so first) */
    const int64_t octets = block + n - (head + 3);
    if (n <= 0 || head[0] != 0x1f || head[1] != 0x08 || octets < CODED_FROM + CODED || head[2] != (0x80 | octets))
        abort();
    for (size_t i = 0; i < CODED; i++)
        coded_masked[i] = (uint8_t)~head[3 + CODED_FROM + i];
    wipe(block, sizeof block);
    coded = 1;
}

/* What is looked for: the secret as it is, and in Huffman's code. */
enum { PLAIN, HUFFMAN, FORMS };
static const struct {
    const uint8_t *masked;      /* its octets, */
    int piece;                  /* and how many of them make a piece */
} forms[FORMS] = { { secret_masked, PIECE }, { coded_masked, CODED / PIECES } };

/* The room a look reads memory into, a stretch at a time, through /proc/self/mem: a worker may give a mapping back to the system after the list of them was made, and a
 * read of our own would end the program then. It is passed over itself, and wiped before the look is over: looking leaves no piece of the secret anywhere. */
static uint8_t view[1 << 20];

/* seen: how often each piece of the secret, in each of its forms, stands in memory this process can read and write: /proc/self/maps' private mappings,
 * whole. tell: print each piece's place too. */
static void seen(long counts[FORMS][PIECES], int tell)
{
    const int pieces = (coded ? FORMS : 1) * PIECES;
    const unsigned long room = (unsigned long)view, behind = room + sizeof view;
    uint8_t begins[256] = { 0 };                /* whether a piece begins with such an octet: all that most octets are asked */
    for (int which = 0; which < pieces; which++)
        begins[(uint8_t)~forms[which / PIECES].masked[which % PIECES * forms[which / PIECES].piece]] = 1;
    memset(counts, 0, FORMS * sizeof counts[0]);
    FILE *maps = fopen("/proc/self/maps", "re");
    int memory = open("/proc/self/mem", O_RDONLY | O_CLOEXEC);
    if (maps == NULL || memory < 0)
        abort();
    static char line[4096];
    while (fgets(line, sizeof line, maps) != NULL) {
        unsigned long from, to;
        char rights[5];
        if (sscanf(line, "%lx-%lx %4s", &from, &to, rights) != 3 || rights[0] != 'r' || rights[1] != 'w' || strstr(line, "[vv") != NULL)
            continue;
        for (unsigned long at = from; at < to;) {
            if (at >= room && at < behind) {
                at = behind;
                continue;
            }
            const unsigned long until = at < room && to > room ? room : to;
            const ssize_t got = pread(memory, view, until - at < sizeof view ? until - at : sizeof view, (off_t)at);
            if (got <= 0)
                break;                          /* (gone meanwhile) */
            /* A piece may begin near a stretch's end: the last places are the next stretch's, which begins with them. */
            const ssize_t places = at + (unsigned long)got < until && got >= PIECE ? got - (PIECE - 1) : got;
            for (ssize_t p = 0; p < places; p++) {
                if (!begins[view[p]])
                    continue;
                for (int which = 0; which < pieces; which++) {
                    const int form = which / PIECES, piece = which % PIECES, n = forms[form].piece;
                    const uint8_t *m = forms[form].masked + piece * n;
                    int i = 0;
                    while (i < n && p + i < got && (uint8_t)~view[p + i] == m[i])
                        i++;
                    if (i < n)
                        continue;
                    counts[form][piece]++;
                    if (tell)
                        printf("leftovers:   piece %d%s at %#lx, %lu octets into %.*s\n", piece, form == HUFFMAN ? ", coded," : "",
                               at + (unsigned long)p, at + (unsigned long)p - from, (int)strcspn(line, "\n"), line);
                }
            }
            at += (unsigned long)places;
        }
    }
    wipe(view, sizeof view);
    close(memory);
    fclose(maps);
}

/* expect: every piece of the secret is in memory exactly so many times, and none in Huffman's code, now or at one of nine looks more: a worker frees a
 * request once its done() returned, which this thread does not see. The blocks freed before the look go back once it found nothing. when: what the case is at. */
static void expect(const char *when, long copies)
{
    long counts[FORMS][PIECES];
    if (kept_over)
        fail("more blocks were freed between two looks than can be kept", KEPT);
    kept_over = 0;
    for (int tries = 0; tries < 10; tries++) {
        int right = 1;
        const size_t freed = kept_now();
        seen(counts, 0);
        for (int piece = 0; piece < PIECES; piece++)
            right &= counts[PLAIN][piece] == copies && counts[HUFFMAN][piece] == 0;
        if (right) {
            kept_go(freed);
            return;
        }
        usleep(20000);
    }
    printf("leftovers: FAILED: %s, %s: its pieces are there %ld, %ld and %ld times, not %ld; coded, %ld, %ld and %ld times\n", case_name, when,
           counts[PLAIN][0], counts[PLAIN][1], counts[PLAIN][2], copies, counts[HUFFMAN][0], counts[HUFFMAN][1], counts[HUFFMAN][2]);
    seen(counts, 1);
    failures++;
}

/* ---- The world: an origin that answers "ok", a server that never listens, whose worker carries the requests, TLS for a proxy. */

/* handler: the origin's: whatever is asked, "ok". (No request of these cases brings the secret here: a proxy's is the proxy's.) */
static void handler(void *context, httpasm_exchange *exchange)
{
    (void)context;
    httpasm_exchange_respond(exchange, 200, NULL, 0, (const uint8_t *)"ok", 2);
}

static httpasm_server *origin;                  /* "ok", on 127.0.0.1 */
static uint16_t origin_port;
static httpasm_server *client;                  /* the worker the requests go out on: each case's own */

/* serve: a server started, or this program's end: nothing fails here. */
static httpasm_server *serve(httpasm_handler run, uint16_t flags)
{
    httpasm_server_options o;
    memset(&o, 0, sizeof o);
    o.handler = run;
    o.workers = 1;
    o.flags = flags | io_flags;
    o.address4 = htonl(INADDR_LOOPBACK);
    int error = 0;
    httpasm_server *s = httpasm_server_create(&o, &error);
    if (s == NULL || httpasm_server_start(s) != 0) {
        printf("leftovers: a server could not start (%d)\n", error);
        exit(1);
    }
    return s;
}

/* The proxy's credential for TLS: tests/fuzz/tls_server.c's Ed25519 key and its self-signed certificate (faults.c's and stack.c's too: a
 * test pair, no secret of anyone's), and the client's configuration, which has no trust store. */
static const uint8_t key_der[48] = {
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
    0x05, 0x55, 0x06, 0x5a, 0xde, 0x7a, 0x65, 0xe3, 0x96, 0x71, 0x53, 0x36, 0x26, 0x7d, 0x7b, 0x22,
    0xc8, 0x82, 0xde, 0x0a, 0xa2, 0xd4, 0x8a, 0xc0, 0x61, 0x68, 0xee, 0x4e, 0x6e, 0x82, 0xa8, 0x41,
};
static httpasm_private_key tls_key;
static httpasm_tls13_server_config tls_server;
static httpasm_tls13_client_config tls_client;
static uint8_t tls_server_certificate[512], tls_client_certificate[8];
static const uint8_t http11[] = "\x08http/1.1";

static const uint8_t certificate[312] = {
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

/* tls_ready: both configurations made. Returns 0, or -1. */
static int tls_ready(void)
{
    const uint8_t *chain[1] = { certificate };
    size_t lengths[1] = { sizeof certificate };
    if (httpasm_private_key_load(&tls_key, key_der, sizeof key_der) != HTTPASM_KEY_ED25519)
        return -1;
    tls_server.key = &tls_key;
    tls_server.random = tls_client.random = httpasm_tls_random;
    tls_server.time = tls_client.time = httpasm_tls_time;
    tls_server.alpn = tls_client.alpn = http11;
    tls_server.alpn_length = tls_client.alpn_length = sizeof http11 - 1;
    return httpasm_tls13_server_config_init(&tls_server, chain, lengths, 1, tls_server_certificate, sizeof tls_server_certificate) != 0
           || httpasm_tls13_client_config_init(&tls_client, NULL, NULL, 0, tls_client_certificate, sizeof tls_client_certificate) != 0 ? -1 : 0;
}

/* ---- Requests and their ends. */

/* outcome: how a request ended: done()'s, or head()'s and the body's. */
struct outcome {
    pthread_mutex_t lock;
    pthread_cond_t cond;
    int ended;
    int error;
    int status;
};
#define OUTCOME { PTHREAD_MUTEX_INITIALIZER, PTHREAD_COND_INITIALIZER, 0, 0, 0 }

/* over: o's end, told once. */
static void over(struct outcome *o, int status, int error)
{
    pthread_mutex_lock(&o->lock);
    o->ended = 1;
    o->status = status;
    o->error = error;
    pthread_cond_signal(&o->cond);
    pthread_mutex_unlock(&o->lock);
}

/* done: a posted request's. */
static void done(void *context, httpasm_exchange *exchange, const httpasm_client_response *response, int error)
{
    (void)exchange;
    over(context, response != NULL ? response->head.status : 0, error);
}

/* head: a streamed request's: a whole answer, or a failure, ends it; a body on its way does when it ends (body). */
static void head(void *context, httpasm_upstream_stream *stream, const httpasm_client_response *response, int error)
{
    if (stream == NULL)
        over(context, response != NULL ? response->head.status : 0, error);
}

/* body: a streamed answer's: its end alone counts. */
static int body(void *context, const uint8_t *octets, size_t length, int status)
{
    (void)octets;
    (void)length;
    if (status != 0)
        over(context, status == 1 ? 200 : 0, status == 1 ? 0 : status);
    return 0;
}

/* sent: an upload's pieces come back: they are static, nothing to do. */
static void sent(void *context, httpasm_upstream_piece *piece, int status)
{
    (void)context;
    (void)piece;
    (void)status;
}

/* ended: waits for o's end. Returns its status, or its error (below 0). */
static int ended(struct outcome *o)
{
    pthread_mutex_lock(&o->lock);
    while (!o->ended)
        pthread_cond_wait(&o->cond, &o->lock);
    pthread_mutex_unlock(&o->lock);
    return o->error != 0 ? o->error : o->status;
}

/* get: a GET of target for "a", with fields. */
static httpasm_request get(const char *target, httpasm_field *fields, uint32_t count)
{
    httpasm_request r;
    memset(&r, 0, sizeof r);
    r.method = (const uint8_t *)"GET";
    r.method_length = 3;
    r.target = (const uint8_t *)target;
    r.target_length = (uint32_t)strlen(target);
    r.authority = (const uint8_t *)"a";
    r.authority_length = 1;
    r.fields = fields;
    r.field_count = count;
    return r;
}

/* ask: a GET of target through upstream, its answer waited for. Returns its status, or its error. */
static int ask(httpasm_upstream *upstream, const char *target)
{
    struct outcome o = OUTCOME;
    httpasm_request r = get(target, NULL, 0);
    int posted = httpasm_upstream_post(client, upstream, &r, NULL, 0, done, &o);
    return posted != 0 ? posted : ended(&o);
}

/* made: an upstream of one member, the proxy at port, or NULL with the error in *refused. */
static httpasm_upstream *made(uint16_t port, const httpasm_upstream_proxy *proxy, int *refused)
{
    httpasm_upstream_member member;
    memset(&member, 0, sizeof member);
    member.address.family = AF_INET;
    member.address.port = port;
    member.address.address[0] = 127;
    member.address.address[3] = 1;
    httpasm_upstream_options uo;
    memset(&uo, 0, sizeof uo);
    uo.members = &member;
    uo.member_count = 1;
    uo.flags = HTTPASM_UPSTREAM_FAIL_FAST;
    uo.proxy = proxy;
    return httpasm_upstream_create(&uo, refused);
}

/* The thread that calls create: what the call left on its stack stays as it is while the thread waits (released: until it may end), for nothing else runs
 * there; the next create ends it and has one of its own. */
static struct {
    uint16_t port;
    const httpasm_upstream_proxy *proxy;
    int *refused;
    httpasm_upstream *upstream;
    sem_t done, released;
    pthread_t thread;
    int runs;
} maker;

/* make_deep: create called 16 KiB further down the stack than the wait after it. */
static __attribute__((noinline)) void make_deep(void)
{
    volatile uint8_t depth[16 << 10];
    depth[0] = depth[sizeof depth - 1] = 0;
    maker.upstream = made(maker.port, maker.proxy, maker.refused);
}

/* make: the thread. unused: pthread's argument. Returns NULL. */
static void *make(void *unused)
{
    (void)unused;
    make_deep();
    sem_post(&maker.done);
    while (sem_wait(&maker.released) != 0)
        ;
    return NULL;
}

/* maker_ends: the thread that called create last ends, and its stack with it. */
static void maker_ends(void)
{
    if (!maker.runs)
        return;
    sem_post(&maker.released);
    pthread_join(maker.thread, NULL);
    maker.runs = 0;
}

/* through: made's upstream, made on a thread whose stack is kept to be looked at. */
static httpasm_upstream *through(uint16_t port, const httpasm_upstream_proxy *proxy, int *refused)
{
    maker_ends();
    maker.port = port;
    maker.proxy = proxy;
    maker.refused = refused;
    sem_init(&maker.done, 0, 0);
    sem_init(&maker.released, 0, 0);
    if (pthread_create(&maker.thread, NULL, make, NULL) != 0)
        abort();
    maker.runs = 1;
    while (sem_wait(&maker.done) != 0)
        ;
    return maker.upstream;
}

/* tunnel: CONNECT's settings for origin.test. */
static httpasm_upstream_proxy tunnel(httpasm_upstream_proxy_kind kind)
{
    httpasm_upstream_proxy p;
    memset(&p, 0, sizeof p);
    p.kind = kind;
    if (kind != HTTPASM_UPSTREAM_PROXY_FORWARD) {
        p.host = (const uint8_t *)(kind == HTTPASM_UPSTREAM_PROXY_SOCKS4 ? "192.0.2.1" : "origin.test");
        p.host_length = (uint32_t)strlen((const char *)p.host);
        p.port = 80;
    }
    return p;
}

/* begin: a case begins: its name, a secret of its own, a worker of its own. */
static void begin(const char *name)
{
    case_name = name;
    draw();
    client = serve(NULL, HTTPASM_SERVER_NO_LISTEN);
}

/* finish: the case's upstream goes and its worker with it - its connections, its pool, its stack -, and nothing of the secret may be left. */
static void finish(httpasm_upstream *upstream)
{
    httpasm_server_stop(client);
    httpasm_server_destroy(client);
    httpasm_upstream_destroy(upstream);
    pp_forget();
    expect("everything gone", 0);
    maker_ends();
}

/* ---- The cases. */

static const char refused_once[] = "HTTP/1.1 407 No\r\nContent-Length: 2\r\n\r\nno";
static const char refused_and_closed[] = "HTTP/1.1 407 No\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
static const pp_refusal refusals[2] = {
    { refused_once, sizeof refused_once - 1, 0 },
    { refused_and_closed, sizeof refused_and_closed - 1, 1 },
};

/* control: a copy freed as it is must be found, all but what free() writes over it, though somebody asks for as much right behind it and writes there: the secret's own octets, and those Huffman's code makes of it. */
static void control(void)
{
    case_name = "the control";
    draw();
    expect("before it", 0);
    free(revealed("Basic "));
    volatile uint8_t *next = malloc(strlen("Basic ") + SECRET);
    if (next == NULL)
        abort();
    wipe((void *)next, strlen("Basic ") + SECRET);
    free((void *)next);
    long counts[FORMS][PIECES];
    seen(counts, 0);
    if (counts[PLAIN][PIECES - 1] != 1)
        fail("a copy freed without a wipe was not found", counts[PLAIN][PIECES - 1]);
    draw();                                     /* (that one stays where it is: every case has a secret of its own) */
    uint8_t *value = revealed("Bearer ");
    code(value);
    hidden(value, "Bearer ");
    expect("before it, coded", 0);
    volatile uint8_t *copy = malloc(CODED_FROM + CODED);
    if (copy == NULL)
        abort();
    for (size_t i = 0; i < CODED; i++)
        copy[CODED_FROM + i] = (uint8_t)~coded_masked[i];
    free((void *)copy);
    seen(counts, 0);
    if (counts[HUFFMAN][PIECES - 1] != 1)
        fail("a coded copy freed without a wipe was not found", counts[HUFFMAN][PIECES - 1]);
    draw();
}

/* options_connect: the options' credentials, on every CONNECT. over_tls: whether the proxy speaks TLS. */
static void options_connect(int over_tls)
{
    begin(over_tls ? "CONNECT with the options' credentials, over TLS" : "CONNECT with the options' credentials");
    pp_script script = { .tls = over_tls ? &tls_server : NULL, .origin = origin_port };
    int port = pp_start(&script), error = 0;
    uint8_t *value = revealed("Basic ");
    httpasm_upstream_proxy p = tunnel(HTTPASM_UPSTREAM_PROXY_CONNECT);
    p.authorization = value;
    p.authorization_length = 6 + SECRET;
    p.tls = over_tls ? &tls_client : NULL;
    httpasm_upstream *upstream = through((uint16_t)port, &p, &error);
    hidden(value, "Basic ");
    expect("made", 1);
    int status = upstream != NULL ? ask(upstream, "/") : error;
    if (status != 200)
        fail("the request was not answered", status);
    pp_stop();
    pp_forget();
    expect("its tunnel open", 1);
    finish(upstream);
}

/* The value on_tunnel hands over: put together in the call and wiped there. */
static int asked_error;

/* answered: on_tunnel: every refusal answered from inside the call with the secret; nothing to say to a dial's first question, nor to its end. */
static int answered(void *context, httpasm_upstream *upstream, uint64_t number, const httpasm_client_response *refusal)
{
    (void)context;
    (void)upstream;
    if (refusal == NULL || number == 0)
        return 0;
    uint8_t *value = revealed("NTLM ");
    /* A number nobody waits for beside the one that is asked: its record finds no dial, and goes. */
    asked_error = httpasm_upstream_tunnel_authorize(client, number + ((uint64_t)1 << 40), value, 5 + SECRET);
    if (asked_error == 0)
        asked_error = httpasm_upstream_tunnel_authorize(client, number, value, 5 + SECRET);
    hidden(value, "NTLM ");
    return asked_error == 0;
}

/* asked_connect: CONNECT refused twice, each time answered by on_tunnel: on the same connection, then on a new one. unused: every case has one
 * argument. */
static void asked_connect(int unused)
{
    (void)unused;
    begin("CONNECT with on_tunnel's credentials");
    pp_script script = { .origin = origin_port, .refusals = refusals, .refusal_count = 2 };
    int port = pp_start(&script), error = 0;
    httpasm_upstream_proxy p = tunnel(HTTPASM_UPSTREAM_PROXY_CONNECT);
    p.on_tunnel = answered;
    httpasm_upstream *upstream = through((uint16_t)port, &p, &error);
    int status = upstream != NULL ? ask(upstream, "/") : error;
    if (status != 200 || asked_error != 0)
        fail("the request was not answered", status);
    pp_stop();
    pp_forget();
    expect("its tunnel open", 0);
    finish(upstream);
}

/* later: on_tunnel: the answer comes from whoever reads the number, which stays there when the dial's way is over. */
static _Atomic uint64_t waiting;
static int later(void *context, httpasm_upstream *upstream, uint64_t number, const httpasm_client_response *refusal)
{
    (void)context;
    (void)upstream;
    (void)refusal;
    if (number == 0)
        return 0;
    atomic_store(&waiting, number);
    return 1;
}

/* unheard: answers that find nobody: the dial was cancelled, the worker is stopping. unused: every case has one argument. */
static void unheard(int unused)
{
    (void)unused;
    begin("answers nobody waits for");
    pp_script script = { .origin = origin_port };
    int port = pp_start(&script), error = 0;
    httpasm_upstream_proxy p = tunnel(HTTPASM_UPSTREAM_PROXY_CONNECT);
    p.on_tunnel = later;
    httpasm_upstream *upstream = through((uint16_t)port, &p, &error);
    struct outcome o = OUTCOME;
    httpasm_request r = get("/", NULL, 0);
    atomic_store(&waiting, 0);
    if (upstream == NULL || httpasm_upstream_post(client, upstream, &r, NULL, 0, done, &o) != 0) {
        fail("the request was not posted", error);
    } else {
        while (atomic_load(&waiting) == 0)
            usleep(1000);
        httpasm_upstream_cancel(client, &o);
        if (ended(&o) != -ECANCELED)
            fail("the request was not cancelled", o.error);
        uint8_t *value = revealed("Basic ");
        for (int i = 0; i < 100; i++)           /* (the last of them meet the worker's end) */
            if (httpasm_upstream_tunnel_authorize(client, atomic_load(&waiting), value, 6 + SECRET) != 0)
                fail("an answer was refused", i);
        hidden(value, "Basic ");
    }
    pp_stop();
    finish(upstream);
}

/* socks: a SOCKS server's user name and password; version 4 has a user id alone, and a server that is none: its dial fails after the
 * message went. */
static void socks(int version)
{
    begin(version == 5 ? "SOCKS 5's password" : "SOCKS 4's user id");
    pp_script script = { .origin = origin_port, .socks = version == 5 };
    int port = pp_start(&script), error = 0;
    uint8_t *secret = revealed("");
    httpasm_upstream_proxy p = tunnel(version == 5 ? HTTPASM_UPSTREAM_PROXY_SOCKS5 : HTTPASM_UPSTREAM_PROXY_SOCKS4);
    p.user = version == 5 ? (const uint8_t *)"user" : secret;
    p.user_length = version == 5 ? 4 : SECRET;
    p.password = version == 5 ? secret : NULL;
    p.password_length = version == 5 ? SECRET : 0;
    httpasm_upstream *upstream = through((uint16_t)port, &p, &error);
    hidden(secret, "");
    expect("made", 1);
    /* (an HTTP proxy hears SOCKS 4 as the beginning of a head and waits for its end: the request is cancelled there) */
    struct outcome o = OUTCOME;
    httpasm_request r = get("/", NULL, 0);
    if (upstream == NULL || httpasm_upstream_post(client, upstream, &r, NULL, 0, done, &o) != 0) {
        fail("the request was not posted", error);
    } else {
        if (version == 4) {
            usleep(50000);
            httpasm_upstream_cancel(client, &o);
        }
        if (ended(&o) != (version == 5 ? 200 : -ECANCELED))
            fail("the request ended otherwise", o.error);
    }
    pp_stop();
    pp_forget();
    expect("its way gone", 1);
    finish(upstream);
}

/* forward: requests to an HTTP proxy that reads them, with the options' credentials, or - own - with some of their own; posted, streamed,
 * uploaded, refused by the writer, and cancelled while they wait for an answer. */
static void forward(int own)
{
    begin(own ? "a request's own Proxy-Authorization" : "the options' credentials in every request");
    pp_script script = { .reads = 1 };
    int port = pp_start(&script), error = 0;
    httpasm_upstream_proxy p = tunnel(HTTPASM_UPSTREAM_PROXY_FORWARD);
    uint8_t *value = revealed("Basic ");
    if (!own) {
        p.authorization = value;
        p.authorization_length = 6 + SECRET;
    }
    httpasm_upstream *upstream = through((uint16_t)port, &p, &error);
    if (!own)
        hidden(value, "Basic ");
    expect("made", 1);                          /* (the upstream's, or the caller's) */
    static const uint8_t pad[6000] = { 'p' };   /* (its first octet alone is a letter: no value may hold the others) */
    static uint8_t wide[6000];
    memset(wide, 'w', sizeof wide);
    /* The credentials first, then more than the head's first room takes: they stand in the part that is thrown away. */
    httpasm_field fields[2] = {
        { (const uint8_t *)"Proxy-Authorization", value, 19, 6 + SECRET, 0, 0, 0 },
        { (const uint8_t *)"X-Wide", wide, 6, sizeof wide, 0, 0, 0 },
    };
    if (!own)
        fields[0] = fields[1];
    const uint32_t count = own ? 2 : 1;
    struct outcome plain = OUTCOME, streamed = OUTCOME, uploaded = OUTCOME, slow = OUTCOME;
    httpasm_request r = get("/", fields, count);
    if (httpasm_upstream_post(client, upstream, &r, NULL, 0, done, &plain) != 0 || ended(&plain) != 200)
        fail("the request was not answered", plain.error);
    expect("a request answered", 1);
    if (httpasm_upstream_post_streamed(client, upstream, &r, NULL, 0, 0, head, body, &streamed) != 0 || ended(&streamed) != 200)
        fail("the streamed request was not answered", streamed.error);
    expect("a request streamed", 1);
    static httpasm_upstream_piece piece;
    static const uint8_t content[4] = "body";
    memset(&piece, 0, sizeof piece);
    piece.octets = content;
    piece.length = sizeof content;
    piece.flags = HTTPASM_UPSTREAM_PIECE_LAST;
    httpasm_request post = r;
    post.method = (const uint8_t *)"POST";
    post.method_length = 4;
    httpasm_upstream_stream *upload = NULL;
    if (httpasm_upstream_post_upload(client, upstream, &post, sizeof content, 0, head, body, sent, &uploaded, &upload) != 0
        || httpasm_upstream_send(client, upload, &piece) != 0 || ended(&uploaded) != 200)
        fail("the upload was not answered", uploaded.error);
    expect("an upload answered", 1);
    /* Refused by the writer once the head was begun, for a value no field may have. */
    httpasm_field wrong[3] = { fields[0], fields[1], { (const uint8_t *)"X-Wrong", pad, 7, sizeof pad, 0, 0, 0 } };
    if (!own)
        wrong[1] = fields[0];
    httpasm_request refused = get("/", wrong, 3);
    struct outcome never = OUTCOME;
    if (httpasm_upstream_post(client, upstream, &refused, NULL, 0, done, &never) >= 0)
        fail("a field that no request may have was taken", 0);
    expect("a request refused", 1);
    /* No memory for one of its blocks: the head's first, which is too small, its second, the record's. The part of a head, or the whole of one, is written by
     * then. */
    for (int k = 1, posted = -ENOMEM; posted != 0; k++) {
        struct outcome short_of = OUTCOME;
        fail_in = k;
        posted = httpasm_upstream_post(client, upstream, &r, NULL, 0, done, &short_of);
        fail_in = 0;
        if (posted == 0 ? ended(&short_of) != 200 || k < 4 : posted != -ENOMEM)
            fail("a request short of memory ended otherwise", k);
        expect("a request short of memory", 1);
    }
    /* Cancelled while its answer is awaited. */
    r = get("/slow", fields, count);
    if (httpasm_upstream_post(client, upstream, &r, NULL, 0, done, &slow) != 0) {
        fail("the slow request was not posted", 0);
    } else {
        usleep(50000);
        httpasm_upstream_cancel(client, &slow);
        if (ended(&slow) != -ECANCELED)
            fail("the slow request was not cancelled", slow.error);
    }
    if (own)
        hidden(value, "Basic ");
    pp_stop();
    pp_forget();
    expect("answered", own ? 0 : 1);
    finish(upstream);
}

/* The chain of ended_worker: its upstream and its request, and what the last answer for on_tunnel and the last three posts were answered. */
static struct {
    httpasm_upstream *upstream;
    httpasm_request request;
    int whole, streamed, uploaded, authorized;
} chain;

/* QUESTION: a number as on_tunnel gets them (driver.inc's UANSWER_WORKER): a count, above 24 bits that say which worker asked: the first, a server's only one. No
 * dial of ended_worker's waits for it. */
#define QUESTION ((uint64_t)1 << 24)

/* chained: done() of a request that posts the next one from inside it, until the worker ended and takes no more: the two other ways to post meet the closed
 * stack then too. Before each, an answer for on_tunnel with the secret in it: the worker finds nobody who waits for it, or it lies on the stack with the next request when the
 * worker ends (a done() for that end runs while the stack is still open), or the stack is closed and it is refused. context: the outcome that ended_worker waits for. */
static void chained(void *context, httpasm_exchange *exchange, const httpasm_client_response *response, int error)
{
    (void)exchange;
    (void)response;
    static struct outcome nobodys = OUTCOME;
    uint8_t *value = revealed("Basic ");
    chain.authorized = httpasm_upstream_tunnel_authorize(client, QUESTION, value, 6 + SECRET);
    hidden(value, "Basic ");
    chain.whole = httpasm_upstream_post(client, chain.upstream, &chain.request, NULL, 0, chained, context);
    if (chain.whole == 0)
        return;
    /* (Looked at after each: a post's blocks are those that the post before it freed, which would write over what that one left. Two copies are right: the
     * upstream's, and the request's whose done() this is.) */
    httpasm_upstream_stream *upload = NULL;
    chain.uploaded = httpasm_upstream_post_upload(client, chain.upstream, &chain.request, 0, 0, head, body, sent, &nobodys, &upload);
    expect("an upload refused", 2);
    chain.streamed = httpasm_upstream_post_streamed(client, chain.upstream, &chain.request, NULL, 0, 0, head, body, &nobodys);
    expect("a streamed request refused", 2);
    over(context, 0, error);
}

/* ended_worker: requests that no worker takes any more, for the server is stopping and its worker ended: each kind of post has serialized its head by then, the
 * credentials in it, and is refused with -ECANCELED; and so is an answer for on_tunnel, copied by then. unused: every case has one argument. */
static void ended_worker(int unused)
{
    (void)unused;
    begin("posts to a worker that ended");
    pp_script script = { .reads = 1 };
    int port = pp_start(&script), error = 0;
    httpasm_upstream_proxy p = tunnel(HTTPASM_UPSTREAM_PROXY_FORWARD);
    uint8_t *value = revealed("Basic ");
    p.authorization = value;
    p.authorization_length = 6 + SECRET;
    httpasm_upstream *upstream = through((uint16_t)port, &p, &error);
    hidden(value, "Basic ");
    struct outcome o = OUTCOME;
    memset(&chain, 0, sizeof chain);
    chain.upstream = upstream;
    chain.request = get("/", NULL, 0);
    if (upstream == NULL || httpasm_upstream_post(client, upstream, &chain.request, NULL, 0, chained, &o) != 0) {
        fail("the first request was not posted", error);
    } else {
        usleep(20000);
        httpasm_server_stop(client);            /* (while requests go round: the chain ends with the worker, whose last done() finds its stack closed) */
        ended(&o);
        if (chain.whole != -ECANCELED || chain.streamed != -ECANCELED || chain.uploaded != -ECANCELED)
            fail("a post to a worker that ended was not refused", chain.whole != -ECANCELED ? chain.whole : chain.streamed != -ECANCELED ? chain.streamed : chain.uploaded);
        if (chain.authorized != -ECANCELED)
            fail("an answer for on_tunnel to a worker that ended was not refused", chain.authorized);
    }
    pp_stop();
    finish(upstream);
}

/* What a gateway's handler sends on, and through which upstream; whether memory is short there, how many tries found none, and what the last one was answered. */
static struct {
    httpasm_upstream *upstream;
    httpasm_request request;
    int is_short, refused, sent;
} passing;

/* passed: done() of the request that a gateway sent on: its status goes back, 502 without one. */
static void passed(void *context, httpasm_exchange *exchange, const httpasm_client_response *response, int error)
{
    (void)context;
    (void)error;
    httpasm_exchange_respond(exchange, response != NULL ? response->head.status : 502, NULL, 0, (const uint8_t *)"ok", 2);
}

/* passes: a gateway's handler: what came goes on through the upstream. Where memory is to be short each of the send's allocations fails in its turn, on the worker's thread, whose they are, until a send is taken. */
static void passes(void *context, httpasm_exchange *exchange)
{
    (void)context;
    passing.refused = -1;
    do {
        fail_in = passing.is_short ? ++passing.refused + 1 : 0;
        passing.sent = httpasm_exchange_send(exchange, passing.upstream, &passing.request, NULL, 0, passed, NULL);
        fail_in = 0;
    } while (passing.sent == -ENOMEM);
    if (passing.sent != 0)
        httpasm_exchange_respond(exchange, 500, NULL, 0, NULL, 0);
}

/* gateway: a server that sends its requests on through an HTTP proxy, with the options' credentials: one that finds no memory, at each of its allocations in turn - the head's first room and its second, the record, the worker's own pool for this
 * upstream, whose turn comes when all of the request is written -, and one that goes well. unused: every case has one argument. */
static void gateway(int unused)
{
    (void)unused;
    begin("a gateway's request");
    pp_script script = { .reads = 1 };
    int port = pp_start(&script), error = 0;
    httpasm_upstream_proxy p = tunnel(HTTPASM_UPSTREAM_PROXY_FORWARD);
    uint8_t *value = revealed("Basic ");
    p.authorization = value;
    p.authorization_length = 6 + SECRET;
    httpasm_upstream *upstream = through((uint16_t)port, &p, &error);
    hidden(value, "Basic ");
    static uint8_t wide[6000];
    memset(wide, 'w', sizeof wide);
    httpasm_field field = { (const uint8_t *)"X-Wide", wide, 6, sizeof wide, 0, 0, 0 };
    memset(&passing, 0, sizeof passing);
    passing.upstream = upstream;
    passing.request = get("/", &field, 1);
    passing.is_short = 1;
    httpasm_server *front = serve(passes, 0);
    httpasm_upstream *to_front = made(httpasm_server_port(front), NULL, &error);
    /* (The first send that is taken may have found no memory for its connection: then done() heard it, and the asker gets the 502.) */
    const int first = ask(to_front, "/");
    if ((first != 200 && first != 502) || passing.sent != 0 || passing.refused < 4)
        fail("a gateway's request short of memory ended otherwise", passing.refused);
    expect("a gateway's request short of memory", 1);
    passing.is_short = 0;
    if (ask(to_front, "/") != 200)
        fail("a gateway's request was not answered", passing.sent);
    expect("a gateway's request answered", 1);
    httpasm_server_stop(front);
    httpasm_server_destroy(front);
    httpasm_upstream_destroy(to_front);
    pp_stop();
    finish(upstream);
}

/* refused_create: everything named, everything copied, and an origin that no request can name: create refuses it at the last moment. unused:
 * every case has one argument. */
static void refused_create(int unused)
{
    (void)unused;
    begin("a create that is refused");
    int error = 0;
    uint8_t *value = revealed("Basic ");
    httpasm_upstream_proxy p = tunnel(HTTPASM_UPSTREAM_PROXY_CONNECT);
    p.host = (const uint8_t *)"no origin";
    p.host_length = 9;
    p.authorization = value;
    p.authorization_length = 6 + SECRET;
    httpasm_upstream *upstream = through(origin_port, &p, &error);
    hidden(value, "Basic ");
    if (upstream != NULL || error != -EINVAL)
        fail("create took it", error);
    expect("refused", 0);
    finish(upstream);
}

/* ---- A request's own credentials: their origin is meant to read them, so it is another process, of which this one knows two ports. */

/* The ways there. */
enum { HTTP1, HTTP1_TLS, HTTP2, HTTP2_TLS, HTTP3, WAYS };
static const char *const way_names[WAYS] = { "HTTP/1.1", "HTTP/1.1 over TLS", "HTTP/2", "HTTP/2 over TLS", "HTTP/3" };

static struct {
    uint16_t clear;             /* HTTP/1.1, HTTP/2 and, over UDP, HTTP/3 */
    uint16_t tls;               /* HTTP/1.1 and HTTP/2, whichever the client offers */
    uint16_t early;             /* HTTP/3 by an origin that does not wait for a request's end (early_runs) */
} elsewhere;

/* loopback: 127.0.0.1 at port. */
static httpasm_address loopback(uint16_t port)
{
    httpasm_address a;
    memset(&a, 0, sizeof a);
    a.family = AF_INET;
    a.port = port;
    a.address[0] = 127;
    a.address[3] = 1;
    return a;
}

/* first_time: whether this target, of 39 octets at most, is asked for the first time on this thread, which remembers the last 64: each server has one worker. */
static int first_time(const uint8_t *target, size_t n)
{
    static _Thread_local struct {
        size_t n;
        uint8_t octets[39];
    } asked[64];
    static _Thread_local unsigned next;
    for (size_t i = 0; i < sizeof asked / sizeof asked[0]; i++)
        if (asked[i].n == n && memcmp(asked[i].octets, target, n) == 0)
            return 0;
    asked[next % 64].n = n;
    memcpy(asked[next++ % 64].octets, target, n);
    return 1;
}

/* elsewhere_handler: the origin's: "ok" to a request that brings "Bearer " and as many octets behind it as the secret has, 400 to any other; but 256 KiB
 * to one for /large, nothing ever to one for /slow, and the first time to one for /again/ and more, over HTTP/2 and HTTP/3, that it was not processed (RFC 9113 8.7,
 * RFC 9114 4.1.1), after which it goes again. */
static void elsewhere_handler(void *context, httpasm_exchange *exchange)
{
    (void)context;
    static const uint8_t large[256 << 10];
    const httpasm_request *r = httpasm_exchange_request(exchange);
    int bears = 0;
    for (uint32_t i = 0; i < r->field_count; i++)
        bears |= r->fields[i].value_length == BEARER + SECRET && memcmp(r->fields[i].value, "Bearer ", BEARER) == 0;
    if (!bears)
        httpasm_exchange_respond(exchange, 400, NULL, 0, NULL, 0);
    else if (r->target_length == 5 && memcmp(r->target, "/slow", 5) == 0)
        httpasm_exchange_defer(exchange);
    else if (r->target_length > 7 && r->target_length < 40 && memcmp(r->target, "/again/", 7) == 0 && r->version >= 20 && first_time(r->target, r->target_length))
        httpasm_exchange_refuse(exchange, 503, 0);
    else if (r->target_length == 6 && memcmp(r->target, "/large", 6) == 0)
        httpasm_exchange_respond(exchange, 200, NULL, 0, large, sizeof large);
    else
        httpasm_exchange_respond(exchange, 200, NULL, 0, (const uint8_t *)"ok", 2);
}

/* An HTTP/3 origin on the library's own QUIC core that answers a request with "ok" as soon as it begins, and takes the rest of it as it comes. A server that reads a request before it
 * answers has acknowledged all of it by then; here an answer ends while most of a large request is on its way, and its octets are somebody's to keep. */
enum { EARLY = 8 };             /* its connections: more at once than the cases that run side by side have */
static struct early {
    httpasm_quic_connection c __attribute__((aligned(64)));
    uint8_t *memory;            /* as many octets as its configuration asks for */
    uint16_t port;              /* its client's; 0: no connection */
    int begun, answered;        /* its request streams that began, and those that were answered */
    uint64_t heard;             /* when it heard something last: the quietest gives its place to a new one */
} early[EARLY];

/* early_sends: what a connection may send now, over fd, a datagram at a time; one that is refused is one that got lost. */
static void early_sends(int fd, struct early *e)
{
    static uint8_t out[65536];
    struct sockaddr_in to;
    memset(&to, 0, sizeof to);
    to.sin_family = AF_INET;
    to.sin_port = htons(e->port);
    to.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    httpasm_quic_burst burst;
    int64_t n;
    while ((n = httpasm_quic_send(&e->c, out, sizeof out, qp_now(), &burst)) > 0)
        for (uint64_t at = 0; at < (uint64_t)n; at += burst.size) {
            const uint64_t left = (uint64_t)n - at;
            (void)!sendto(fd, out + at, left < burst.size ? left : burst.size, 0, (const struct sockaddr *)&to, sizeof to);
        }
}

/* early_hears: a connection's events, of which count came: its control stream opened once the handshake is over (RFC 9114 6.2.1), every request that began answered, all content
 * taken; a connection that ended gives its place up. */
static void early_hears(struct early *e, const httpasm_quic_event *events, int64_t count)
{
    static const uint8_t control[] = { 0x00, 0x04, 0x00 };      /* the stream's type, and a SETTINGS frame of none */
    static const uint8_t answer[] = { 0x01, 0x03, 0x00, 0x00, 0xD9, 0x00, 0x02, 'o', 'k' };     /* HEADERS - :status 200, QPACK's static index 25 -, DATA */
    for (int64_t i = 0; i < count; i++) {
        const httpasm_quic_event *v = &events[i];
        if (v->kind == HTTPASM_QUIC_EVENT_CONNECTED) {
            const int64_t stream = httpasm_quic_stream_open(&e->c, 1);
            if (stream >= 0)
                (void)httpasm_quic_stream_write(&e->c, (uint64_t)stream, control, sizeof control, 0);
        } else if (v->kind == HTTPASM_QUIC_EVENT_STREAM) {
            (void)httpasm_quic_stream_consumed(&e->c, v->a, v->length);
            if ((v->a & 3) == 0 && (int)(v->a / 4) >= e->begun)
                e->begun = (int)(v->a / 4) + 1;
        } else if (v->kind == HTTPASM_QUIC_EVENT_CLOSED) {
            httpasm_quic_wipe(&e->c);
            e->port = 0;
            return;
        }
    }
    for (; e->answered < e->begun; e->answered++)
        (void)httpasm_quic_stream_write(&e->c, (uint64_t)e->answered * 4, answer, sizeof answer, 1);
}

/* early_takes: a datagram from a client's port: its connection's, or the first of a new one. local: the port it came to; events: room for what it tells, most of them. */
static void early_takes(uint16_t local, uint16_t from, uint8_t *in, size_t n, httpasm_quic_event *events, size_t most)
{
    httpasm_quic_path path;
    memset(&path, 0, sizeof path);
    path.local = loopback(local);
    path.remote = loopback(from);
    struct early *e = &early[0];
    for (int i = 0; i < EARLY && e->port != from; i++)
        if (early[i].port == from || early[i].port == 0 || (e->port != 0 && early[i].heard < e->heard))
            e = &early[i];
    if (e->port == from) {
        early_hears(e, events, httpasm_quic_receive(&e->c, in, n, &path, 0, qp_now(), events, most));
    } else if (n >= 1200 && (in[0] & 0xF0) == 0xC0) {           /* (version 1's Initial: anything else is an old connection's) */
        if (e->port != 0)
            httpasm_quic_wipe(&e->c);
        memset(&e->c, 0, sizeof e->c);
        e->port = httpasm_quic_accept(&e->c, qp_server_config(), e->memory, qp_server_config()->memory, in, n, &path, 0, qp_now()) == 0 ? from : 0;
        e->begun = e->answered = 0;
    }
    e->heard = qp_now();
}

/* early_runs: that origin, on a thread of its own, for as long as the process. at: its socket, bound. */
static void *early_runs(void *at)
{
    const int fd = *(const int *)at;
    static uint8_t in[65536];
    static httpasm_quic_event events[64];
    struct sockaddr_in a;
    socklen_t n = sizeof a;
    if (getsockname(fd, (struct sockaddr *)&a, &n) != 0)
        _exit(1);
    const uint16_t local = ntohs(a.sin_port);
    for (;;) {
        uint64_t due = UINT64_MAX;
        for (int i = 0; i < EARLY; i++)
            if (early[i].port != 0) {
                early_sends(fd, &early[i]);
                const uint64_t next = httpasm_quic_deadline(&early[i].c);
                due = next < due ? next : due;
            }
        const uint64_t now = qp_now(), left = due > now ? due - now : 0;
        struct pollfd p = { fd, POLLIN, 0 };
        if (poll(&p, 1, left > 1000000 ? 1000 : (int)((left + 999) / 1000)) > 0) {
            n = sizeof a;
            const ssize_t got = recvfrom(fd, in, sizeof in, 0, (struct sockaddr *)&a, &n);
            if (got > 0)
                early_takes(local, ntohs(a.sin_port), in, (size_t)got, events, sizeof events / sizeof events[0]);
        }
        for (int i = 0; i < EARLY; i++)
            if (early[i].port != 0 && httpasm_quic_deadline(&early[i].c) <= qp_now())
                early_hears(&early[i], events, httpasm_quic_expire(&early[i].c, qp_now(), events, sizeof events / sizeof events[0]));
    }
    return NULL;
}

/* early_begins: its socket and its thread. Returns its port, or 0. */
static uint16_t early_begins(void)
{
    static int fd;
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t n = sizeof a;
    pthread_t thread;
    for (int i = 0; i < EARLY; i++)
        if ((early[i].memory = malloc(qp_server_config()->memory)) == NULL)
            return 0;
    fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0 || bind(fd, (struct sockaddr *)&a, sizeof a) != 0 || getsockname(fd, (struct sockaddr *)&a, &n) != 0 || pthread_create(&thread, NULL, early_runs, &fd) != 0)
        return 0;
    return ntohs(a.sin_port);
}

/* elsewhere_runs: that process, whole: both servers and the origin that does not wait, their ports written to tell, and its end when leash has one. The servers take bodies of 64 KiB: a
 * larger one is refused at its head (413), while the client still sends it. */
static __attribute__((noreturn)) void elsewhere_runs(int tell, int leash)
{
    static const uint8_t both[] = "\x02h2\x08http/1.1";
    static httpasm_tls13_server_config tls;
    static uint8_t room[512];
    const uint8_t *chain[1] = { certificate };
    size_t lengths[1] = { sizeof certificate };
    if (qp_setup() != 0 || httpasm_private_key_load(&tls_key, key_der, sizeof key_der) != HTTPASM_KEY_ED25519)
        _exit(1);
    tls.key = &tls_key;
    tls.random = httpasm_tls_random;
    tls.time = httpasm_tls_time;
    tls.alpn = both;
    tls.alpn_length = sizeof both - 1;
    if (httpasm_tls13_server_config_init(&tls, chain, lengths, 1, room, sizeof room) != 0)
        _exit(1);
    uint16_t ports[3];
    ports[2] = early_begins();
    if (ports[2] == 0)
        _exit(1);
    for (int i = 0; i < 2; i++) {
        httpasm_server_options o;
        memset(&o, 0, sizeof o);
        o.handler = elsewhere_handler;
        o.workers = 1;
        o.address4 = htonl(INADDR_LOOPBACK);
        o.max_body = 64 << 10;
        o.limits.max_head = 1 << 20;
        o.quic = i == 0 ? qp_server_config() : NULL;
        o.tls = i == 0 ? NULL : &tls;
        int error = 0;
        httpasm_server *s = httpasm_server_create(&o, &error);
        if (s == NULL || httpasm_server_start(s) != 0)
            _exit(1);
        ports[i] = httpasm_server_port(s);
    }
    char none;
    if (write(tell, ports, sizeof ports) != (ssize_t)sizeof ports)
        _exit(1);
    while (read(leash, &none, 1) < 0 && errno == EINTR)
        ;
    _exit(0);
}

/* elsewhere_begins: that process started, before this one has a thread; it ends when this one and every child of its do, whose end of the pipe it reads. Nothing works without it:
 * its failure is this program's end. */
static void elsewhere_begins(void)
{
    int tell[2], leash[2];
    uint16_t ports[3];
    if (pipe(tell) != 0 || pipe(leash) != 0)
        exit(1);
    pid_t child = fork();
    if (child == 0) {
        close(tell[0]);
        close(leash[1]);
        elsewhere_runs(tell[1], leash[0]);
    }
    close(tell[1]);
    close(leash[0]);
    if (child < 0 || read(tell[0], ports, sizeof ports) != (ssize_t)sizeof ports) {
        printf("leftovers: the origin could not start\n");
        exit(1);
    }
    close(tell[0]);
    elsewhere.clear = ports[0];
    elsewhere.tls = ports[1];
    elsewhere.early = ports[2];
}

/* What the ways need: TLS for HTTP/2, QUIC, and the name every handshake asks for. */
static const uint8_t http2[] = "\x02h2";
static httpasm_tls13_client_config tls_client_http2;
static httpasm_quic_config quic_client;
static httpasm_tls13_client_options tls_names;

/* own_ready: these made, once. Returns 0, or -1. */
static int own_ready(void)
{
    static int ready;
    if (ready)
        return 0;
    static uint8_t room[8];
    tls_names.server_name = "fuzz";
    tls_names.server_name_length = 4;
    tls_client_http2.random = httpasm_tls_random;
    tls_client_http2.time = httpasm_tls_time;
    tls_client_http2.alpn = http2;
    tls_client_http2.alpn_length = sizeof http2 - 1;
    ready = httpasm_tls13_client_config_init(&tls_client_http2, NULL, NULL, 0, room, sizeof room) == 0 && qp_setup() == 0
            && httpasm_quic_config_h3_client(&quic_client, &qp_tls_client_h3) == 0;
    return ready ? 0 : -1;
}

/* toward: an upstream of one member, the origin at port, one of the ways; or NULL, which fails the case. */
static httpasm_upstream *toward(int way, uint16_t port)
{
    static const uint32_t kinds[WAYS] = { HTTPASM_UPSTREAM_MEMBER_PLAIN, HTTPASM_UPSTREAM_MEMBER_TLS, HTTPASM_UPSTREAM_MEMBER_H2C,
                                          HTTPASM_UPSTREAM_MEMBER_TLS | HTTPASM_UPSTREAM_MEMBER_H2C, HTTPASM_UPSTREAM_MEMBER_H3 };
    httpasm_upstream_member member;
    memset(&member, 0, sizeof member);
    member.address = loopback(port);
    member.flags = kinds[way];
    httpasm_upstream_options uo;
    memset(&uo, 0, sizeof uo);
    uo.members = &member;
    uo.member_count = 1;
    uo.flags = HTTPASM_UPSTREAM_FAIL_FAST;
    uo.tls = way == HTTP1_TLS ? &tls_client : way == HTTP2_TLS ? &tls_client_http2 : NULL;
    uo.quic = way == HTTP3 ? &quic_client : NULL;
    uo.tls_options = way == HTTP1 || way == HTTP2 ? NULL : &tls_names;
    int error = 0;
    httpasm_upstream *upstream = own_ready() == 0 ? httpasm_upstream_create(&uo, &error) : NULL;
    if (upstream == NULL)
        fail("the upstream was not made", error);
    return upstream;
}

/* own_begins: a case of a request's own Authorization begins: its name, what and the way; its secret in both forms. Returns the field's value, the caller's: hidden() takes it back. */
static uint8_t *own_begins(const char *what, int way)
{
    static char name[96];
    snprintf(name, sizeof name, "%s, %s", what, way_names[way]);
    begin(name);
    uint8_t *value = revealed("Bearer ");
    code(value);
    return value;
}

/* What else the requests are made of: a field's octets, one letter over and over (bearing writes them), and content, all zero. */
static uint8_t wide[8 << 20];
static uint8_t content[1 << 20];

/* bearing: a request for target with value for its Authorization and, unless octets is 0, a field of so many octets behind it; fields: room for both. A POST when posts is set. */
static httpasm_request bearing(const char *target, const uint8_t *value, uint32_t octets, int posts, httpasm_field fields[2])
{
    if (wide[0] == 0)
        memset(wide, 'w', sizeof wide);
    fields[0] = (httpasm_field){ (const uint8_t *)"Authorization", value, 13, BEARER + SECRET, 0, 0, 0 };
    fields[1] = (httpasm_field){ (const uint8_t *)"X-Wide", wide, 6, octets, 0, 0, 0 };
    httpasm_request r = get(target, fields, octets != 0 ? 2 : 1);
    if (posts) {
        r.method = (const uint8_t *)"POST";
        r.method_length = 4;
    }
    return r;
}

/* How a request is posted: with a copy of its body, its body lent, or its answer streamed too. */
enum { COPIED, LENT, STREAMED, STREAMED_LENT };

/* bear: such a request through upstream, with length octets of content, waited for. Returns its status, or its error. */
static int bear(httpasm_upstream *upstream, const char *target, const uint8_t *value, uint32_t octets, size_t length, int how)
{
    struct outcome o = OUTCOME;
    httpasm_field fields[2];
    httpasm_request r = bearing(target, value, octets, length != 0, fields);
    const uint8_t *c = length != 0 ? content : NULL;
    int posted = how == COPIED ? httpasm_upstream_post(client, upstream, &r, c, length, done, &o)
                 : how == LENT ? httpasm_upstream_post_borrowed(client, upstream, &r, c, length, done, &o)
                 : httpasm_upstream_post_streamed(client, upstream, &r, c, length, how == STREAMED_LENT ? HTTPASM_UPSTREAM_STREAM_LENT : 0, head, body, &o);
    return posted != 0 ? posted : ended(&o);
}

/* own: requests with an Authorization of their own, one of the ways: whatever becomes of one, nothing of it is left once it ended - the caller's copy alone is there -,
 * though the connection it went over lives on. */
static void own(int way)
{
    uint8_t *value = own_begins("a request's own Authorization", way);
    httpasm_upstream *upstream = toward(way, way == HTTP1_TLS || way == HTTP2_TLS ? elsewhere.tls : elsewhere.clear);
    static const struct {
        const char *what, *target;
        uint32_t octets;                /* of a second field: 6,000 outgrow a head's first room, 100,000 a frame of HTTP/2 */
        size_t length;                  /* of its content */
        int how, status;                /* (0: any end - over HTTP/1.1 a connection that closes under a body may be heard before the answer) */
    } asks[] = {
        { "a request answered", "/", 0, 0, COPIED, 200 },
        { "one with a wide field", "/", 6000, 0, COPIED, 200 },
        { "one with a wider field", "/", 100000, 0, COPIED, 200 },
        { "one with a body", "/", 0, 50000, COPIED, 200 },
        { "one with a lent body", "/", 0, 50000, LENT, 200 },
        { "one whose answer is streamed", "/large", 0, 0, STREAMED, 200 },
        { "one with a body whose answer is streamed", "/large", 0, 50000, STREAMED, 200 },
        { "one with a lent body whose answer is streamed", "/large", 0, 50000, STREAMED_LENT, 200 },
        { "one refused before its body was whole", "/", 0, sizeof content, COPIED, 0 },
        { "one with a lent body, refused before that was whole", "/", 0, sizeof content, LENT, 0 },
        { "one refused before its body was whole, streamed", "/", 0, sizeof content, STREAMED, 0 },
        { "one sent again", NULL, 0, 0, COPIED, 200 },      /* (NULL: a target nobody asked for before) */
        { "one with a body sent again", NULL, 0, 50000, COPIED, 200 },
    };
    for (size_t i = 0; upstream != NULL && i < sizeof asks / sizeof asks[0]; i++) {
        static int news;
        char again[40];
        snprintf(again, sizeof again, "/again/%d/%d", (int)getpid(), news++);
        int status = bear(upstream, asks[i].target != NULL ? asks[i].target : again, value, asks[i].octets, asks[i].length, asks[i].how);
        if (asks[i].status != 0 && status != asks[i].status)
            fail(asks[i].what, status);
        expect(asks[i].what, 1);
    }
    /* Answered while most of it is on its way: a copied body outlives its request then, in the block that the request's head is the beginning of. */
    httpasm_upstream *hasty = way == HTTP3 ? toward(way, elsewhere.early) : NULL;
    for (int how = COPIED; hasty != NULL && how <= STREAMED_LENT; how++) {
        const int status = bear(hasty, "/", value, 0, 200000, how);
        if (status != 200)
            fail("one that need not be whole was not answered", status);
        expect("one answered before its body was whole", 1);
    }
    httpasm_upstream_destroy(hasty);                /* (NULL: nothing) */
    httpasm_field fields[3];
    httpasm_request r = bearing("/", value, 0, 1, fields);
    /* In pieces: small ones, which HTTP/3 copies. */
    static httpasm_upstream_piece pieces[2];
    memset(pieces, 0, sizeof pieces);
    for (int i = 0; i < 2; i++) {
        pieces[i].octets = content;
        pieces[i].length = 1000;
    }
    pieces[1].flags = HTTPASM_UPSTREAM_PIECE_LAST;
    struct outcome uploaded = OUTCOME;
    httpasm_upstream_stream *upload = NULL;
    if (upstream == NULL || httpasm_upstream_post_upload(client, upstream, &r, HTTPASM_UPSTREAM_LENGTH_UNKNOWN, 0, head, body, sent, &uploaded, &upload) != 0
        || httpasm_upstream_send(client, upload, &pieces[0]) != 0 || httpasm_upstream_send(client, upload, &pieces[1]) != 0 || ended(&uploaded) != 200)
        fail("the upload was not answered", uploaded.error);
    expect("an upload answered", 1);
    /* Many at once: over HTTP/2 one output holds them all, and outgrows its room again and again. */
    static struct outcome many[40];
    const int posts = sizeof many / sizeof many[0];
    r = bearing("/", value, 20000, 0, fields);
    for (int i = 0; i < posts; i++) {
        many[i] = (struct outcome)OUTCOME;
        int posted = upstream != NULL ? httpasm_upstream_post(client, upstream, &r, NULL, 0, done, &many[i]) : -1;
        if (posted != 0)
            over(&many[i], 0, posted);
    }
    for (int i = 0; i < posts; i++)
        if (ended(&many[i]) != 200)
            fail("one of many was not answered", many[i].error);
    expect("many at once answered", 1);
    /* Refused by the writer once the head was begun, and short of memory at each of its allocations: a head's rooms, one after the other, and the record. */
    fields[2] = (httpasm_field){ (const uint8_t *)"X-Wrong", content, 7, 4, 0, 0, 0 };
    r = bearing("/", value, 6000, 0, fields);
    r.field_count = 3;
    struct outcome never = OUTCOME;
    if (upstream != NULL && httpasm_upstream_post(client, upstream, &r, NULL, 0, done, &never) >= 0)
        fail("a field that no request may have was taken", 0);
    expect("one refused by the writer", 1);
    r.field_count = 2;
    for (int k = 1, posted = -ENOMEM; upstream != NULL && posted != 0; k++) {
        struct outcome short_of = OUTCOME;
        fail_in = k;
        posted = httpasm_upstream_post(client, upstream, &r, content, 3000, done, &short_of);
        fail_in = 0;
        if (posted == 0 ? ended(&short_of) != 200 || k < 4 : posted != -ENOMEM)
            fail("a request short of memory ended otherwise", k);
        expect("a request short of memory", 1);
    }
    /* Cancelled while its answer is awaited, its body sent or a part of it. */
    for (int with = 0; upstream != NULL && with < 2; with++) {
        struct outcome slow = OUTCOME;
        r = bearing("/slow", value, 0, with, fields);
        if (httpasm_upstream_post(client, upstream, &r, content, with ? 50000 : 0, done, &slow) != 0) {
            fail("the slow request was not posted", 0);
            continue;
        }
        usleep(50000);
        httpasm_upstream_cancel(client, &slow);
        if (ended(&slow) != -ECANCELED)
            fail("the slow request was not cancelled", slow.error);
        expect("a request cancelled", 1);
    }
    /* And one that waits for its answer as the worker ends. */
    static struct outcome last;
    last = (struct outcome)OUTCOME;
    r = bearing("/slow", value, 0, 0, fields);
    if (alone && upstream != NULL && httpasm_upstream_post(client, upstream, &r, NULL, 0, done, &last) != 0)
        fail("the last request was not posted", 0);
    usleep(50000);
    hidden(value, "Bearer ");
    finish(upstream);
}

/* unread: a socket on 127.0.0.1 that takes connections, or datagrams, and never reads one. Its connections' windows are 64 KiB and stay so: without a size of its own
 * the kernel would widen them as soon as somebody reads. Returns it, its port in *port. */
static int unread(int kind, uint16_t *port)
{
    const int window = 64 << 10;
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t n = sizeof a;
    int fd = socket(AF_INET, kind | SOCK_CLOEXEC, 0);
    if (fd < 0 || setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &window, sizeof window) != 0 || bind(fd, (struct sockaddr *)&a, sizeof a) != 0
        || (kind == SOCK_STREAM && listen(fd, 128) != 0)
        || getsockname(fd, (struct sockaddr *)&a, &n) != 0)
        abort();
    *port = ntohs(a.sin_port);
    return fd;
}

/* own_unread: a hundred requests, 6 MB of heads, to a server that never reads: over HTTP/2 in the clear their connection's output holds what the socket did not take;
 * over TLS and QUIC the handshake is waited for, and over HTTP/1.1 their answers. Half are cancelled, the others end with their worker (alone; all are cancelled else). */
static void own_unread(int way)
{
    uint8_t *value = own_begins("requests nobody reads", way);
    uint16_t port = 0;
    int fd = unread(way == HTTP3 ? SOCK_DGRAM : SOCK_STREAM, &port);
    httpasm_upstream *upstream = toward(way, port);
    static struct outcome many[100];
    const int posts = sizeof many / sizeof many[0];
    httpasm_field fields[2];
    httpasm_request r = bearing("/", value, 60000, 0, fields);
    for (int i = 0; i < posts; i++) {
        many[i] = (struct outcome)OUTCOME;
        int posted = upstream != NULL ? httpasm_upstream_post(client, upstream, &r, NULL, 0, done, &many[i]) : -1;
        if (posted != 0)
            fail("a request was not posted", posted);
    }
    hidden(value, "Bearer ");
    usleep(100000);
    for (int i = 0; upstream != NULL && i < posts; i += alone ? 2 : 1) {
        httpasm_upstream_cancel(client, &many[i]);
        if (ended(&many[i]) != -ECANCELED)
            fail("a request was not cancelled", many[i].error);
    }
    finish(upstream);
    close(fd);
}

/* taken: what a connection has to read, up to most octets, dropped; it ends early when nothing came for 200 ms. Returns how many they were. */
static size_t taken(int fd, size_t most)
{
    static uint8_t room[256 << 10];
    size_t got = 0;
    struct pollfd p = { fd, POLLIN, 0 };
    while (got < most && poll(&p, 1, 200) > 0) {
        const ssize_t n = read(fd, room, most - got < sizeof room ? most - got : sizeof room);
        if (n <= 0)
            break;
        got += (size_t)n;
    }
    wipe(room, sizeof room);                    /* (the secret comes by here) */
    return got;
}

/* narrow: the client's end of a connection that fd is the server's end of holds 128 KiB at most that the server did not read: the kernel would let it hold megabytes more as it goes. */
static void narrow(int fd)
{
    const int window = 64 << 10;
    struct sockaddr_in far, near;
    socklen_t n = sizeof far;
    if (getpeername(fd, (struct sockaddr *)&far, &n) != 0)
        abort();
    for (int other = 3; other < 1024; other++) {
        n = sizeof near;
        if (getsockname(other, (struct sockaddr *)&near, &n) == 0 && near.sin_family == AF_INET && near.sin_port == far.sin_port
            && setsockopt(other, SOL_SOCKET, SO_SNDBUF, &window, sizeof window) == 0)
            return;
    }
    abort();
}

/* own_moved: an HTTP/2 output of which a part left while the rest waits moves to its room's beginning when more must fit. What it moved away from is behind its end then, where
 * nothing may ever be written again. A hundred requests, 6 MB, while the server reads nothing (its SETTINGS name no limit: until they come a connection carries a hundred requests and no
 * more); it reads 2 of them; fifty more, for which the room behind the first hundred is too small; then the
 * server reads the rest. The requests are cancelled, their connection lives on, its output empty: nothing of them may be there. way: every case has one argument. */
static void own_moved(int way)
{
    uint8_t *value = own_begins("an output that moved", way);
    uint16_t port = 0;
    int listener = unread(SOCK_STREAM, &port), fd = -1;
    httpasm_upstream *upstream = toward(way, port);
    static struct outcome many[150];
    const int posts = sizeof many / sizeof many[0];
    httpasm_field fields[2];
    httpasm_request r = bearing("/", value, 60000, 0, fields);
    size_t room = 0, all = 0;
    for (int i = 0; i < posts; i++) {
        if (i == 1) {
            static const uint8_t settings[] = { 0, 0, 0, 0x04, 0, 0, 0, 0, 0 };
            fd = accept(listener, NULL, NULL);
            narrow(fd);
            if (write(fd, settings, sizeof settings) != (ssize_t)sizeof settings)
                fail("the server's SETTINGS did not go", errno);
        } else if (i == 100) {
            usleep(100000);                     /* (the worker has them all) */
            room = atomic_load(&grown);
            all = taken(fd, 2 << 20);
            usleep(100000);                     /* (and what it could send in their place left) */
        }
        many[i] = (struct outcome)OUTCOME;
        int posted = upstream != NULL ? httpasm_upstream_post(client, upstream, &r, NULL, 0, done, &many[i]) : -1;
        if (posted != 0)
            fail("a request was not posted", posted);
    }
    hidden(value, "Bearer ");
    all += taken(fd, (size_t)-1);
    /* It never was empty until now, so all of it went by its room, and there is more of it than the room holds: it moved. Had it grown instead, nobody would have been behind its end. */
    if (atomic_load(&grown) != room || all <= room)
        fail("the output did not move", (long)room);
    for (int i = 0; upstream != NULL && i < posts; i++) {
        httpasm_upstream_cancel(client, &many[i]);
        if (ended(&many[i]) != -ECANCELED)
            fail("a request was not cancelled", many[i].error);
    }
    taken(fd, (size_t)-1);
    expect("everything cancelled, the connection open", 0);
    finish(upstream);
    close(fd);
    close(listener);
}

/* own_blocking: the same through the client that waits (httpasm_client_send), which lives on between its requests as an upstream's connection does. Over HTTP/3 a request's octets stay
 * until the server acknowledged them, which only the client's next call may hear: they are looked for once it closed. */
static void own_blocking(int way)
{
    uint8_t *value = own_begins("the blocking client's", way);
    httpasm_address address = loopback(way == HTTP1_TLS ? elsewhere.tls : elsewhere.clear);
    int error = own_ready();
    httpasm_client *c = way == HTTP1 ? httpasm_client_connect(&address, 5000, &error)
                        : way == HTTP1_TLS ? httpasm_client_connect_tls(&address, 5000, &tls_client, &tls_names, &error)
                        : httpasm_client_connect_quic(&address, 5000, &qp_tls_client_h3, "fuzz", NULL, 0, &error);
    if (c == NULL)
        fail("the client did not connect", error);
    static const struct {
        const char *what, *target;
        uint32_t octets;                /* of a second field */
        size_t length;                  /* of its content */
        int limit;                      /* the milliseconds it may take, or 0 */
        int result;                     /* 0: answered 200 */
    } asks[] = {
        { "a request", "/", 0, 0, 0, 0 },
        { "one with a wide field", "/", 6000, 0, 0, 0 },
        { "one with a wider field", "/", 100000, 0, 0, 0 },
        { "one with a body", "/", 0, 50000, 0, 0 },
        { "one nobody answered", "/slow", 0, 0, 300, -ETIMEDOUT },
    };
    httpasm_field fields[3];
    httpasm_client_response answer;
    fields[2] = (httpasm_field){ (const uint8_t *)"X-Wrong", content, 7, 4, 0, 0, 0 };
    for (size_t i = 0; c != NULL && i < sizeof asks / sizeof asks[0]; i++) {
        httpasm_request r = bearing(asks[i].target, value, 6000, 0, fields);
        r.field_count = 3;
        if (httpasm_client_send(c, &r, NULL, 0, &answer) >= 0)
            fail("a field that no request may have was taken", 0);
        if (way != HTTP3)
            expect("one refused by the writer", 1);
        r = bearing(asks[i].target, value, asks[i].octets, asks[i].length != 0, fields);
        httpasm_client_limit(c, 0, (uint32_t)asks[i].limit);
        int result = httpasm_client_send(c, &r, asks[i].length != 0 ? content : NULL, asks[i].length, &answer);
        if (result != asks[i].result || (result == 0 && answer.head.status != 200))
            fail(asks[i].what, result);
        if (way != HTTP3)
            expect(asks[i].what, 1);
    }
    httpasm_client_close(c);
    expect("the client closed", 1);
    /* Closed with a request on its way: over HTTP/1.1 a head larger than any socket takes, to a server that never reads; over HTTP/3 a body refused at its head,
     * and one that was answered before most of it left: nobody acknowledged its octets when the client goes. */
    if (way == HTTP1) {
        int fd = unread(SOCK_STREAM, &address.port);
        httpasm_request r = bearing("/", value, sizeof wide, 0, fields);
        c = httpasm_client_connect(&address, 5000, &error);
        if (c != NULL)
            httpasm_client_limit(c, 0, 300);
        if (c == NULL || httpasm_client_send(c, &r, NULL, 0, &answer) != -ETIMEDOUT)
            fail("a head nobody reads was sent", error);
        expect("a head nobody reads, its client still there", 1);
        httpasm_client_close(c);
        close(fd);
    } else if (way == HTTP3) {
        httpasm_request r = bearing("/", value, 0, 1, fields);
        c = httpasm_client_connect_quic(&address, 5000, &qp_tls_client_h3, "fuzz", NULL, 0, &error);
        if (c == NULL || httpasm_client_send(c, &r, content, sizeof content, &answer) != 0 || answer.head.status != 413)
            fail("a body too large was not refused", error);
        httpasm_client_close(c);
        expect("the client closed after a refusal", 1);
        address.port = elsewhere.early;
        c = httpasm_client_connect_quic(&address, 5000, &qp_tls_client_h3, "fuzz", NULL, 0, &error);
        if (c == NULL || (error = httpasm_client_send(c, &r, content, sizeof content, &answer)) != 0 || answer.head.status != 200)
            fail("a body that need not be whole was not answered", error);
        httpasm_client_close(c);
    }
    expect("the client closed under a request", 1);
    hidden(value, "Bearer ");
    finish(NULL);
}

/* The cases, each with its argument. */
static const struct {
    void (*run)(int);
    int with;
} cases[] = {
    { options_connect, 0 }, { options_connect, 1 }, { asked_connect, 0 }, { unheard, 0 }, { socks, 5 }, { socks, 4 }, { forward, 0 }, { forward, 1 },
    { ended_worker, 0 }, { gateway, 0 }, { refused_create, 0 },
    { own, HTTP1 }, { own, HTTP1_TLS }, { own, HTTP2 }, { own, HTTP2_TLS }, { own, HTTP3 },
    { own_unread, HTTP1 }, { own_unread, HTTP1_TLS }, { own_unread, HTTP2 }, { own_unread, HTTP2_TLS }, { own_unread, HTTP3 },
    { own_blocking, HTTP1 }, { own_blocking, HTTP1_TLS }, { own_blocking, HTTP3 }, { own_moved, HTTP2 },
};
#define CASES ((int)(sizeof cases / sizeof cases[0]))

/* world: the control and then the cases from first to last, with an origin of their own, in this process. Returns how many failed. */
static int world(int first, int last)
{
    if (tls_ready() != 0) {
        printf("leftovers: the TLS configurations were refused\n");
        return 1;
    }
    origin = serve(handler, 0);
    origin_port = httpasm_server_port(origin);
    control();
    for (int i = first; i <= last; i++)
        cases[i].run(cases[i].with);
    httpasm_server_stop(origin);
    httpasm_server_destroy(origin);
    return failures;
}

/* apart: every case in a process of its own, one a CPU of ours at once. Returns how many failed. */
static int apart(void)
{
    cpu_set_t cpus;
    const int most = sched_getaffinity(0, sizeof cpus, &cpus) == 0 ? CPU_COUNT(&cpus) : 1;
    pid_t children[CASES];
    int begun = 0, running = 0, bad = 0;
    while (begun < CASES || running > 0) {
        if (begun < CASES && running < most) {
            pid_t child = fork();               /* (no thread runs yet: the child is this program at its beginning) */
            if (child == 0) {
                alone = 1;
                exit(world(begun, begun) == 0 ? 0 : 1);
            }
            if (child < 0) {
                printf("leftovers: FAILED: no process for case %d\n", begun);
                bad++;
            } else {
                running++;
            }
            children[begun++] = child;
            continue;
        }
        int status = -1, i = 0;
        pid_t child = wait(&status);
        while (i < begun && children[i] != child)
            i++;
        if (i == begun) {                       /* (the origin, which ends after this process) */
            printf("leftovers: FAILED: the origin ended\n");
            return bad + 1;
        }
        running--;
        if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
            printf("leftovers: FAILED: case %d alone (%s %d)\n", i, WIFSIGNALED(status) ? "signal" : "status",
                   WIFSIGNALED(status) ? WTERMSIG(status) : WEXITSTATUS(status));
            bad++;
        }
    }
    return bad;
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IOLBF, 0);
    io_flags = argc > 1 && strcmp(argv[1], "uring") == 0 ? HTTPASM_SERVER_URING : 0;
    /* Every block comes from the one heap, and the system gets none of it back. The C library gives a large block a mapping of its own at first, and free() unmaps it: whatever was
     * in it nobody would ever see here, while in a program that has freed one before the next such block is the heap's, and stays (mallopt(3), M_MMAP_THRESHOLD). */
    mallopt(M_MMAP_MAX, 0);
    mallopt(M_TRIM_THRESHOLD, 1 << 30);
    mallopt(M_ARENA_MAX, 1);
    elsewhere_begins();
    const int one = argc > 2 ? atoi(argv[2]) : -1;
    if (one >= CASES)
        return 1;
    if (one >= 0) {
        alone = 1;
        return world(one, one) == 0 ? 0 : 1;
    }
    int bad = apart();
    bad += world(0, CASES - 1);
    printf("leftovers: %s\n", bad == 0 ? "no secret was left behind" : "FAILED");
    return bad == 0 ? 0 : 1;
}
