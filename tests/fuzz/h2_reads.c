/*
 * h2_reads.c - (M5's client, C4h) fuzzes what the readers of the upstream client get over HTTP/2 (uh2.asm: streamed answers, octets held for
 * their reader, reads answered as a turn ends, credit and windows that grow) against a server in this process that keeps to the client's
 * windows. h2_client.c's server says any octets at all to one request that takes its answer whole; this one says frames that are, for the most
 * part, as they should be, to as many as four requests at once - each taken whole, pushed, pulled, or pulled in reads that ask to be filled -,
 * and where it has no credit it waits for some, as every real server does. What such a client can get wrong is not a frame but an order: a
 * reader forgotten, octets out of place, two ends that wait for each other. A server that waits for credit while the client waits for octets
 * waits for ever, whatever window either thinks it gave.
 *
 * How far the server is, the client asks the kernel (getsockopt's TCP_INFO), and loopback is always near. So the engine's threads run under a
 * seccomp filter whose supervisor, a thread here, answers that one question as the input says (tests/HttpAsm.Tests/KernelRoundTrip.cs does the
 * same for the tests).
 *
 * The input. Its first octet:
 *   bits 0-1  the requests of a round, 1 to 4, posted at once;
 *   bits 2-3  the round trip the kernel tells (ROUND_TRIPS): 50 or 999 us, a server next door; 1 or 20 ms, one far away;
 *   bit 4     a second round on the same connection once the first is over: its streams begin with what the first's windows came to;
 *   bit 5     each frame leaves by itself, else they gather until something waits for the client (operation 8, credit, a round's end).
 * Then an octet for each request, both rounds':
 *   bits 0-1  how its answer is taken: whole, pushed, pulled, pulled and each read to be filled;
 *   bits 2-4  the room of its reads (ROOMS);
 *   bit 5     a reader that pauses: every third read is lent by the harness's thread, not from the callback, and a pushed one asks for the
 *             same pause;
 *   bit 6     given up: a whole one cancelled as soon as it is posted, any other drained - with bit 5 cancelled, once it had some octets.
 * The rest is the script of the client's first connection, operations of one octet and what they take: bits 0-3 which, bits 4-5 the request of
 * the round it is about, bits 6-7 its variant v:
 *   0  the answer's head (v 1: a 103 before it, 2: with a field, 3: in a HEADERS and a CONTINUATION);
 *   1  DATA of as many octets as the next octet says; 2 of 256 to 16,384; 3 of 1 to 16 whole frames;
 *   4  DATA with padding: the next two octets, the data's length and the padding's;
 *   5  the answer's last DATA, as long as the next octet says; 6 its end by a trailer section;
 *   7  RST_STREAM (v: NO_ERROR, CANCEL, INTERNAL_ERROR, REFUSED_STREAM, whose request may go again);
 *   8  what gathered leaves; v 1: and 300 us pass; 2: and the request's reader has all of it before the script goes on; 3: every reader of the
 *      round's (settle);
 *   9  a PING; 10 SETTINGS (v: none, INITIAL_WINDOW_SIZE 1, HEADER_TABLE_SIZE 0, MAX_CONCURRENT_STREAMS 1); 11 a WINDOW_UPDATE of 1;
 *   12 what no server may send (v: DATA past the stream's window, DATA of a stream nobody opened, a WINDOW_UPDATE of 0, an RST_STREAM of
 *      stream 0): the connection's requests may fail from then on;
 *   13 GOAWAY (v: any stream still served, the newest one, those up to the request's, none);
 *   14 the round's end; 15 the connection's.
 * A body has BODY_MOST octets at most and an input TOTAL_MOST: DATA past either has no octets. At the round's end every answer still open is given
 * a head and an end, and so is every request on a later connection.
 *
 * For every input it requires:
 *   - every request ends once, within WAIT_MS of the last thing that happened; no callback after that;
 *   - every octet delivered is the one the server sent at that place of that request's body; a plain read is answered with one octet at least,
 *     a fill read with its whole room, or with the body's end;
 *   - a request ends well with exactly what the server sent it, its trailers too, and ends badly only where the script did it something, or it was given up; a reader
 *     hears of a reset behind the octets that came before it (in reads that ask to be filled, behind those that were), and hears the reset's code;
 *   - a server that waits for credit gets some within WAIT_MS, or hears that its stream or connection is over;
 *   - what a server sent comes to a reader that wants octets without anything more being sent (operation 8);
 *   - no window past what the client says it holds: a stream's 64 KiB next door (1 MiB of an answer held whole) and 16 MiB far away, and its
 *     read's room, all of it counted from what the reader took;
 *   - the client closes every connection once the server closed its half, or the whole of it (operation 15), and the next input begins when it
 *     has none: a request that went over one of the last input's would hear of that one's end.
 *
 * Nondeterministic as h3_client.c is (threads, loopback timing): the corpus steers, the invariants judge.
 */
#include "streamed.h"

#include <arpa/inet.h>
#include <errno.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <nghttp2/nghttp2.h>
#include <poll.h>
#include <pthread.h>
#include <semaphore.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

enum {
    ROUND_MAX = 4,                  /* a round's requests */
    CALLS_MAX = 2 * ROUND_MAX,
    OPERATIONS_MAX = 400,           /* a script's operations: what follows them is not read */
    FRAME = 16384,                  /* a frame's payload at most: our SETTINGS leave HTTP/2's default */
    ROOM_MOST = 262144,             /* the largest of ROOMS */
    BODY_MOST = 8 << 20,            /* a body's octets: a window grows to 16 MiB while 3.75 of them are read, and would grow on with 4 more */
    READS_MOST = 2000,              /* and no more of them than this many of its reads take: 64 octets at a time are slow */
    TOTAL_MOST = 24 << 20,          /* an input's: past the connection's window (16 MiB), which has to grow back too */
    WAIT_MS = 4000,                 /* whatever has to come comes within this */
    NEAR_WINDOW = 65536,            /* a stream's window next door, */
    WHOLE_WINDOW = 1 << 20,         /* where its answer is held whole, so that nobody has to come for it, */
    FAR_WINDOW = 16 << 20,          /* and what one comes to far away at most */
    FAR_US = 1000,                  /* the round trip from which a server is far (uh2.asm's UH2_FAR_US) */
    CONNECTIONS_MAX = 8,            /* an input's: a client that dials more is not heard */
    STREAMS_MAX = OPERATIONS_MAX + 2 * CALLS_MAX,   /* a connection's: each refused one may come again */
    PATTERN = 65521,                /* the bodies' octets repeat after this many (a prime: at no window's or frame's edge) */
    OUT_ROOM = 256 * 1024,          /* what gathers of a connection's before it leaves by itself */
};

/* The rooms a request's reads may have (bits 2-4 of its octet): below a frame, a frame, across frames and past the near window. */
static const uint32_t ROOMS[8] = { 64, 777, 4096, 16384, 20000, 65536, 100000, ROOM_MOST };

/* The round trips the kernel may tell, in microseconds (bits 2-3 of the input's first octet): both sides of FAR_US's edge among them. */
static const uint32_t ROUND_TRIPS[4] = { 50, FAR_US - 1, FAR_US, 20000 };

/* How an answer is taken (bits 0-1 of its request's octet). */
enum { WHOLE = 0, PUSHED = 1, PULLED = 2, FILLED = 3 };

/* What the harness's thread owes a request, as a callback left it. */
enum { NOTHING = 0, A_READ, A_RESUME, GIVING_UP };

/* A request: as asked, and what its callbacks said of it. Written by the client's worker and the harness's thread, read by the server's too, all
 * under calls_lock. */
struct call {
    uint8_t *buffer;                /* its reads' room, ROOM_MOST octets that end against an inaccessible page (made once) */
    char path[4];                   /* "/r0" to "/r7" */
    httpasm_request request;
    int kind, pauses, gives_up;     /* its octet's bits */
    size_t room;
    int heads, finals;              /* callbacks: one of each at most, the final one ending it */
    int error;                      /* the final one's: 0, or why */
    int dropped;                    /* given up: its end may be any, its octets fewer than the server sent */
    unsigned deliveries;            /* calls that brought octets */
    size_t received;
    uint32_t trailers;              /* that came with its end */
    int owes;                       /* A_READ, A_RESUME, GIVING_UP */
    httpasm_upstream_stream *stream;    /* the answer's body on its way; NULL past the final call */
};
static struct call calls[CALLS_MAX];
static pthread_mutex_t calls_lock = PTHREAD_MUTEX_INITIALIZER;
static sem_t wake;                                          /* posted for whatever the harness's thread has to see to, and at each end */

/* The input in flight: what the server's thread reads of it. */
static unsigned round_requests, round_count;
static int each_alone;                                      /* bit 5 of the first octet */
static const uint8_t *script;
static size_t script_length;
static volatile uint32_t told_us;                           /* the round trip the kernel tells */
static volatile int input_over;                             /* every request ended: the server need not wait on */

/* The engine, once for the whole run. */
static httpasm_server *engine;
static httpasm_upstream *upstream;

/* The bodies' octets: request j's octet at place p is pattern[(p + j * 7919) % PATTERN]; the array goes on past PATTERN, so that ROOM_MOST octets
 * from any place lie in a row. */
static uint8_t pattern[PATTERN + ROOM_MOST];

/* body_at: request j's body from place p on, ROOM_MOST octets of it. */
static const uint8_t *body_at(unsigned j, size_t p)
{
    return pattern + (p + j * 7919u) % PATTERN;
}

/* now_ms: the monotonic clock in milliseconds. */
static uint64_t now_ms(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000 + (uint64_t)t.tv_nsec / 1000000;
}

/* ---- The callbacks, on the client's worker. */

/* take: n octets of c's body, which must be the next ones. Under calls_lock. */
static void take(struct call *c, const uint8_t *octets, size_t n)
{
    unsigned j = (unsigned)(c - calls);
    for (size_t at = 0; at < n;) {
        size_t part = n - at < ROOM_MOST ? n - at : ROOM_MOST;
        FUZZ_CHECK(memcmp(octets + at, body_at(j, c->received), part) == 0, "request %s: %zu octets that are not its body's at %zu", c->path, part,
                   c->received);
        c->received += part;
        at += part;
    }
}

/* take_ours: c's trailers, which are the one that the server's sections have. Under calls_lock. */
static void take_ours(struct call *c, const httpasm_field *fields, uint32_t count)
{
    FUZZ_CHECK(count == 0 || (count == 1 && fields->name_length == 3 && memcmp(fields->name, "x-t", 3) == 0 && fields->value_length == 1 && fields->value[0] == '1'),
               "request %s: %u trailers, and not the server's one", c->path, count);
    c->trailers = count;
}

/* end: c's final callback, once. Under calls_lock. */
static void end(struct call *c, int error)
{
    FUZZ_CHECK(++c->finals == 1, "request %s ended %d times", c->path, c->finals);
    c->error = error;
    c->stream = NULL;                                       /* no call may name it any more */
    c->owes = NOTHING;
    sem_post(&wake);
}

/* lend: c's next read, its buffer's last .room octets - so a write past them meets the inaccessible page. Under calls_lock: its stream is there. */
static void lend(struct call *c)
{
    int answer = httpasm_upstream_read(engine, c->stream, c->buffer + ROOM_MOST - c->room, c->room, c->kind == FILLED ? HTTPASM_UPSTREAM_READ_FILL : 0);
    FUZZ_CHECK(answer == 0, "request %s: a read was refused (%d)", c->path, answer);
}

/* next: what a pulled answer's reader does after its head, or after a read's answer: gives up, pauses, or reads on at once. Under calls_lock. */
static void next(struct call *c)
{
    if (c->gives_up && (c->deliveries > 0 || !c->pauses)) {
        c->owes = GIVING_UP;
        sem_post(&wake);
    } else if (c->pauses && c->deliveries % 3 == 1) {
        c->owes = A_READ;
        sem_post(&wake);
    } else {
        lend(c);
    }
}

/* whole: an answer that came in one: done()'s, or a streamed one's whose body came with its head. Under calls_lock. */
static void whole(struct call *c, const httpasm_client_response *response, int error)
{
    FUZZ_CHECK((response != NULL) == (error == 0), "request %s: %s answer and error %d", c->path, response ? "an" : "no", error);
    if (error == 0) {
        FUZZ_CHECK(response->head.status == 200, "request %s: status %u", c->path, response->head.status);
        take(c, response->body, response->body_length);
        take_ours(c, response->trailers, response->trailer_count);
    }
    end(c, error);
}

/* on_done: a whole post's end (httpasm_upstream_done). */
static void on_done(void *context, httpasm_exchange *exchange, const httpasm_client_response *response, int error)
{
    struct call *c = context;
    (void)exchange;
    pthread_mutex_lock(&calls_lock);
    whole(c, response, error);
    pthread_mutex_unlock(&calls_lock);
}

/* on_head: a streamed answer's head (httpasm_upstream_head): with no stream the answer came whole, or failed. */
static void on_head(void *context, httpasm_upstream_stream *stream, const httpasm_client_response *response, int error)
{
    struct call *c = context;
    pthread_mutex_lock(&calls_lock);
    FUZZ_CHECK(++c->heads == 1 && c->finals == 0, "request %s: head() called %d times", c->path, c->heads);
    if (stream == NULL) {
        whole(c, response, error);
    } else {
        FUZZ_CHECK(error == 0 && response != NULL && response->head.status == 200 && response->body_length == 0,
                   "request %s: a body on its way, and error %d", c->path, error);
        c->stream = stream;
        if (c->kind != PUSHED)
            next(c);
    }
    pthread_mutex_unlock(&calls_lock);
}

/* on_body: a streamed answer's octets or its end (httpasm_upstream_body). Returns 1 to pause a pushed one, whose resume the harness's thread owes
 * it then. */
static int on_body(void *context, const uint8_t *octets, size_t length, int status)
{
    struct call *c = context;
    int pause = 0;
    pthread_mutex_lock(&calls_lock);
    FUZZ_CHECK(c->heads == 1 && c->finals == 0, "request %s: its body's call after its end, or before its head", c->path);
    FUZZ_CHECK(status <= 1, "request %s: a body's status of %d", c->path, status);
    if (c->kind != PUSHED) {
        FUZZ_CHECK(octets == NULL ? length == 0 && status != 0 : octets == c->buffer + ROOM_MOST - c->room && length <= c->room,
                   "request %s: a read of %zu answered with %zu octets elsewhere, status %d", c->path, c->room, length, status);
        FUZZ_CHECK(status != 0 || (c->kind == FILLED ? length == c->room : length > 0), "request %s: a read of %zu answered with %zu octets and more to come",
                   c->path, c->room, length);
    }
    take(c, octets, length);
    c->deliveries += length > 0;
    const httpasm_field *trailers;
    uint32_t count = take_trailers(c->stream, status, &trailers);
    take_ours(c, trailers, count);
    if (status != 0) {
        end(c, status < 0 ? status : 0);
    } else if (c->kind != PUSHED) {
        next(c);
    } else {
        if (!c->dropped) {                                  /* (no call on a stream may follow its drain, a resume least of all) */
            pause = c->pauses && c->deliveries % 3 == 1;
            if (c->gives_up || pause) {
                c->owes = c->gives_up ? GIVING_UP : A_RESUME;
                sem_post(&wake);
            }
        }
    }
    pthread_mutex_unlock(&calls_lock);
    return pause;
}

/* ---- The kernel's round trip. */

static int filter_listener = -1;                            /* the filter's, once filter_ready is posted */
static sem_t filter_ready;

/* answer_kernel: the supervisor's thread: every getsockopt(TCP_INFO) of the engine's threads, answered with told_us in tcpi_min_rtt and with
 * Linux's delayed acknowledgment in tcpi_rtt, by which any server would be a far one. */
static void *answer_kernel(void *unused)
{
    (void)unused;
    while (sem_wait(&filter_ready) != 0)
        ;
    for (;;) {
        struct seccomp_notif question;
        memset(&question, 0, sizeof question);              /* (the kernel fills only a zeroed one) */
        if (ioctl(filter_listener, SECCOMP_IOCTL_NOTIF_RECV, &question) != 0) {
            if (errno == EINTR || errno == ENOENT)
                continue;                                   /* its thread was interrupted meanwhile, and asks again */
            return NULL;
        }
        struct seccomp_notif_resp reply;
        memset(&reply, 0, sizeof reply);
        reply.id = question.id;
        /* The thread that asks waits inside its call, so its memory stands still: as much of struct tcp_info as it has room for. */
        uint8_t *info = (uint8_t *)(uintptr_t)question.data.args[3];
        socklen_t length = *(socklen_t *)(uintptr_t)question.data.args[4];
        uint32_t smoothed = 40000, least = told_us;
        memset(info, 0, length);
        if (length >= 72)
            memcpy(info + 68, &smoothed, 4);
        if (length >= 152)
            memcpy(info + 148, &least, 4);
        ioctl(filter_listener, SECCOMP_IOCTL_NOTIF_SEND, &reply);
    }
}

/* tell_round_trips: puts this thread, and every one it makes from here on, under the filter: getsockopt(_, IPPROTO_TCP, TCP_INFO, ...) goes to
 * the supervisor, all else is allowed. The supervisor's thread is made before the filter, whose listener it then waits for: its own calls must
 * not wait for itself. */
static void tell_round_trips(void)
{
    static struct sock_filter program[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 0, 7),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_getsockopt, 0, 5),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[1])),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, IPPROTO_TCP, 0, 3),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[2])),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, TCP_INFO, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog whole_program = { sizeof program / sizeof program[0], program };
    pthread_t thread;
    sem_init(&filter_ready, 0, 0);
    FUZZ_CHECK(pthread_create(&thread, NULL, answer_kernel, NULL) == 0, "the supervisor's thread");
    pthread_detach(thread);
    FUZZ_CHECK(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0, "PR_SET_NO_NEW_PRIVS: %s", strerror(errno));
    filter_listener = (int)syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_NEW_LISTENER, &whole_program);
    FUZZ_CHECK(filter_listener >= 0, "seccomp's listener (Linux 5.0): %s", strerror(errno));
    sem_post(&filter_ready);
}

/* ---- The server, on a thread of its own for each input. */

/* A request on a connection. */
struct carried {
    uint32_t id;
    unsigned call;                  /* whose (its path) */
    int64_t window;                 /* what the server may still send on it */
    size_t sent;                    /* the body's octets sent */
    size_t padding;                 /* and what padded them, which windows count too */
    int headed, ended;              /* its head went; its END_STREAM did */
    int trailers;                   /* and that behind a trailer section of one field */
    int cut;                        /* reset by the script, 1 + the code: what was sent before is its reader's all the same */
    int gone;                       /* reset, by either side, or past a GOAWAY: nothing more is sent */
    int excused;                    /* the script did it something: its request may fail, or go again */
};

/* A connection of the client's. */
struct connection {
    int fd;
    int over;                       /* closed, by either side */
    int scripted;                   /* the script speaks on it: only requests before .from are answered by themselves */
    unsigned from;
    int excused;                    /* the script broke it: every request it carried may fail */
    int prefaced;                   /* the client's 24 octets came */
    uint32_t last;                  /* the last stream a GOAWAY of the script's named: one past it was not taken */
    int64_t window, initial;        /* the connection's; what a new stream begins with (the client's SETTINGS) */
    nghttp2_hd_inflater *inflater;
    unsigned count;
    struct carried streams[STREAMS_MAX];
    size_t in_length, out_length;
    uint8_t in[2 * (FRAME + 9)];
    uint8_t out[OUT_ROOM + FRAME + 9];
};
static struct connection connections[CONNECTIONS_MAX];
static unsigned connection_count;
static int listener, server_wake;                           /* server_wake: an eventfd, written once input_over is set */
static uint16_t port;
static size_t total_sent;
static int unclosed;                                        /* connections the client kept open past the server's half-close */

/* close_connection: the server's end of s closed. */
static void close_connection(struct connection *s)
{
    if (!s->over)
        close(s->fd);
    s->over = 1;
}

/* leave: what gathered on s leaves. The client reads its connection whatever its streams do, so a send that cannot go on in WAIT_MS is a finding. */
static void leave(struct connection *s)
{
    size_t at = 0;
    while (at < s->out_length && !s->over) {
        ssize_t n = send(s->fd, s->out + at, s->out_length - at, MSG_NOSIGNAL);
        if (n > 0) {
            at += (size_t)n;
        } else if (errno != EINTR) {
            FUZZ_CHECK(errno != EAGAIN && errno != EWOULDBLOCK, "the client has not read its connection for %d ms", WAIT_MS);
            close_connection(s);                            /* the client closed it: what is judged is whether it might */
        }
    }
    s->out_length = 0;
}

/* frame: a frame gathered on s: its head and n octets of payload, or, payload NULL, room for them that its caller fills. Returns the payload's place. */
static uint8_t *frame(struct connection *s, uint8_t type, uint8_t flags, uint32_t id, const void *payload, size_t n)
{
    if (s->out_length > OUT_ROOM - 9 || each_alone)
        leave(s);
    uint8_t *h = s->out + s->out_length;
    h[0] = (uint8_t)(n >> 16);
    h[1] = (uint8_t)(n >> 8);
    h[2] = (uint8_t)n;
    h[3] = type;
    h[4] = flags;
    h[5] = (uint8_t)(id >> 24);
    h[6] = (uint8_t)(id >> 16);
    h[7] = (uint8_t)(id >> 8);
    h[8] = (uint8_t)id;
    if (payload != NULL)
        memcpy(h + 9, payload, n);
    s->out_length += 9 + n;
    return h + 9;
}

/* path_of: the request a header block asks for, by its :path ("/rN"), read by nghttp2's inflater; -1 when it is none of ours. */
static int path_of(struct connection *s, const uint8_t *block, size_t n)
{
    int found = -1;
    for (;;) {
        nghttp2_nv nv;
        int flags = 0;
        nghttp2_ssize used = nghttp2_hd_inflate_hd3(s->inflater, &nv, &flags, block, n, 1);
        FUZZ_CHECK(used >= 0, "the client's header block: %s", nghttp2_strerror((int)used));
        block += used;
        n -= (size_t)used;
        if ((flags & NGHTTP2_HD_INFLATE_EMIT) && nv.namelen == 5 && memcmp(nv.name, ":path", 5) == 0 && nv.valuelen == 3
            && nv.value[2] >= '0' && nv.value[2] < '0' + CALLS_MAX)
            found = nv.value[2] - '0';
        if (flags & NGHTTP2_HD_INFLATE_FINAL) {
            nghttp2_hd_inflate_end_headers(s->inflater);
            return found;
        }
        FUZZ_CHECK(used > 0 || n > 0, "the client's header block is cut short");
    }
}

/* stream_of: s's stream of that ID; NULL when the client opened none. */
static struct carried *stream_of(struct connection *s, uint32_t id)
{
    for (unsigned i = 0; i < s->count; i++)
        if (s->streams[i].id == id)
            return &s->streams[i];
    return NULL;
}

/* carries: the newest stream of s's that carries request j; NULL when none does. */
static struct carried *carries(struct connection *s, unsigned j)
{
    for (unsigned i = s->count; i-- > 0;)
        if (s->streams[i].call == j)
            return &s->streams[i];
    return NULL;
}

/* hear_frame: a frame of the client's on s: its requests counted, its credit added up and held to the windows' rule, its questions answered. */
static void hear_frame(struct connection *s, uint8_t type, uint8_t flags, uint32_t id, const uint8_t *p, size_t n)
{
    uint32_t value = n >= 4 ? (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3] : 0;
    struct carried *t = id != 0 ? stream_of(s, id) : NULL;
    switch (type) {
    case NGHTTP2_HEADERS: {
        FUZZ_CHECK(flags == (NGHTTP2_FLAG_END_STREAM | NGHTTP2_FLAG_END_HEADERS) && (id & 1) && t == NULL, "a GET's HEADERS: flags %#x, stream %u", flags, id);
        int j = path_of(s, p, n);
        FUZZ_CHECK(j >= 0, "a request nobody asked for on stream %u", id);
        for (unsigned i = 0; i < connection_count; i++) {
            struct carried *before = carries(&connections[i], (unsigned)j);
            FUZZ_CHECK(before == NULL || before->excused || connections[i].excused, "request /r%d came a second time, and nothing was wrong with the first", j);
        }
        if (s->count < STREAMS_MAX)
            s->streams[s->count++] = (struct carried){ .id = id, .call = (unsigned)j, .window = s->initial, .gone = id > s->last, .excused = id > s->last };
        break;
    }
    case NGHTTP2_SETTINGS:
        if (flags & NGHTTP2_FLAG_ACK)
            break;
        for (size_t at = 0; at + 6 <= n; at += 6)
            if (p[at] == 0 && p[at + 1] == NGHTTP2_SETTINGS_INITIAL_WINDOW_SIZE)
                s->initial = (int64_t)p[at + 2] << 24 | p[at + 3] << 16 | p[at + 4] << 8 | p[at + 5];
        frame(s, NGHTTP2_SETTINGS, NGHTTP2_FLAG_ACK, 0, "", 0);
        break;
    case NGHTTP2_WINDOW_UPDATE: {
        FUZZ_CHECK(n == 4 && value > 0 && value <= 0x7fffffff, "a WINDOW_UPDATE of %zu octets, %u", n, value);
        FUZZ_CHECK(id == 0 || t != NULL, "credit for stream %u, which is not open", id);
        int64_t *window = id == 0 ? &s->window : &t->window;
        *window += value;
        FUZZ_CHECK(*window <= 0x7fffffff, "stream %u's window: %lld", id, (long long)*window);
        if (id != 0) {
            const struct call *c = &calls[t->call];
            int64_t most = (told_us >= FAR_US ? FAR_WINDOW : c->kind == WHOLE ? WHOLE_WINDOW : NEAR_WINDOW) + (c->kind >= PULLED ? (int64_t)c->room : 0);
            FUZZ_CHECK(*window <= most, "request %s: the server may send %lld octets, %lld is the most", c->path, (long long)*window, (long long)most);
            /* What waits in the client for its reader is part of that most: all the credit there ever was, less what the reader took. */
            pthread_mutex_lock(&calls_lock);
            int64_t ahead = *window + (int64_t)(t->sent - c->received);
            pthread_mutex_unlock(&calls_lock);
            FUZZ_CHECK(c->kind == WHOLE || ahead <= most, "request %s: %lld octets may come or have come ahead of its reader, %lld is the most", c->path,
                       (long long)ahead, (long long)most);
        }
        break;
    }
    case NGHTTP2_RST_STREAM:
        FUZZ_CHECK(t != NULL, "an RST_STREAM for stream %u, which is not open", id);
        t->gone = 1;
        break;
    case NGHTTP2_PING:
        if (!(flags & NGHTTP2_FLAG_ACK) && n == 8)
            frame(s, NGHTTP2_PING, NGHTTP2_FLAG_ACK, 0, p, 8);
        break;
    case NGHTTP2_DATA:
        FUZZ_CHECK(0, "DATA on stream %u: no request here has content", id);
        break;
    default:                                                /* a GOAWAY as it leaves; nothing else is the server's to act on */
        break;
    }
}

/* hear: what the client sent on s, every whole frame of it. */
static void hear(struct connection *s)
{
    while (!s->over) {
        ssize_t n = recv(s->fd, s->in + s->in_length, sizeof s->in - s->in_length, MSG_DONTWAIT);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
            return;
        if (n <= 0) {
            close_connection(s);
            return;
        }
        s->in_length += (size_t)n;
        size_t at = 0;
        if (!s->prefaced && s->in_length >= 24) {
            FUZZ_CHECK(memcmp(s->in, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", 24) == 0, "the client's preface");
            s->prefaced = 1;
            at = 24;
        }
        while (s->prefaced && s->in_length - at >= 9) {
            const uint8_t *h = s->in + at;
            size_t length = (size_t)h[0] << 16 | (size_t)h[1] << 8 | h[2];
            FUZZ_CHECK(length <= FRAME, "a frame of %zu octets", length);
            if (s->in_length - at < 9 + length)
                break;
            hear_frame(s, h[3], h[4], ((uint32_t)h[5] << 24 | (uint32_t)h[6] << 16 | (uint32_t)h[7] << 8 | h[8]) & 0x7fffffff, h + 9, length);
            at += 9 + length;
        }
        memmove(s->in, s->in + at, s->in_length - at);
        s->in_length -= at;
    }
}

/* take_connection: a connection that the client dialled, the first of an input the script's; the server's SETTINGS sent on it. Returns 0 when none waits. */
static int take_connection(void)
{
    int fd = accept(listener, NULL, NULL);
    if (fd < 0)
        return 0;
    if (connection_count == CONNECTIONS_MAX) {
        close(fd);
        return 1;
    }
    struct connection *s = &connections[connection_count++];
    memset(s, 0, offsetof(struct connection, in));
    s->fd = fd;
    s->window = s->initial = 65535;
    s->last = UINT32_MAX;
    s->scripted = connection_count == 1;
    FUZZ_CHECK(nghttp2_hd_inflate_new(&s->inflater) == 0, "nghttp2's inflater");
    struct timeval patience = { WAIT_MS / 1000, 0 };
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &patience, sizeof patience);
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
    frame(s, NGHTTP2_SETTINGS, 0, 0, "", 0);
    leave(s);
    return 1;
}

static void answer_well(struct connection *s);

/* turn: waits ms at most for the client to say something, and hears it: a new connection, each connection's frames; then answers, well, the requests
 * that the script does not speak for. */
static void turn(int ms)
{
    struct pollfd p[2 + CONNECTIONS_MAX] = { { listener, connection_count < CONNECTIONS_MAX ? POLLIN : 0, 0 }, { server_wake, input_over ? 0 : POLLIN, 0 } };
    unsigned n = connection_count;
    for (unsigned i = 0; i < n; i++)
        p[2 + i] = (struct pollfd){ connections[i].over ? -1 : connections[i].fd, POLLIN, 0 };
    if (poll(p, 2 + n, ms) > 0) {
        for (unsigned i = 0; i < n; i++)
            if (p[2 + i].revents != 0)
                hear(&connections[i]);
        if (p[0].revents != 0)
            take_connection();
    }
    for (unsigned i = 0; i < connection_count; i++)
        answer_well(&connections[i]);
}

/* head: t's head on s, once: ":status: 200" (HPACK's static 8), in one of the ways v says. */
static void head(struct connection *s, struct carried *t, unsigned v)
{
    static const uint8_t early[] = { 0x08, 3, '1', '0', '3' }, ok[] = { 0x88 }, with_field[] = { 0x88, 0x00, 3, 'x', '-', 'f', 2, 'o', 'k' };
    if (t->headed)
        return;
    t->headed = 1;
    if (v == 1)
        frame(s, NGHTTP2_HEADERS, NGHTTP2_FLAG_END_HEADERS, t->id, early, sizeof early);
    if (v == 3) {
        frame(s, NGHTTP2_HEADERS, 0, t->id, with_field, 4);
        frame(s, NGHTTP2_CONTINUATION, NGHTTP2_FLAG_END_HEADERS, t->id, with_field + 4, sizeof with_field - 4);
    } else {
        frame(s, NGHTTP2_HEADERS, NGHTTP2_FLAG_END_HEADERS, t->id, v == 2 ? with_field : ok, v == 2 ? sizeof with_field : sizeof ok);
    }
}

/* data: n octets of t's body on s, in frames as long as the windows and FRAME let them be, waiting for credit where there is none; pad: padding octets
 * in the last frame, -1 for a frame that says nothing of padding; last: END_STREAM on it. */
static void data(struct connection *s, struct carried *t, size_t n, int pad, int last)
{
    const struct call *c = &calls[t->call];
    size_t most = c->kind == WHOLE || c->kind == PUSHED || c->room * READS_MOST > BODY_MOST ? BODY_MOST : c->room * READS_MOST;
    if (n > most - t->sent || n > TOTAL_MOST - total_sent)
        n = most - t->sent < TOTAL_MOST - total_sent ? most - t->sent : TOTAL_MOST - total_sent;
    head(s, t, 0);
    uint64_t since = 0;
    for (;;) {
        int64_t may = t->window < s->window ? t->window : s->window;
        size_t part = n < FRAME ? n : FRAME, extra = 0;
        if (pad >= 0 && part == n) {                        /* the padding, and the octet that says how much: part of the window's use too */
            extra = 1 + (size_t)pad;
            if (part + extra > FRAME)
                extra = 0;
        }
        if (may < (int64_t)(part + extra) && extra > 0)
            extra = 0;                                      /* no credit for padding: none, then */
        if (may < (int64_t)part)
            part = may > 0 ? (size_t)may : 0;
        if (part == 0 && n > 0) {
            leave(s);
            if (since == 0)
                since = now_ms();
            FUZZ_CHECK(now_ms() - since < WAIT_MS, "request %s: %zu octets of its body sent, %zu received, and no credit for %d ms (the stream's window %lld, the connection's %lld)",
                       c->path, t->sent, c->received, WAIT_MS, (long long)t->window, (long long)s->window);
            turn(10);
            if (s->over || t->gone)
                return;
            continue;
        }
        since = 0;
        uint8_t *payload = frame(s, NGHTTP2_DATA, (uint8_t)((extra > 0 ? NGHTTP2_FLAG_PADDED : 0) | (last && part == n ? NGHTTP2_FLAG_END_STREAM : 0)), t->id,
                                 NULL, part + extra);
        if (extra > 0) {
            *payload++ = (uint8_t)(extra - 1);
            memset(payload + part, 0, extra - 1);
        }
        memcpy(payload, body_at(t->call, t->sent), part);
        t->sent += part;
        t->padding += extra;
        total_sent += part;
        t->window -= (int64_t)(part + extra);
        s->window -= (int64_t)(part + extra);
        n -= part;
        if (n == 0)
            break;
    }
    if (last)
        t->ended = 1;
}

/* open_stream: whether t still takes frames of the server's. */
static int open_stream(const struct connection *s, const struct carried *t)
{
    return t != NULL && !s->over && !t->ended && !t->gone;
}

/* finish: every answer of s's still open, of the requests before that one, is given what it lacks: a head, an end. */
static void finish(struct connection *s, unsigned before)
{
    for (unsigned i = 0; i < s->count; i++)
        if (s->streams[i].call < before && open_stream(s, &s->streams[i]))
            data(s, &s->streams[i], 5, -1, 1);
    leave(s);
}

/* answer_well: the requests on s that the script does not speak for - all on a connection that is not the script's, or that it is done with, and those
 * of an earlier round that came again - answered. Called by turn, which data calls: not again while it runs. */
static void answer_well(struct connection *s)
{
    static int answering;
    if (answering || s->over)
        return;
    answering = 1;
    finish(s, s->scripted ? s->from : CALLS_MAX);
    answering = 0;
}

/* settle: what gathered on s leaves, and t's reader - one that takes its octets as they come, and was not given up - gets all of it before anything more
 * is sent: whatever of it makes whole reads, for one that wants them filled. */
static void settle(struct connection *s, struct carried *t)
{
    leave(s);
    if (!open_stream(s, t) || !t->headed || calls[t->call].kind == WHOLE || calls[t->call].gives_up)
        return;
    struct call *c = &calls[t->call];
    size_t due = c->kind == FILLED ? t->sent / c->room * c->room : t->sent;
    for (uint64_t since = now_ms();;) {
        pthread_mutex_lock(&calls_lock);
        size_t received = c->received;
        int ended = c->finals;
        pthread_mutex_unlock(&calls_lock);
        if (received >= due || ended || s->over || t->gone)
            return;
        FUZZ_CHECK(now_ms() - since < WAIT_MS, "request %s: %zu octets of its body sent, and after %d ms its reader has %zu", c->path, t->sent, WAIT_MS, received);
        struct timespec moment = { 0, 20000 };
        nanosleep(&moment, NULL);
        turn(0);
    }
}

/* break_rules: what no server may send (operation 12). Every request of s's is excused: how such a connection ends is the client's to say. The
 * streams stay open to the script and are finished like any other: a client that takes the octet too many - its credit was on its way
 * then, and the server had not heard it - has to end them well. */
static void break_rules(struct connection *s, struct carried *t, unsigned v)
{
    static const uint8_t nothing[4] = { 0 };
    s->excused = 1;
    if (v == 0 && open_stream(s, t) && t->window < FRAME * 8) {
        head(s, t, 0);
        for (int64_t left = t->window + 1; left > 0; left -= FRAME) {
            size_t part = left < FRAME ? (size_t)left : FRAME;
            frame(s, NGHTTP2_DATA, 0, t->id, body_at(t->call, t->sent), part);
            t->sent += part;
            t->window -= (int64_t)part;
            s->window -= (int64_t)part;
        }
    } else if (v == 1) {
        frame(s, NGHTTP2_DATA, 0, 1001, nothing, sizeof nothing);
    } else if (v == 2 && open_stream(s, t)) {
        frame(s, NGHTTP2_WINDOW_UPDATE, 0, t->id, nothing, sizeof nothing);
    } else if (v == 3) {
        frame(s, NGHTTP2_RST_STREAM, 0, 0, nothing, sizeof nothing);
    }
    leave(s);
}

/* go_away: operation 13. The streams past the last one it names were not taken, nor is one that the client opens before it hears: their requests go
 * again elsewhere. (A later GOAWAY names no later stream: RFC 9113 6.8.) */
static void go_away(struct connection *s, struct carried *t, unsigned v)
{
    uint32_t last = v == 0 ? 0x7fffffff : v == 1 ? (s->count > 0 ? s->streams[s->count - 1].id : 0) : v == 2 && t != NULL ? t->id : 0;
    if (last > s->last)
        last = s->last;
    s->last = last;
    uint8_t p[8] = { (uint8_t)(last >> 24), (uint8_t)(last >> 16), (uint8_t)(last >> 8), (uint8_t)last };
    for (unsigned i = 0; i < s->count; i++)
        if (s->streams[i].id > last && !s->streams[i].ended)
            s->streams[i].gone = s->streams[i].excused = 1;
    frame(s, NGHTTP2_GOAWAY, 0, 0, p, sizeof p);
}

/* run_script: the script's operations on s for the round whose requests begin at .from, to its operation 14 or 15 or its end. at: where in the script,
 * moved on; left: the operations it may still have. */
static void run_script(struct connection *s, size_t *at, int *left)
{
    static const uint8_t trailer[] = { 0x00, 3, 'x', '-', 't', 1, '1' };
    static const uint8_t settings[4][6] = { { 0 }, { 0, NGHTTP2_SETTINGS_INITIAL_WINDOW_SIZE, 0, 0, 0, 1 }, { 0, NGHTTP2_SETTINGS_HEADER_TABLE_SIZE, 0, 0, 0, 0 },
                                            { 0, NGHTTP2_SETTINGS_MAX_CONCURRENT_STREAMS, 0, 0, 0, 1 } };
    static const uint8_t codes[4] = { NGHTTP2_NO_ERROR, NGHTTP2_CANCEL, NGHTTP2_INTERNAL_ERROR, NGHTTP2_REFUSED_STREAM };
    while (*at < script_length && !s->over && !input_over && (*left)-- > 0) {
        uint8_t octet = script[(*at)++];
        unsigned v = octet >> 6;
        struct carried *t = carries(s, s->from + ((octet >> 4) & 3) % round_requests);
        int open = open_stream(s, t);
        uint8_t first = 0, second = 0;
        unsigned which = octet & 15;
        if (which >= 1 && which <= 5 && *at < script_length)
            first = script[(*at)++];
        if (which == 4 && *at < script_length)
            second = script[(*at)++];
        switch (which) {
        case 0:
            if (open)
                head(s, t, v);
            break;
        case 1:
            if (open)
                data(s, t, first, -1, 0);
            break;
        case 2:
            if (open)
                data(s, t, ((size_t)(first & 63) + 1) * 256, -1, 0);
            break;
        case 3:
            if (open)
                data(s, t, ((size_t)(first & 15) + 1) * FRAME, -1, 0);
            break;
        case 4:
            if (open)
                data(s, t, first, second, 0);
            break;
        case 5:
            if (open)
                data(s, t, first, -1, 1);
            break;
        case 6:
            if (open) {
                head(s, t, 0);
                frame(s, NGHTTP2_HEADERS, NGHTTP2_FLAG_END_HEADERS | NGHTTP2_FLAG_END_STREAM, t->id, trailer, sizeof trailer);
                t->ended = t->trailers = 1;
            }
            break;
        case 7:
            if (open) {
                uint8_t code[4] = { 0, 0, 0, codes[v] };
                frame(s, NGHTTP2_RST_STREAM, 0, t->id, code, sizeof code);
                t->gone = t->excused = 1;
                t->cut = 1 + codes[v];
            }
            break;
        case 8:
            leave(s);
            if (v == 1) {
                struct timespec moment = { 0, 300000 };
                nanosleep(&moment, NULL);
            } else if (v >= 2) {
                for (unsigned k = 0; k < round_requests; k++)
                    if (v == 3 || (t != NULL && t->call == s->from + k))
                        settle(s, carries(s, s->from + k));
            }
            turn(0);                                        /* what the client said meanwhile */
            break;
        case 9:
            frame(s, NGHTTP2_PING, 0, 0, "fuzzing", 8);
            break;
        case 10:
            frame(s, NGHTTP2_SETTINGS, 0, 0, settings[v], v == 0 ? 0 : sizeof settings[v]);
            break;
        case 11:
            frame(s, NGHTTP2_WINDOW_UPDATE, 0, v & 1 && open ? t->id : 0, settings[1] + 2, 4);
            break;
        case 12:
            break_rules(s, t, v);
            break;
        case 13:
            go_away(s, t, v);
            break;
        case 14:
            return;
        default:
            leave(s);
            for (unsigned i = 0; i < s->count; i++)
                s->streams[i].excused |= !s->streams[i].ended;
            s->excused = 1;                                 /* (what lies unread in it may be lost to the reset, its answers' ends too) */
            close_connection(s);
            return;
        }
    }
}

/* server_main: one input's server: the client's first connection by the script, a round at a time, every other one answered well; and once the
 * input's requests are over, every connection half-closed, which the client must answer by closing it. */
static void *server_main(void *unused)
{
    (void)unused;
    while (!input_over && connection_count == 0)
        turn(1000);
    if (connection_count > 0) {
        struct connection *s = &connections[0];
        size_t at = 0;
        int left = OPERATIONS_MAX;
        for (unsigned r = 0; r < round_count && !s->over && !input_over; r++) {
            s->from = r * round_requests;                   /* (what came again of the round before is answered by itself from here on) */
            /* The round's requests: posted together, they come together; some may have gone elsewhere, wait for a stream, or were given up before
             * they left - all of them, once a later round's is here. */
            unsigned came = 0, later = 0;
            for (uint64_t since = now_ms(); came < round_requests && !s->over && !input_over; ) {
                unsigned here = 0;
                for (unsigned k = 0; k < round_requests; k++)
                    here += carries(s, s->from + k) != NULL;
                for (unsigned i = 0; i < s->count; i++)
                    later |= s->streams[i].call >= s->from + round_requests;
                if (later)
                    break;
                if (here != came) {
                    came = here;
                    since = now_ms();
                } else if (came > 0 && now_ms() - since > 4) {
                    break;                                  /* (what comes later still is answered well at the round's end) */
                } else {
                    turn(came > 0 ? 2 : 1000);
                }
            }
            run_script(s, &at, &left);
            finish(s, CALLS_MAX);
        }
        s->scripted = 0;
    }
    while (!input_over)
        turn(1000);
    while (take_connection())
        ;                                                   /* (dialled, and its request given up since: none may be left for the next input) */
    for (unsigned i = 0; i < connection_count; i++) {
        struct connection *s = &connections[i];
        leave(s);
        if (!s->over)
            shutdown(s->fd, SHUT_WR);
        for (uint64_t since = now_ms(); !s->over;) {
            struct pollfd p = { s->fd, POLLIN, 0 };
            if (now_ms() - since > WAIT_MS) {
                unclosed++;
                close_connection(s);
            } else if (poll(&p, 1, 100) > 0) {
                hear(s);
                s->out_length = 0;                          /* (nothing more can be said) */
            }
        }
        nghttp2_hd_inflate_del(s->inflater);
    }
    return NULL;
}

/* ---- The harness's thread. */

/* shape: request j as its octet asks it. */
static void shape(unsigned j, uint8_t octet)
{
    struct call *c = &calls[j];
    memset(c->path, 0, sizeof *c - offsetof(struct call, path));
    c->kind = octet & 3;
    c->room = ROOMS[(octet >> 2) & 7];
    c->pauses = (octet >> 5) & 1;
    c->gives_up = (octet >> 6) & 1;
    snprintf(c->path, sizeof c->path, "/r%u", j % CALLS_MAX);
    c->request = (httpasm_request){ .method = (const uint8_t *)"GET", .method_length = 3, .target = (const uint8_t *)c->path, .target_length = 3,
                                    .authority = (const uint8_t *)"fuzz.test", .authority_length = 9 };
}

/* post: request c posted as its kind says; a whole one that is given up owes its cancel at once. */
static void post(struct call *c)
{
    int answer = c->kind == WHOLE ? httpasm_upstream_post(engine, upstream, &c->request, NULL, 0, on_done, c)
                                  : httpasm_upstream_post_streamed(engine, upstream, &c->request, NULL, 0, c->kind == PUSHED ? 0 : HTTPASM_UPSTREAM_STREAM_PULL,
                                                                   on_head, on_body, c);
    FUZZ_CHECK(answer == 0, "request %s: its post answered %d", c->path, answer);
}

/* attend: a round's requests seen to their ends: reads lent, pauses ended, what is given up drained or cancelled, as their callbacks ask. */
static void attend(struct call *round)
{
    for (;;) {
        unsigned ended = 0;
        pthread_mutex_lock(&calls_lock);                    /* (every call on a stream is made under the lock its final callback takes) */
        for (unsigned k = 0; k < round_requests; k++) {
            struct call *c = &round[k];
            int owes = c->owes, answer = 0;
            c->owes = NOTHING;
            if (owes == A_READ) {
                lend(c);
            } else if (owes == A_RESUME) {
                answer = httpasm_upstream_resume(engine, c->stream);
            } else if (owes == GIVING_UP) {
                c->dropped = 1;
                answer = c->kind == WHOLE || c->pauses ? httpasm_upstream_cancel(engine, c) : httpasm_upstream_drain(engine, c->stream, 1 << 20, 1000);
            }
            FUZZ_CHECK(answer == 0, "request %s: a call for it answered %d", c->path, answer);
            ended += c->finals == 1;
        }
        pthread_mutex_unlock(&calls_lock);
        if (ended == round_requests)
            return;
        struct timespec deadline;
        clock_gettime(CLOCK_REALTIME, &deadline);
        deadline.tv_sec += WAIT_MS / 1000 + 1;              /* (the server's own checks, which say more, come first) */
        int waited;
        while ((waited = sem_timedwait(&wake, &deadline)) != 0 && errno == EINTR)
            ;
        for (unsigned k = 0; waited != 0 && k < round_requests; k++) {
            const struct call *c = &round[k];
            fprintf(stderr, "request %s, kind %d, reads of %zu: heads %d, finals %d, %zu octets in %u calls\n", c->path, c->kind, c->room, c->heads, c->finals,
                    c->received, c->deliveries);
        }
        FUZZ_CHECK(waited == 0, "nothing happened to a round for %d ms", WAIT_MS + 1000);
    }
}

/* judge: how a request ended, against what the server did to it. */
static void judge(const struct call *c)
{
    unsigned j = (unsigned)(c - calls);
    int excused = c->dropped, whole_somewhere = 0, heard = 0, broken = 0;
    size_t sent = 0;
    const struct carried *cut = NULL;                       /* its last stream, when the script reset it and nothing else was wrong */
    for (unsigned i = 0; i < connection_count; i++) {
        const struct connection *s = &connections[i];
        broken |= s->excused;
        for (unsigned k = 0; k < s->count; k++) {
            const struct carried *t = &s->streams[k];
            if (t->call != j)
                continue;
            heard = 1;
            excused |= t->excused || s->excused;
            whole_somewhere |= t->ended && t->sent == c->received && (uint32_t)t->trailers == c->trailers;
            sent = t->sent > sent ? t->sent : sent;
            cut = t->cut && !s->excused ? t : NULL;
        }
    }
    FUZZ_CHECK(c->received <= sent, "request %s: %zu octets of a body of %zu", c->path, c->received, sent);
    if (c->error == 0)
        FUZZ_CHECK(whole_somewhere || c->dropped, "request %s ended well with %zu octets and %u trailers, and the server sent %zu, or not those", c->path, c->received, c->trailers, sent);
    else                                                    /* (one the server never heard was on its way to a connection that the script broke) */
        FUZZ_CHECK(excused || (!heard && broken), "request %s failed (%d) after %zu octets of %zu, and nothing was wrong", c->path, c->error, c->received, sent);
    if (cut != NULL && c->error != 0 && !c->dropped)        /* (REFUSED_STREAM before an answer began sends it again, a few times) */
        FUZZ_CHECK(c->error == -(HTTPASM_ERROR_STREAM_RESET + cut->cut - 1) || (cut->cut == 1 + NGHTTP2_REFUSED_STREAM && c->error == -EAGAIN),
                   "request %s: its stream was reset with %d, and it heard %d", c->path, cut->cut - 1, c->error);
    if (cut != NULL && c->error != 0 && !c->dropped && c->kind != WHOLE)
        FUZZ_CHECK(c->received == (c->kind == FILLED ? cut->sent / c->room * c->room : cut->sent), "request %s, reads of %zu: %zu octets came before its reset, and %zu were delivered",
                   c->path, c->room, cut->sent, c->received);
}

/* set_up: once - the bodies' octets, the reads' rooms, the listener on 127.0.0.1, the filter that answers for the kernel, the client's server (one
 * worker, never listening) under it, and its upstream of one H2C member: the listener. */
static void set_up(void)
{
    uint32_t x = 1;
    for (size_t i = 0; i < PATTERN; i++) {
        x = x * 1103515245u + 12345u;
        pattern[i] = (uint8_t)(x >> 16);
    }
    for (size_t i = PATTERN; i < sizeof pattern; i++)
        pattern[i] = pattern[i - PATTERN];
    for (unsigned j = 0; j < CALLS_MAX; j++) {
        uint8_t *map = mmap(NULL, ROOM_MOST + FUZZ_PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        FUZZ_CHECK(map != MAP_FAILED && mprotect(map + ROOM_MOST, FUZZ_PAGE, PROT_NONE) == 0, "a read's room");
        calls[j].buffer = map;
    }
    sem_init(&wake, 0, 0);
    server_wake = eventfd(0, EFD_NONBLOCK);
    listener = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    socklen_t length = sizeof a;
    FUZZ_CHECK(server_wake >= 0 && listener >= 0 && bind(listener, (struct sockaddr *)&a, sizeof a) == 0 && listen(listener, 64) == 0
                   && getsockname(listener, (struct sockaddr *)&a, &length) == 0, "the listener: %s", strerror(errno));
    port = ntohs(a.sin_port);

    tell_round_trips();
    httpasm_server_options o;
    memset(&o, 0, sizeof o);
    o.flags = HTTPASM_SERVER_NO_LISTEN;
    o.workers = 1;
    int error = 0;
    engine = httpasm_server_create(&o, &error);
    FUZZ_CHECK(engine != NULL && httpasm_server_start(engine) == 0, "the client's server: %d", error);
    httpasm_upstream_member member;
    memset(&member, 0, sizeof member);
    member.address.family = AF_INET;
    member.address.port = port;
    uint32_t loopback = htonl(INADDR_LOOPBACK);
    memcpy(member.address.address, &loopback, sizeof loopback);
    member.flags = HTTPASM_UPSTREAM_MEMBER_H2C;
    httpasm_upstream_options u;
    memset(&u, 0, sizeof u);
    u.members = &member;
    u.member_count = 1;
    u.flags = HTTPASM_UPSTREAM_FAIL_FAST;                   /* (HttpAsmHandler's: no member rests for what one input did) */
    u.response_timeout_ms = 2 * WAIT_MS;                    /* (so that a wait without an end is this harness's to find, by name) */
    upstream = httpasm_upstream_create(&u, &error);
    FUZZ_CHECK(upstream != NULL, "the upstream: %d", error);
}

/* let_go: whether the client lets go of its last connection within WAIT_MS. The server's thread has seen each one closed that it had half-closed; of
 * one that the script closed whole (operation 15) it saw nothing more, and the client may not have heard yet: the next input's first request went
 * over it then, now and then, and failed for nothing that its own input did. */
static int let_go(void)
{
    for (uint64_t since = now_ms(); httpasm_upstream_in_use(upstream);) {
        if (now_ms() - since > WAIT_MS)
            return 0;
        struct timespec moment = { 0, 20000 };
        nanosleep(&moment, NULL);
    }
    return 1;
}

/* LLVMFuzzerTestOneInput: an input, as this file's head describes it. */
int LLVMFuzzerTestOneInput(const uint8_t *data_octets, size_t size)
{
    static int ready;
    if (!ready) {
        set_up();
        ready = 1;
    }
    if (size < 1)
        return 0;
    round_requests = (data_octets[0] & 3) + 1u;
    round_count = 1 + ((data_octets[0] >> 4) & 1u);
    each_alone = (data_octets[0] >> 5) & 1;
    size_t shapes = 1 + round_requests * round_count;
    if (size < shapes)
        return 0;
    told_us = ROUND_TRIPS[(data_octets[0] >> 2) & 3];
    for (unsigned j = 0; j < round_requests * round_count; j++)
        shape(j, data_octets[1 + j]);
    script = data_octets + shapes;
    script_length = size - shapes;
    while (sem_trywait(&wake) == 0)
        ;                                                   /* (what the last input's requests left unread) */
    uint64_t unread;
    while (read(server_wake, &unread, sizeof unread) > 0)
        ;
    connection_count = 0;
    total_sent = 0;
    unclosed = input_over = 0;
    pthread_t thread;
    FUZZ_CHECK(pthread_create(&thread, NULL, server_main, NULL) == 0, "the server's thread");

    for (unsigned r = 0; r < round_count; r++) {
        struct call *round = &calls[r * round_requests];
        for (unsigned k = 0; k < round_requests; k++) {
            if (round[k].kind == WHOLE && round[k].gives_up)
                round[k].owes = GIVING_UP;                  /* (attend cancels it at once: before its post is taken, or after) */
            post(&round[k]);
        }
        attend(round);
    }

    input_over = 1;
    uint64_t one = 1;
    FUZZ_CHECK(write(server_wake, &one, sizeof one) == sizeof one, "the server's wake");
    pthread_join(thread, NULL);
    FUZZ_CHECK(unclosed == 0, "%d connection(s) the client never closed after the server's half", unclosed);
    FUZZ_CHECK(let_go(), "every request is over and every connection of the server's closed, and %d ms later the client still holds one", WAIT_MS);
    for (unsigned j = 0; j < round_requests * round_count; j++)
        judge(&calls[j]);
    return 0;
}
