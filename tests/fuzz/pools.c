/*
 * pools.c - fuzzes what a client's workers keep of its upstreams (pools.asm: M5's client, C5; httpasm.h: httpasm_upstream_destroy, _in_use and _retire): upstreams by the dozen,
 * made, asked, retired and given back in whatever order the input says, from the caller's thread and from inside done(), on one worker or on three, against an origin in this
 * process that closes no connection unless the input says so.
 *
 * A worker's pool of an upstream lives as long as it has a connection or a request. A table finds it, lists say which pools are looked at as a turn ends, and whoever lets go of an
 * upstream last frees it, on whatever thread. What goes wrong there shows as a request that nobody answers, a connection that nobody closes, or memory used after it was freed. So, for
 * every input:
 *   - done() comes once for each request, within 4 s; of one that is cancelled within 2 s of that, though its origin holds the answer back or the request still waits for a connection;
 *   - a request that nobody cancelled has the answer that the origin gave it, in its own words, whatever became of its upstream meanwhile;
 *   - a connection carries the requests of one upstream, never of two;
 *   - httpasm_upstream_in_use says 1 while a request is under way. Once none is, it says within 3 s whether a connection of the upstream's is open;
 *   - and none is, of an upstream that was retired or given back. A worker hears of that at its next turn, for which it has to be woken only where nobody was (steps 5 and 6 below).
 *
 * The input. Its first octet: 1, three workers; 2, one connection for each upstream at each worker, so that requests wait in its pool; 4, one worker for all of an upstream's requests
 * (HTTPASM_UPSTREAM_ONE_WORKER). Each other octet is a step: its low five bits name one of 32 places, its high three say what happens there:
 *   0, 1, 2   a request, to the upstream that stands there, which is made where none does. The next octet says of it: its low three bits, how the origin answers (enum answer); the next
 *             two, what is done from inside its done() (enum then); the next one, that it is cancelled as soon as it was posted; and the one after that, that nothing is done until it has ended
 *   3         the last request there is cancelled; at a place with an odd number nothing is done until it has ended
 *   4         the upstream is retired, and its workers are woken for it
 *   5         it is retired, and nobody is woken
 *   6         it is given back: nobody stands there any more
 *   7         not at the place: by the low two bits, 0 a pause; 1, the origin answers what it held back; 2 and 3, it does, every request ends, and each upstream is judged
 */
#define _GNU_SOURCE                     /* accept4 */
#include "fuzz.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <semaphore.h>
#include <stdatomic.h>
#include <sys/eventfd.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

/* The steps of an input that count, and what they may come to: a request each, one more from inside its done(), and as many upstreams. */
enum { STEPS = 256, CALLS = 2 * STEPS, PLACES = CALLS, STANDS = 32, CONNECTIONS = 1024 };
enum { SEVERAL = 1, NARROW = 2, ONE_WORKER = 4 };                       /* the first octet's bits */
/* How the origin answers a request: its connection stays; it says that it closes, and does; it closes without a word; a reset, and no answer; an answer in two pieces; one that is held back;
 * the origin's end, and no answer; an answer with octets behind it that belong to nothing. */
enum answer { KEEPS, SAYS_CLOSE, ENDS, RESETS, PIECES, HOLDS, HANGS_UP, MORE };
/* What is done from inside a request's done(). */
enum then { NOTHING, GIVES_BACK, RETIRES, SENDS };

static httpasm_server *servers[2], *server;     /* one worker, three workers; and the input's */
static httpasm_upstream_member member;          /* the origin */
static uint8_t flags;
static _Atomic int serial;                      /* the input's number: what an earlier one left on its way is nobody's */

/* An upstream that the input made. Its number is what its requests' targets and their connections are known by. */
static struct place {
    httpasm_upstream *upstream;                 /* NULL: given back */
    int retired;
    int stands;                                 /* where */
    int last;                                   /* its last request */
    _Atomic int open;                           /* its connections as the origin sees them: those a request came over */
} places[PLACES];
static int made;
static int unheard;                             /* an upstream was retired or given back, and no worker was woken for it */
static int standing[STANDS];                    /* the number of the upstream at each place, or -1 */
static pthread_mutex_t gate = PTHREAD_MUTEX_INITIALIZER;        /* places, made, standing and sent: the caller's thread's and a done()'s */

static httpasm_upstream *waker;                 /* nobody's: to retire it once more wakes every worker, and does nothing else */

/* A request, from its post to its end. */
static struct call {
    int number;                                 /* its upstream's */
    enum answer answer;
    enum then then;
    _Atomic int cancelled;                      /* somebody asked for its end */
    _Atomic int ended;
} calls[CALLS];
static int sent;
static _Atomic int left;                        /* requests that have not ended */
static sem_t event;                             /* one did */

/* ---- The origin. */

static int listener;
static int woken;                               /* an eventfd: what is held back is answered now */
static _Atomic int holding;                     /* 0: nothing is held back that comes from now on */
static _Atomic int everything;                  /* connections accepted and not closed */

/* A connection as the origin sees it. */
static struct connection {
    int fd;                                     /* -1: none */
    int serial, number;                         /* the input's, and the upstream's whose requests it carries; number -1: none came yet */
    int held;                                   /* the request whose answer is held back, or -1 */
    size_t length;
    char heard[1024];                           /* the client's octets that no request was made of yet */
} connections[CONNECTIONS];
static int most;                                /* one past the last that was ever in use */

/* now: CLOCK_MONOTONIC in milliseconds. */
static uint64_t now(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000 + (uint64_t)t.tv_nsec / 1000000;
}

/* leaves: the origin's side of a connection is closed, by a reset when hard; its upstream has one less. */
static void leaves(struct connection *c, int hard)
{
    static const struct linger at_once = { 1, 0 };
    if (hard)
        setsockopt(c->fd, SOL_SOCKET, SO_LINGER, &at_once, sizeof at_once);
    close(c->fd);
    c->fd = -1;
    if (c->number >= 0 && c->serial == atomic_load(&serial))
        atomic_fetch_sub(&places[c->number].open, 1);
    atomic_fetch_sub(&everything, 1);
}

/* answers: a request's answer: "ID/NUMBER", or what the input says in its place. */
static void answers(struct connection *c, int id, enum answer how)
{
    char words[32], text[160];
    if (how == RESETS) {
        leaves(c, 1);
        return;
    }
    if (how != HANGS_UP) {
        const int content = snprintf(words, sizeof words, "%d/%d", id, c->number);
        const int n = snprintf(text, sizeof text, "HTTP/1.1 200 OK\r\n%sContent-Length: %d\r\n\r\n%s%s", how == SAYS_CLOSE ? "Connection: close\r\n" : "", content, words, how == MORE ? "more" : "");
        const int first = how == PIECES ? n - content / 2 - 1 : n;
        (void)!send(c->fd, text, (size_t)first, MSG_NOSIGNAL);         /* (the client is gone: its end says so) */
        if (first < n) {
            usleep(50);
            (void)!send(c->fd, text + first, (size_t)(n - first), MSG_NOSIGNAL);
        }
    }
    if (how == SAYS_CLOSE || how == ENDS || how == HANGS_UP)
        shutdown(c->fd, SHUT_WR);
}

/* hears: a connection's octets, or its end: whose request it is, whether it may come here, and its answer. */
static void hears(struct connection *c)
{
    const ssize_t n = recv(c->fd, c->heard + c->length, sizeof c->heard - 1 - c->length, 0);
    if (n <= 0) {
        leaves(c, 0);
        return;
    }
    c->length += (size_t)n;
    c->heard[c->length] = 0;
    const char *end = strstr(c->heard, "\r\n\r\n");
    int input, id, number, how;
    if (end == NULL) {
        FUZZ_CHECK(c->length < sizeof c->heard - 1, "a head without an end");
        return;
    }
    FUZZ_CHECK(sscanf(c->heard, "GET /%d/%d/%d/%d HTTP/1.1\r\n", &input, &id, &number, &how) == 4, "a head that nobody sent: %.60s", c->heard);
    FUZZ_CHECK((size_t)(end + 4 - c->heard) == c->length, "octets behind a request that has no answer yet");
    c->length = 0;
    if (input != atomic_load(&serial)) {        /* (cancelled in an earlier input, and its octets were on their way) */
        leaves(c, 0);
        return;
    }
    FUZZ_CHECK(c->held < 0, "a request came behind one that has no answer yet");
    FUZZ_CHECK(c->number < 0 || c->number == number, "a request of upstream %d came over a connection of upstream %d", number, c->number);
    if (c->number < 0) {
        c->serial = input;
        c->number = number;
        atomic_fetch_add(&places[number].open, 1);
    }
    if (how == HOLDS && atomic_load(&holding))
        c->held = id;
    else
        answers(c, id, (enum answer)how);
}

/* origin_main: the origin's thread, for as long as the process lives. */
static void *origin_main(void *unused)
{
    static struct pollfd p[2 + CONNECTIONS];
    (void)unused;
    for (;;) {
        uint64_t times;
        p[0] = (struct pollfd){ listener, POLLIN, 0 };
        p[1] = (struct pollfd){ woken, POLLIN, 0 };
        const int until = most;
        for (int i = 0; i < until; i++)
            p[2 + i] = (struct pollfd){ connections[i].fd, POLLIN, 0 };        /* (-1: passed over) */
        if (poll(p, (nfds_t)(2 + until), -1) <= 0)
            continue;
        for (int i = 0; i < until; i++)
            if (connections[i].fd >= 0 && p[2 + i].revents != 0)
                hears(&connections[i]);
        if (p[1].revents != 0 && read(woken, &times, sizeof times) > 0) {
            for (int i = 0; i < until; i++) {
                struct connection *c = &connections[i];
                const int id = c->held;
                c->held = -1;
                if (c->fd >= 0 && id >= 0)
                    answers(c, id, KEEPS);
            }
        }
        if (p[0].revents != 0) {
            const int fd = accept4(listener, NULL, NULL, SOCK_CLOEXEC), one = 1;
            int i = 0;
            if (fd < 0)
                continue;
            while (i < CONNECTIONS && connections[i].fd >= 0)
                i++;
            FUZZ_CHECK(i < CONNECTIONS, "%d connections, and none closes", i);
            setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
            connections[i] = (struct connection){ .fd = fd, .number = -1, .held = -1 };
            atomic_fetch_add(&everything, 1);
            if (i >= most)
                most = i + 1;
        }
    }
}

/* ---- The caller. Each of these with the gate held. */

static void sends(int stands, enum answer how, enum then then);

/* gives_back: an upstream's one owner lets go of it: whatever it has under way ends as it would have. */
static void gives_back(struct place *p)
{
    if (p->upstream == NULL)
        return;
    httpasm_upstream_destroy(p->upstream);
    unheard = 1;
    p->upstream = NULL;
    standing[p->stands] = -1;
}

/* retires: no connection of an upstream is kept from now on. */
static void retires(struct place *p, int wakes)
{
    if (p->upstream == NULL)
        return;
    FUZZ_CHECK(httpasm_upstream_retire(wakes ? server : NULL, p->upstream) == 0, "an upstream cannot be retired");
    p->retired = 1;
    if (!wakes)
        unheard = 1;
}

/* done: a request's end: whether it is the one due, and what its caller does then. */
static void done(void *context, httpasm_exchange *exchange, const httpasm_client_response *response, int error)
{
    struct call *call = context;
    struct place *p = &places[call->number];
    const int id = (int)(call - calls);
    (void)exchange;
    FUZZ_CHECK(atomic_exchange(&call->ended, 1) == 0, "request %d ended twice", id);
    if (response != NULL) {
        char words[32];
        const int n = snprintf(words, sizeof words, "%d/%d", id, call->number);
        FUZZ_CHECK(error == 0 && call->answer != RESETS && call->answer != HANGS_UP, "request %d has an answer that nobody gave: %d", id, error);
        FUZZ_CHECK(response->head.status == 200 && response->body_length == (size_t)n && memcmp(response->body, words, (size_t)n) == 0, "request %d has another's answer: %d, %.*s", id, response->head.status,
                   (int)response->body_length, (const char *)response->body);
    } else {
        FUZZ_CHECK(error < 0 && (call->answer == RESETS || call->answer == HANGS_UP || atomic_load(&call->cancelled)), "request %d, which the origin answers, ends with %d", id, error);
    }
    pthread_mutex_lock(&gate);
    if (call->then == GIVES_BACK)
        gives_back(p);
    else if (call->then == RETIRES)
        retires(p, 1);
    else if (call->then == SENDS && p->upstream != NULL)
        sends(p->stands, KEEPS, NOTHING);
    pthread_mutex_unlock(&gate);
    atomic_fetch_sub(&left, 1);                 /* (behind what it sent itself: nobody finds none left meanwhile) */
    sem_post(&event);
}

/* sends: a request to the upstream that stands at a place, made where none does. */
static void sends(int stands, enum answer how, enum then then)
{
    if (standing[stands] < 0) {
        httpasm_upstream_options u;
        int error = 0;
        memset(&u, 0, sizeof u);
        u.members = &member;
        u.member_count = 1;
        u.max_connections = flags & NARROW ? 1 : 0;
        u.flags = HTTPASM_UPSTREAM_FAIL_FAST | (flags & ONE_WORKER ? HTTPASM_UPSTREAM_ONE_WORKER : 0);
        u.connect_timeout_ms = u.response_timeout_ms = u.keepalive_ms = 60000;          /* (nothing here ends by its time) */
        struct place *p = &places[made];
        memset(p, 0, sizeof *p);
        p->upstream = httpasm_upstream_create(&u, &error);
        FUZZ_CHECK(p->upstream != NULL, "an upstream cannot be made: %d", error);
        p->stands = stands;
        standing[stands] = made++;
    }
    struct place *p = &places[standing[stands]];
    struct call *call = &calls[sent];
    char target[64];
    *call = (struct call){ .number = standing[stands], .answer = how, .then = then };
    httpasm_request r;
    memset(&r, 0, sizeof r);
    r.method = (const uint8_t *)"GET";
    r.method_length = 3;
    r.target = (const uint8_t *)target;
    r.target_length = (uint32_t)snprintf(target, sizeof target, "/%d/%d/%d/%d", atomic_load(&serial), sent, call->number, how);
    r.authority = (const uint8_t *)"fuzz.test";
    r.authority_length = 9;
    p->last = sent++;
    atomic_fetch_add(&left, 1);
    const int posted = httpasm_upstream_post(server, p->upstream, &r, NULL, 0, done, call);
    FUZZ_CHECK(posted == 0, "the post of %d: %d", p->last, posted);
}

/* cancels: the end of a request is asked for, whatever became of it. */
static void cancels(int id)
{
    atomic_store(&calls[id].cancelled, 1);
    FUZZ_CHECK(httpasm_upstream_cancel(server, &calls[id]) == 0, "request %d cannot be cancelled", id);
}

/* ends_soon: waits for the end of a request that was cancelled. Without the gate, which its done() takes. */
static void ends_soon(int id)
{
    for (const uint64_t until = now() + 2000; !atomic_load(&calls[id].ended); usleep(20))
        FUZZ_CHECK(now() < until, "request %d was cancelled, and goes on", id);
}

/* asks: whether an upstream says that it is in use while its last request is under way: one that has not ended behind the question had not before it, either. */
static void asks(struct place *p)
{
    const int in_use = httpasm_upstream_in_use(p->upstream);
    const int id = p->last;
    FUZZ_CHECK(in_use != 0 || atomic_load(&calls[id].ended), "request %d is under way, and its upstream is not in use", id);
}

/* ---- The input's end, and what is judged there. */

/* lets_go: the origin answers what it held back; with all, it holds nothing back from now on either. */
static void lets_go(int all)
{
    const uint64_t one = 1;
    if (all)
        atomic_store(&holding, 0);
    FUZZ_CHECK(write(woken, &one, sizeof one) == sizeof one, "the eventfd");
}

/* wakes_all: every worker has a turn, in which it hears of what nobody told it. */
static void wakes_all(void)
{
    unheard = 0;
    FUZZ_CHECK(httpasm_upstream_retire(server, waker) == 0, "the workers cannot be woken");
}

/* settles: every request ends; then what each upstream has is what it may have. Without the gate. */
static void settles(void)
{
    struct timespec deadline;
    clock_gettime(CLOCK_REALTIME, &deadline);
    deadline.tv_sec += 4;
    lets_go(1);
    while (atomic_load(&left) > 0)
        while (sem_timedwait(&event, &deadline) != 0)
            FUZZ_CHECK(errno == EINTR, "%d requests never ended within 4 s", atomic_load(&left));
    if (unheard)
        wakes_all();
    const uint64_t until = now() + 3000;
    for (int i = 0; i < made; i++) {
        struct place *p = &places[i];
        for (;;) {                              /* (nobody but this thread sends, retires or gives back now) */
            const int open = atomic_load(&p->open), in_use = p->upstream != NULL && httpasm_upstream_in_use(p->upstream);
            if (in_use == (open > 0) && (open == 0 || (p->upstream != NULL && !p->retired)))
                break;
            FUZZ_CHECK(now() < until, "upstream %d%s has %d connections open, and is%s in use", i, p->upstream == NULL ? ", given back," : p->retired ? ", retired," : "", open, in_use ? "" : " not");
            usleep(50);
        }
    }
    atomic_store(&holding, 1);
}

/* set_up: once: the origin and its thread, and the two clients. */
static void set_up(void)
{
    struct rlimit descriptors;                  /* (both ends of every connection are this process's: without a descriptor a request waits for one) */
    FUZZ_CHECK(getrlimit(RLIMIT_NOFILE, &descriptors) == 0, "the descriptors' limit");
    descriptors.rlim_cur = descriptors.rlim_max;
    FUZZ_CHECK(setrlimit(RLIMIT_NOFILE, &descriptors) == 0 && descriptors.rlim_cur > 3 * CONNECTIONS, "too few descriptors");
    listener = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    woken = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    socklen_t length = sizeof a;
    FUZZ_CHECK(listener >= 0 && bind(listener, (struct sockaddr *)&a, sizeof a) == 0 && listen(listener, CONNECTIONS) == 0
               && getsockname(listener, (struct sockaddr *)&a, &length) == 0, "listen");
    member.address.family = AF_INET;
    member.address.port = ntohs(a.sin_port);
    member.address.address[0] = 127;
    member.address.address[3] = 1;
    httpasm_server_options o;
    memset(&o, 0, sizeof o);
    o.flags = HTTPASM_SERVER_NO_LISTEN;
    for (int several = 0; several < 2; several++) {
        int error = 0;
        o.workers = several ? 3 : 1;
        servers[several] = httpasm_server_create(&o, &error);
        FUZZ_CHECK(servers[several] != NULL && httpasm_server_start(servers[several]) == 0, "the client's server: %d", error);
    }
    httpasm_upstream_options u;
    int error = 0;
    memset(&u, 0, sizeof u);
    u.members = &member;
    u.member_count = 1;
    waker = httpasm_upstream_create(&u, &error);
    FUZZ_CHECK(waker != NULL, "an upstream cannot be made: %d", error);
    sem_init(&event, 0, 0);
    atomic_store(&holding, 1);
    for (int i = 0; i < CONNECTIONS; i++)
        connections[i].fd = -1;
    pthread_t thread;
    FUZZ_CHECK(pthread_create(&thread, NULL, origin_main, NULL) == 0 && pthread_detach(thread) == 0, "the origin's thread");
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static int ready;
    if (!ready) {
        set_up();
        ready = 1;
    }
    if (size < 2 || size > FUZZ_MAX)
        return 0;
    flags = data[0];
    server = servers[(flags & SEVERAL) != 0];
    made = sent = 0;
    for (int i = 0; i < STANDS; i++)
        standing[i] = -1;
    size_t at = 1;
    for (int step = 0; step < STEPS && at < size; step++) {
        const int stands = data[at] & 31, what = data[at] >> 5;
        at++;
        if (what == 7) {
            if ((stands & 3) == 0)
                usleep(200);
            else if ((stands & 3) == 1)
                lets_go(0);
            else
                settles();
            continue;
        }
        pthread_mutex_lock(&gate);
        struct place *p = standing[stands] >= 0 ? &places[standing[stands]] : NULL;
        int cancelled = -1;                     /* the request whose end is waited for */
        if (what <= 2) {
            const uint8_t how = at < size ? data[at++] : 0;
            sends(stands, (enum answer)(how & 7), (enum then)(how >> 3 & 3));
            p = &places[standing[stands]];
            if (how & 32)
                cancels(p->last);
            if ((how & 96) == 96)
                cancelled = p->last;
        } else if (p != NULL && what == 3) {
            cancels(p->last);
            if (stands & 1)
                cancelled = p->last;
        } else if (p != NULL && what == 4) {
            retires(p, 1);
        } else if (p != NULL && what == 5) {
            retires(p, 0);
        } else if (p != NULL) {
            gives_back(p);
        }
        if (p != NULL && p->upstream != NULL)
            asks(p);
        pthread_mutex_unlock(&gate);
        if (cancelled >= 0)
            ends_soon(cancelled);
    }
    settles();
    pthread_mutex_lock(&gate);
    for (int i = 0; i < made; i++)
        gives_back(&places[i]);
    pthread_mutex_unlock(&gate);
    wakes_all();
    for (const uint64_t until = now() + 3000; atomic_load(&everything) > 0; usleep(50))
        FUZZ_CHECK(now() < until, "%d connections are open, and every upstream was given back", atomic_load(&everything));
    while (sem_trywait(&event) == 0)
        ;                                       /* (what settles() did not wait for) */
    atomic_fetch_add(&serial, 1);               /* (here, where no connection is open: the origin's thread compares it) */
    return 0;
}
