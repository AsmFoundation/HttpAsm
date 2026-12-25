/*
 * pinned.c - fuzzes a connection that one caller keeps between its messages (pinned.asm: M5's client, C5; httpasm.h, "Pinned connections"), as NTLM
 * and Negotiate need it, against an origin that says whatever the input says. The client: a server of one worker, or of three, that never listens, and an
 * upstream to a thread of this process. A caller sends up to four messages, each after the answer to the one before and naming the connection that this
 * answer named; somebody else's requests go beside them. With three workers a post goes for a connection that idles, whichever has it (idle.asm), and never
 * for one that waits for its caller.
 *
 * What an authenticated connection says it says in its user's name. So, for every input:
 *   - a message that names a connection comes over that one, right behind the message whose answer named it, once or not at all; not at all when the
 *     connection was given back, or closed, before;
 *   - nobody else's request comes over a connection that waits for its caller, and nobody's over one that its caller closed;
 *   - a connection waits only after a 401 or a 407 in whose octets one of the two schemes stands, or after any other answer with a token behind
 *     one's name: the server's last word;
 *   - -ENOTCONN is told of a message that names a connection, and only where nothing of it came; and -EBUSY never, for nobody here names a connection before
 *     its answer is whole;
 *   - done() - or a streamed answer's last call - comes once for each request, within 4 s, and every connection is closed by the client once the origin ended
 *     its side.
 *
 * The input. Its first octet: 1, the callers' answers are streamed; 2, their messages have content; 4, held for a 100 (Continue); 8, somebody else's
 * request beside each message; 16, a pool of one connection; 32, the next message is sent from inside the callback that ended the last; 64, what a caller
 * would give back it closes instead; 128, the client has three workers. The second: two bits for each answer that names a connection: 0, the next message names it; 1, it is given back
 * first, and the next message names it all the same; 2, it is forgotten, and the next message goes anywhere (in a pool of one connection there would be
 * nowhere: 1 then); 3, two messages name it at once. The rest is what the origin says: a piece for each message as its head is there, and
 * one more once its content is. A piece ends with 0xFE and an octet: 0, the connection stays; 1, it ends (FIN); 2, a reset. 0xFE and 3: a pause, and the
 * piece goes on. An answer that is not whole when its piece ended, and does not end within MESSAGE_MS, is ended by the origin's FIN.
 */
#define _GNU_SOURCE                     /* accept4, strcasestr */
#include "streamed.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <semaphore.h>
#include <stdatomic.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

/* MESSAGE_MS: how long an answer may stand unfinished before the origin gives it up. A slow machine's client that needs longer for a whole one hears the FIN
 * behind it, which changes what it does, but no judgment. */
#define MESSAGE_MS 6

/* The requests of one input by their number, which their target says ("/7"): the caller's messages, the second one that names the same connection as each of
 * them, and somebody else's. */
enum { STEPS = 4, DOUBLES = STEPS, STRANGERS = 2 * STEPS, IDS = 3 * STEPS };
enum { STREAMED = 1, CONTENT = 2, HELD = 4, BESIDE = 8, NARROW = 16, INSIDE = 32, CLOSES = 64, SEVERAL = 128 };         /* the first octet's bits */
enum { NAMES, GIVES_BACK, FORGETS, TWICE };                                             /* the second's */

static httpasm_server *servers[2], *server;     /* one worker, three workers; and the input's */
static httpasm_upstream *upstreams[2][2];       /* each server's own two, for servers that share one share its counts of idle connections; [1]: a pool of one connection */

/* ---- The input in flight. */

static uint8_t flags, choices;
enum { NAMED = 1, TOKEN = 2 };
static int offered;                             /* whether one of the two schemes stands anywhere in what the origin says, and what may be a token behind one: an answer may be read from octets said behind the last one */

/* What the origin says to each of the caller's messages: as its head is there, and as its content is. */
static struct piece {
    const uint8_t *octets;
    size_t length;
} pieces[STEPS * 2][2];

/* A request, from its post to its end. */
static struct call {
    _Atomic int posted;
    _Atomic int ended;                          /* its final callback came */
    int error, status;                          /* written before ended is */
    uint64_t number;                            /* the connection its answer named, or 0; before told is set */
    _Atomic int names;                          /* the request whose answer named the connection that this one names; -1: none. Before it is posted */
    _Atomic int told;                           /* its answer pinned the connection it came over */
    _Atomic int released;                       /* that connection may be anybody's again: set before it is given back */
    _Atomic int closed;                         /* it may be nobody's: set before it is closed */
    _Atomic int came;                           /* how often it came to the origin */
    httpasm_upstream_stream *stream;            /* a streamed answer's body on its way: the worker's alone */
} calls[IDS];
static sem_t event;                             /* a call ended, or the caller has no more to send */

/* ---- The origin. */

static int listener;
static int woken;                               /* an eventfd: every call ended, so no connection may live on */

/* A connection as the origin sees it. */
static struct connection {
    int fd;                                     /* -1: none */
    uint8_t heard[8192];                        /* the client's octets that no message was made of yet */
    size_t length;
    size_t owed;                                /* of the last message's content, still to come */
    int last;                                   /* the last message, or -1 */
    int ended;                                  /* the origin's side is */
    uint64_t due;                               /* CLOCK_MONOTONIC ms: when an answer that is still not whole is given up; 0: nothing said */
} connections[32];

/* now: CLOCK_MONOTONIC in milliseconds. */
static uint64_t now(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000 + (uint64_t)t.tv_nsec / 1000000;
}

/* leave: the origin's end of a connection closes, by a reset when hard. */
static void leave(struct connection *c, int hard)
{
    struct linger at_once = { 1, 0 };
    if (hard)
        setsockopt(c->fd, SOL_SOCKET, SO_LINGER, &at_once, sizeof at_once);
    close(c->fd);
    c->fd = -1;
}

/* say: a piece of the input to the client, as its marks have it. */
static void say(struct connection *c, const struct piece *p)
{
    size_t from = 0;
    c->due = now() + MESSAGE_MS;
    for (size_t i = 0; i <= p->length; i++) {
        const int mark = i + 1 < p->length && p->octets[i] == 0xFE && p->octets[i + 1] <= 3 ? p->octets[i + 1] : -1;
        if (i < p->length && mark < 0)
            continue;
        if (i > from)
            (void)!send(c->fd, p->octets + from, i - from, MSG_NOSIGNAL);       /* (the client is gone: hear says so) */
        from = i + 2;
        if (mark == 3) {
            usleep(200);
            i++;
        } else if (mark == 2) {
            leave(c, 1);
            return;
        } else if (mark == 1) {
            shutdown(c->fd, SHUT_WR);
            c->ended = 1;
            return;
        } else {
            return;
        }
    }
}

/* arrives: a message's head is whole: whether it may be here is judged, and it is answered. id: which; content: the octets of its content. */
static void arrives(struct connection *c, int id, size_t content)
{
    static const struct piece kind = { (const uint8_t *)"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\ns", 39 };
    const int before = c->last, names = atomic_load(&calls[id].names);
    FUZZ_CHECK(atomic_load(&calls[id].posted), "request %d came, and nobody sent it", id);
    const int times = atomic_fetch_add(&calls[id].came, 1) + 1;
    if (names >= 0) {
        FUZZ_CHECK(before == names, "message %d names the connection of %d's answer, and came behind %d", id, names, before);
        FUZZ_CHECK(times == 1, "message %d, which names a connection, came %d times", id, times);
        FUZZ_CHECK(!atomic_load(&calls[names].released) && !atomic_load(&calls[names].closed), "message %d came over the connection of %d's answer, whose caller had let go of it", id, names);
    } else if (before >= 0) {
        FUZZ_CHECK(!atomic_load(&calls[before].told) || atomic_load(&calls[before].released), "request %d came over the connection that %d's answer named", id, before);
    }
    c->last = id;
    c->owed = content;
    say(c, id >= STRANGERS ? &kind : &pieces[id][0]);
}

/* number: the decimal digits behind name in the head[0..n), or -1. */
static long number(const char *head, const char *name)
{
    const char *p = strcasestr(head, name);
    return p == NULL ? -1 : strtol(p + strlen(name), NULL, 10);
}

/* hears: the client's octets on a connection that has some, or its end. */
static void hears(struct connection *c)
{
    ssize_t n = recv(c->fd, c->heard + c->length, sizeof c->heard - 1 - c->length, 0);
    if (n <= 0) {
        leave(c, 0);
        return;
    }
    c->length += (size_t)n;
    while (c->fd >= 0 && c->length > 0) {
        if (c->owed > 0) {
            const size_t taken = c->owed < c->length ? c->owed : c->length;
            c->owed -= taken;
            c->length -= taken;
            memmove(c->heard, c->heard + taken, c->length);
            if (c->owed == 0 && c->last < STRANGERS && !c->ended)
                say(c, &pieces[c->last][1]);
            continue;
        }
        c->heard[c->length] = 0;
        char *head = (char *)c->heard, *end = strstr(head, "\r\n\r\n");
        if (end == NULL) {
            FUZZ_CHECK(c->length < sizeof c->heard - 1, "a head without an end");
            return;
        }
        end[2] = 0;                             /* (the head is read as a string, up to here) */
        const size_t octets = (size_t)(end + 4 - head);
        const long id = number(head, " /"), content = number(head, "\r\nContent-Length: ");
        FUZZ_CHECK(id >= 0 && id < IDS, "a head that nobody sent: %.40s", head);
        c->length -= octets;
        memmove(c->heard, c->heard + octets, c->length);
        if (!c->ended) {
            arrives(c, (int)id, content > 0 ? (size_t)content : 0);
        } else {                                /* (sent before the origin's end was heard: it came, and nothing answers it) */
            atomic_fetch_add(&calls[id].came, 1);
            c->owed = content > 0 ? (size_t)content : 0;
        }
    }
}

/* origin_main: the origin's thread: connections served until every call ended; then its side of each ends, and the client has to close it. */
static void *origin_main(void *unused)
{
    (void)unused;
    uint64_t over = 0;
    for (;;) {
        struct pollfd p[2 + sizeof connections / sizeof connections[0]];
        const int most = sizeof connections / sizeof connections[0];
        int open = 0, wait = -1;
        const uint64_t at = now();
        p[0] = (struct pollfd){ listener, POLLIN, 0 };
        p[1] = (struct pollfd){ over ? -1 : woken, POLLIN, 0 };
        for (int i = 0; i < most; i++) {
            struct connection *c = &connections[i];
            p[2 + i] = (struct pollfd){ c->fd, POLLIN, 0 };                     /* (-1: passed over) */
            if (c->fd < 0)
                continue;
            open++;
            if (c->due != 0 && !c->ended && (c->last < 0 || !atomic_load(&calls[c->last].ended))) {
                const int left = c->due > at ? (int)(c->due - at) : 0;
                wait = wait < 0 || left < wait ? left : wait;
            }
        }
        if (over != 0) {
            FUZZ_CHECK(open == 0 || at < over + 3000, "%d connections the client never closed", open);
            wait = open == 0 ? 0 : 100;
        }
        const int ready = poll(p, (nfds_t)(2 + most), wait);
        if (ready == 0 && over != 0 && open == 0)
            return NULL;                        /* nobody is left, and nobody comes */
        if (ready > 0 && p[0].revents != 0) {
            const int fd = accept4(listener, NULL, NULL, SOCK_CLOEXEC);
            const int one = 1;
            int i = 0;
            while (i < most && connections[i].fd >= 0)
                i++;
            FUZZ_CHECK(i < most, "more connections than requests");
            if (fd >= 0) {
                setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
                connections[i] = (struct connection){ .fd = fd, .last = -1, .ended = over != 0 };
                if (over != 0)
                    shutdown(fd, SHUT_WR);
            }
        }
        if (ready > 0 && p[1].revents != 0) {
            over = now();
            for (int i = 0; i < most; i++)
                if (connections[i].fd >= 0)
                    shutdown(connections[i].fd, SHUT_WR), connections[i].ended = 1;
        }
        for (int i = 0; i < most; i++) {
            struct connection *c = &connections[i];
            if (c->fd >= 0 && c->fd == p[2 + i].fd && p[2 + i].revents != 0)
                hears(c);
            if (c->fd >= 0 && c->due != 0 && !c->ended && now() >= c->due && (c->last < 0 || !atomic_load(&calls[c->last].ended))) {
                shutdown(c->fd, SHUT_WR);
                c->ended = 1;
            }
        }
    }
}

/* ---- The callers. */

static void goes_on(int id);

/* gives_back: the connection that request id's answer named is anybody's again, or closes. */
static void gives_back(int id)
{
    int (*const lets_go)(httpasm_server *, uint64_t) = flags & CLOSES ? httpasm_upstream_unpin_close : httpasm_upstream_unpin;
    atomic_store(flags & CLOSES ? &calls[id].closed : &calls[id].released, 1);
    FUZZ_CHECK(lets_go(server, calls[id].number) == 0, "nobody lets go of the connection of %d's answer", id);
}

/* ends: a request's end: a message's leads to the next one, here - inside the callback, before anybody hears of the end - or on the thread that waits. */
static void ends(struct call *call, int error)
{
    const int id = (int)(call - calls);
    FUZZ_CHECK(!atomic_load(&call->ended), "request %d ended twice", id);
    call->error = error;
    if (id < STEPS && (flags & INSIDE))
        goes_on(id);
    else if (id >= DOUBLES && atomic_load(&call->told))
        gives_back(id);                         /* (nobody follows it) */
    atomic_store(&call->ended, 1);
    sem_post(&event);
}

/* hears_head: what an answer's head says of its connection: judged against what the origin said, and kept. */
static void hears_head(struct call *call, const httpasm_client_response *response)
{
    const int id = (int)(call - calls);
    call->status = response->head.status;
    call->number = response->head.connection;
    if (call->number == 0)
        return;
    FUZZ_CHECK(id < STRANGERS, "somebody else's answer pins its connection");
    FUZZ_CHECK(offered & (call->status == 401 || call->status == 407 ? NAMED : TOKEN), "a %d pins its connection, and the origin said nothing for it", call->status);
    atomic_store(&call->told, 1);
}

/* done: a whole answer, or none. */
static void done(void *context, httpasm_exchange *exchange, const httpasm_client_response *response, int error)
{
    (void)exchange;
    if (response != NULL)
        hears_head(context, response);
    ends(context, error);
}

/* head: a streamed answer's: whole with it, or its body on its way. */
static void head(void *context, httpasm_upstream_stream *stream, const httpasm_client_response *response, int error)
{
    if (response != NULL)
        hears_head(context, response);
    ((struct call *)context)->stream = stream;
    if (stream == NULL)
        ends(context, error);
}

/* body: a streamed answer's: its last call ends the request, with the trailers that a chunked one may have, whose texts lie in the connection's input. */
static int body(void *context, const uint8_t *octets, size_t length, int status)
{
    (void)octets;
    (void)length;
    take_trailers(((const struct call *)context)->stream, status, NULL);
    if (status != 0)
        ends(context, status == 1 ? 0 : status);
    return 0;
}

/* sends: posts request id; names: the message whose answer named the connection it is for, or -1. */
static void sends(int id, int names)
{
    static const uint8_t content[3000];
    char target[8];
    const int message = id < STRANGERS, bears = message && (flags & CONTENT);
    httpasm_request r;
    memset(&r, 0, sizeof r);
    r.method = (const uint8_t *)(bears ? "POST" : "GET");
    r.method_length = bears ? 4 : 3;
    r.target = (const uint8_t *)target;
    r.target_length = (uint32_t)snprintf(target, sizeof target, "/%d", id);
    r.authority = (const uint8_t *)"fuzz.test";
    r.authority_length = 9;
    r.flags = message ? HTTPASM_REQUEST_PIN | (bears && (flags & HELD) ? HTTPASM_REQUEST_EXPECT_CONTINUE : 0) : 0;
    r.connection = names >= 0 ? calls[names].number : 0;
    struct call *call = &calls[id];
    atomic_store(&call->names, names);
    atomic_store(&call->posted, 1);
    httpasm_upstream *upstream = upstreams[(flags & SEVERAL) != 0][(flags & NARROW) != 0];
    const int posted = message && (flags & STREAMED)
                       ? httpasm_upstream_post_streamed(server, upstream, &r, bears ? content : NULL, bears ? sizeof content : 0, 0, head, body, call)
                       : httpasm_upstream_post(server, upstream, &r, bears ? content : NULL, bears ? sizeof content : 0, done, call);
    FUZZ_CHECK(posted == 0, "the post of %d: %d", id, posted);
}

/* goes_on: message id ended: what its caller does then, and the next message, if there is one. */
static void goes_on(int id)
{
    const int told = atomic_load(&calls[id].told), pinned = told && calls[id].error == 0;
    int choice = choices >> 2 * id & 3;
    if (choice == FORGETS && (flags & NARROW))
        choice = GIVES_BACK;
    if (told && (choice == GIVES_BACK || !pinned || id + 1 == STEPS))
        gives_back(id);
    if (id + 1 == STEPS || calls[id].error != 0)
        return;
    const int names = pinned && choice != FORGETS ? id : -1;
    if (flags & BESIDE)
        sends(STRANGERS + id + 1, -1);
    sends(id + 1, names);
    if (names >= 0 && choice == TWICE)
        sends(DOUBLES + id + 1, names);
}

/* set_up: once: the listener, the two clients, an upstream with room and one without for each. */
static void set_up(void)
{
    listener = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    woken = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    socklen_t length = sizeof a;
    FUZZ_CHECK(listener >= 0 && bind(listener, (struct sockaddr *)&a, sizeof a) == 0 && listen(listener, 16) == 0
               && getsockname(listener, (struct sockaddr *)&a, &length) == 0, "listen");
    httpasm_server_options o;
    memset(&o, 0, sizeof o);
    o.flags = HTTPASM_SERVER_NO_LISTEN;
    int error = 0;
    for (int several = 0; several < 2; several++) {
        o.workers = several ? 3 : 1;
        servers[several] = httpasm_server_create(&o, &error);
        FUZZ_CHECK(servers[several] != NULL && httpasm_server_start(servers[several]) == 0, "the client's server: %d", error);
    }
    for (int which = 0; which < 4; which++) {
        const int several = which >> 1, narrow = which & 1;
        httpasm_upstream_member member;
        memset(&member, 0, sizeof member);
        member.address.family = AF_INET;
        member.address.port = ntohs(a.sin_port);
        member.address.address[0] = 127;
        member.address.address[3] = 1;
        httpasm_upstream_options u;
        memset(&u, 0, sizeof u);
        u.members = &member;
        u.member_count = 1;
        u.max_connections = narrow ? 1 : 0;
        u.flags = HTTPASM_UPSTREAM_FAIL_FAST;
        u.connect_timeout_ms = u.response_timeout_ms = u.expect_timeout_ms = 3000;      /* (nothing waits for them: the origin ends what goes no further) */
        upstreams[several][narrow] = httpasm_upstream_create(&u, &error);
        FUZZ_CHECK(upstreams[several][narrow] != NULL, "the upstream: %d", error);
    }
    sem_init(&event, 0, 0);
    for (size_t i = 0; i < sizeof connections / sizeof connections[0]; i++)
        connections[i].fd = -1;
}

/* offers: whether "NTLM" or "Negotiate", in any case, stands in octets[0..n) (NAMED), and whitespace, a fold's too, and an octet that a token may have behind
 * one of them (TOKEN); the marks of a pause in it passed over. */
static int offers(const uint8_t *octets, size_t n)
{
    static const char *const names[2] = { "ntlm", "negotiate" };
    int found = 0;
    for (int which = 0; which < 2; which++)
        for (size_t i = 0; i < n; i++) {
            size_t k = 0, at = i;
            for (; at < n && names[which][k] != 0; at++) {
                if (octets[at] == 0xFE && at + 1 < n && octets[at + 1] == 3)
                    at++;
                else if ((octets[at] | 0x20) == names[which][k])
                    k++;
                else
                    break;
            }
            if (names[which][k] != 0)
                continue;
            found |= NAMED;
            int spaces = 0;
            for (; at < n; at++) {
                if (octets[at] == 0xFE && at + 1 < n && octets[at + 1] == 3)
                    at++;
                else if (octets[at] == ' ' || octets[at] == '\t' || octets[at] == '\r' || octets[at] == '\n')
                    spaces++;
                else
                    break;
            }
            if (spaces > 0 && at < n && octets[at] != 0 && strchr("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~+/", octets[at]) != NULL)
                found |= TOKEN;
        }
    return found;
}

/* waits: until every request that was posted has ended. */
static void waits(void)
{
    struct timespec deadline;
    clock_gettime(CLOCK_REALTIME, &deadline);
    deadline.tv_sec += 4;
    for (int moved[STEPS] = { 0 };;) {
        int left = 0, more = 0;
        for (int id = 0; id < IDS; id++) {
            if (!atomic_load(&calls[id].posted))
                continue;
            if (!atomic_load(&calls[id].ended)) {
                left++;
            } else if (id < STEPS && !(flags & INSIDE) && !moved[id]) {
                more = moved[id] = 1;
                goes_on(id);
            }
        }
        if (more)
            continue;                           /* (what it sent is among them now) */
        if (left == 0)
            return;
        while (sem_timedwait(&event, &deadline) != 0)
            FUZZ_CHECK(errno == EINTR, "a request never ended within 4 s");
    }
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
    choices = data[1];
    offered = offers(data + 2, size - 2);
    memset(pieces, 0, sizeof pieces);
    /* The pieces in the messages' order: each one's head's, and its content's where it has any; a message that names a connection beside another has the other's. */
    size_t at = 2;
    for (int id = 0; id < STEPS; id++)
        for (int i = 0; i < (flags & CONTENT ? 2 : 1); i++) {
            const size_t from = at;
            while (at < size && !(data[at] == 0xFE && at + 1 < size && data[at + 1] <= 2))
                at++;
            at = at < size ? at + 2 : size;
            pieces[id][i] = (struct piece){ data + from, at - from };
            pieces[DOUBLES + id][i] = pieces[id][i];
        }
    for (int id = 0; id < IDS; id++) {
        struct call *call = &calls[id];
        atomic_store(&call->posted, 0);
        atomic_store(&call->ended, 0);
        atomic_store(&call->told, 0);
        atomic_store(&call->released, 0);
        atomic_store(&call->closed, 0);
        atomic_store(&call->came, 0);
        atomic_store(&call->names, -1);
        call->error = call->status = 0;
        call->number = 0;
    }
    pthread_t thread;
    FUZZ_CHECK(pthread_create(&thread, NULL, origin_main, NULL) == 0, "the origin's thread");
    if (flags & BESIDE)
        sends(STRANGERS, -1);
    sends(0, -1);
    waits();
    uint64_t one = 1;
    FUZZ_CHECK(write(woken, &one, sizeof one) == sizeof one, "the eventfd");
    pthread_join(thread, NULL);
    FUZZ_CHECK(read(woken, &one, sizeof one) == sizeof one, "the eventfd");
    while (sem_trywait(&event) == 0)
        ;                                       /* (what waits() did not wait for) */
    for (int id = 0; id < IDS; id++) {
        const struct call *call = &calls[id];
        if (!atomic_load(&call->posted))
            continue;
        const int came = atomic_load(&call->came), names = atomic_load(&call->names);
        FUZZ_CHECK(call->error != -ENOTCONN || (names >= 0 && came == 0), "request %d hears that nothing was sent: it names %d, and came %d times", id, names, came);
        FUZZ_CHECK(call->error != -EBUSY, "request %d hears that the answer it follows is not whole", id);
    }
    return 0;
}
