/*
 * tunnel.c - fuzzes the upstream client's way through a proxy (tunnel.asm: M5's client, C5) end to end, against a proxy that says
 * whatever the input says: a thread of this process accepts the client's connections and answers each of its messages - a CONNECT, SOCKS'
 * greeting, credentials and request, then the request that went into the tunnel - with the input's next octets. The client: a server of one
 * worker that never listens, an upstream for each way there is, one GET posted to one of them.
 *
 * A client that takes a refusal for a grant sends its caller's request, cookies and all, to a proxy that would not have it; one that says
 * "nothing was sent" when something was has its caller send it twice. So, for every input:
 *   - every message the proxy is sent before the tunnel stands is the one that is due, octet for octet, as this file writes it from RFC 9110
 *     9.3.6, RFC 1928, RFC 1929 and SOCKS4.protocol; nothing else comes before it, or with it;
 *   - the request comes only over a connection whose last answer grants it, as this file's own reading of that answer has it (granted);
 *   - an error with HTTPASM_ERROR_PROXY in it: no request came to the proxy at all, but one that an HTTP/2 origin said it had not processed (disowned), for
 *     that one may go again, by a way that fails; an answer, or an error without it: a tunnel was granted
 *     (but where the proxy reads the requests itself, and where this program cancelled) - whatever the error says then is the origin's;
 *   - on_tunnel hears each refusal's status as this file reads it, is asked once a CONNECT, 16 times a dial at most, and first with none; each
 *     call after that names the question before it, and each CONNECT has the value that its own question was answered with; and once it hears how the way
 *     ended: with a 2xx only when one was said. When it refuses the tunnel that opened, no request comes, and the error says so;
 *   - on_tunnel hears of one dial, and of one more for each of two things: an HTTP/2 origin's word that it did not process the request (disowned), and a tunnel that the
 *     proxy reset behind its grant, with nothing of the request heard (broken): the client's first write may meet that reset, and a request that never left goes again;
 *   - done() comes once, and never because a window of the client's passed (WINDOW_MS): the proxy ends its side of every connection, and the client has
 *     to see that; and every connection is closed by the client then;
 *   - an answer's status is the one the proxy sent (HTTP/1.1's), and a request that the proxy reads has its credentials once.
 *
 * The input: its first octet chooses the upstream (ways[]) and who answers on_tunnel (0: nobody; 1: the call itself; 2: this program's thread,
 * later; 3: nobody ever, the request is cancelled; its bit 6: no on_tunnel at all; its bit 7: on_tunnel refuses the tunnel that opens). The rest is what the
 * proxy says, cut by 0xFE and an octet: 0 - the client's next message is waited for, MESSAGE_MS at most, for it may be waiting itself; 1 - the connection is
 * ended (FIN), and what follows is for the next; 2 - reset; 3 - a pause, and it goes on; any other: both octets are said. What is left unsaid when the client
 * goes is the next connection's; when the input ends the proxy ends its side.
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
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

/* MESSAGE_MS: how long a client that has something to say may take to say it. A slow machine's client that takes longer hears the script's next octets
 * first, which changes what it does, but no judgment: each is made of everything that was said. */
#define MESSAGE_MS 6

/* WINDOW_MS: the client's windows, for its dial and for the answer. Nothing should ever wait so long, and a client that does is a finding; but a machine that others
 * use holds a thread up for seconds (seen: 3), and libFuzzer's own limit for an input is 10 s. SCRIPT_MS: how long the script may pause, all in all: past it the
 * proxy says the rest without a pause, and is done long before a window ends (a script of 558 pauses took 6 s on a loaded machine). */
#define WINDOW_MS 6000
#define SCRIPT_MS 2000

/* ---- The ways: every kind of proxy, with and without credentials. */

struct way {
    httpasm_upstream_proxy_kind kind;
    const char *host;                   /* the origin, as the proxy hears it */
    const char *value;                  /* the options' Proxy-Authorization, or NULL */
    const char *user;                   /* SOCKS' user name or id, or NULL */
    const char *password;
    int h2c;                            /* HTTP/2 in the tunnel, else HTTP/1.1 */
};
static const struct way ways[16] = {
    { HTTPASM_UPSTREAM_PROXY_CONNECT, "origin.test", NULL, NULL, NULL, 0 },
    { HTTPASM_UPSTREAM_PROXY_CONNECT, "[2001:db8::1]", "Basic b3duZXI6b3du", NULL, NULL, 0 },
    { HTTPASM_UPSTREAM_PROXY_CONNECT, "origin.test", NULL, NULL, NULL, 1 },
    { HTTPASM_UPSTREAM_PROXY_CONNECT, "192.0.2.1", "Basic b3duZXI6b3du", NULL, NULL, 1 },
    { HTTPASM_UPSTREAM_PROXY_SOCKS5, "origin.test", NULL, NULL, NULL, 0 },
    { HTTPASM_UPSTREAM_PROXY_SOCKS5, "origin.test", NULL, "user", "password", 0 },
    { HTTPASM_UPSTREAM_PROXY_SOCKS5, "192.0.2.1", NULL, "user", NULL, 0 },
    { HTTPASM_UPSTREAM_PROXY_SOCKS5, "2001:db8::1", NULL, "user", "password", 1 },
    { HTTPASM_UPSTREAM_PROXY_SOCKS4, "192.0.2.1", NULL, NULL, NULL, 0 },
    { HTTPASM_UPSTREAM_PROXY_SOCKS4, "192.0.2.1", NULL, "user", NULL, 1 },
    { HTTPASM_UPSTREAM_PROXY_SOCKS4A, "origin.test", NULL, "user", NULL, 0 },
    { HTTPASM_UPSTREAM_PROXY_SOCKS4A, "origin.test", NULL, NULL, NULL, 1 },
    { HTTPASM_UPSTREAM_PROXY_FORWARD, NULL, NULL, NULL, NULL, 0 },
    { HTTPASM_UPSTREAM_PROXY_FORWARD, NULL, "Basic b3duZXI6b3du", NULL, NULL, 0 },
    { HTTPASM_UPSTREAM_PROXY_CONNECT, "origin.test", NULL, NULL, NULL, 0 },
    { HTTPASM_UPSTREAM_PROXY_SOCKS5, "origin.test", NULL, "u", "p", 0 },
};
enum { ORIGIN_PORT = 8443 };

/* Who answers on_tunnel. */
enum { NOBODY, AT_ONCE, LATER, NEVER };

static httpasm_server *server;
static httpasm_upstream *upstreams[16][2];      /* [1]: with on_tunnel set */

/* ---- The input in flight. */

static const struct way *way;
static int answers;                             /* who answers on_tunnel */
static const uint8_t *script;                   /* what the proxy says, and how far it is */
static size_t script_length, script_at;
static struct timespec began;                   /* when the input did */

static sem_t event;                             /* done() came, or on_tunnel asks this program's thread */
static _Atomic int done_calls;
static int done_error, done_status;
static _Atomic uint64_t question;               /* the number on_tunnel waits for, LATER and NEVER; 0: none */

/* Written by the worker (on_tunnel) before the CONNECT that it is about leaves, read by the proxy's thread after that CONNECT came: the socket
 * between them orders it. */
static _Atomic int asked;                       /* on_tunnel's questions for this input */
static _Atomic int dials;                       /* the dials they were for: one, and one more each time an HTTP/2 origin did not process the request (disowned) or a
                                                 * tunnel broke before the request had left (broken) */
static int asked_in_dial;                       /* those of the dial that is on its way: the worker's alone */
static uint64_t last_question;                  /* the last one's number, the worker's alone; 0: none, or the way was told to be over */
static _Atomic int told;                        /* how often it was */
static _Atomic int turned_away;                 /* whether on_tunnel refused the tunnel that opened (bit 7) */
static _Atomic int valued;                      /* whether the CONNECT that is due carries a question's value, "Basic q<n>" (value_of) */

/* Written by the proxy's thread before the octets that lead to the reading leave. */
static _Atomic int refused_status;              /* the status that the proxy last said whole, as this file reads it */
static _Atomic uint64_t heads[16];              /* a bit for each status below 1024 that a final head has, wherever in what the proxy said it begins (mark_heads) */
static _Atomic int several;                     /* the proxy said more than one of those before the client's next message was heard: which answers what is a matter of
                                                 * time, for a client that is slow to speak hears the script's next octets first (MESSAGE_MS) */
static _Atomic int requests;                    /* requests that came to the proxy (not CONNECTs) */
static _Atomic int answered_status;             /* what the proxy's answer to the last one says, as this file reads it */
static _Atomic int opened;                      /* whether anything the proxy said may have opened a tunnel (mark_heads, grants) */
static _Atomic int unprocessed;                 /* whether anything said may be an HTTP/2 origin's word that it did not process the request (disowned) */
static _Atomic int unsure;                      /* the proxy talked on behind a refusal: which octets answer what this file cannot say any more, so no status is
                                                 * compared */
static int unclosed;                            /* connections the client left open: the proxy's thread's, read once it ended */
static int deaf;                                /* whether the proxy reset a connection: a request may have been on its way to it then, which nobody heard. The same thread's */
static int broken;                              /* connections that the proxy reset behind a grant, and heard nothing of a request on. The client reads the grant and writes its
                                                 * request, and which comes first there, that write or the reset, is a matter of microseconds: what never left goes again. The
                                                 * same thread's */
static int question_heard;                      /* the question whose value the last CONNECT had that the proxy heard whole, on any connection; 0: none. The same thread's */

/* ---- This file's own reading of what the proxy said. */

/* GRANTED, REFUSED, and neither yet: what an answer says. */
enum { UNSAID, GRANTED, REFUSED };

/* empty_line: where the first empty line that begins at or after from in said[0..n) ends; 0: none is whole. A line ends at LF, a CR before it dropped, as RFC
 * 9112 2.2 lets a recipient read it. */
static size_t empty_line(const uint8_t *said, size_t n, size_t from)
{
    for (size_t i = from; i + 1 < n; i++)
        if (said[i] == '\n' && (said[i + 1] == '\n' || (said[i + 1] == '\r' && i + 2 < n && said[i + 2] == '\n')))
            return said[i + 1] == '\n' ? i + 2 : i + 3;
    return 0;
}

/* status_of: the status in a status line of 12 octets or more. interim: whether one is an interim answer's, which another follows. */
static int status_of(const uint8_t *line) { return (line[9] - '0') * 100 + (line[10] - '0') * 10 + (line[11] - '0'); }
static int interim(int status) { return status >= 100 && status <= 199 && status != 101; }

/* status_read: the answer's status, interim heads passed over, from said[0..n): *status set, and where its head ends returned; 0 when no head is whole. */
static size_t status_read(const uint8_t *said, size_t n, int *status)
{
    size_t at = 0;
    for (;;) {
        const size_t end = empty_line(said, n, at);
        if (end == 0)
            return 0;
        size_t line = at;                       /* (an empty line before a status line is passed over, as a recipient may) */
        while (line < end && (said[line] == '\r' || said[line] == '\n'))
            line++;
        if (end - line < 12 || memcmp(said + line, "HTTP/1.", 7) != 0) {
            *status = -1;
            return end;
        }
        *status = status_of(said + line);
        if (!interim(*status))
            return end;
        at = end;
    }
}

/* granted: whether what the proxy said since the client's last message lets the request go: said[0..n), step the SOCKS message it answers (0 the
 * greeting, 1 the credentials, 2 the request). *status: CONNECT's refusal. */
static int granted(const uint8_t *said, size_t n, int step, int *status)
{
    *status = 0;
    switch (way->kind) {
    case HTTPASM_UPSTREAM_PROXY_FORWARD:
        return GRANTED;
    case HTTPASM_UPSTREAM_PROXY_CONNECT:
        if (status_read(said, n, status) == 0)
            return UNSAID;
        return *status >= 200 && *status <= 299 ? GRANTED : REFUSED;
    case HTTPASM_UPSTREAM_PROXY_SOCKS5:
        if (n < 2)
            return UNSAID;
        return step == 2 && said[0] == 5 && said[1] == 0 ? GRANTED : REFUSED;
    default:
        if (n < 8)
            return UNSAID;
        return (said[0] == 0 || said[0] == 4) && said[1] == 90 ? GRANTED : REFUSED;
    }
}

/* ---- What the client has to say. */

/* address: the origin as SOCKS writes it, into out: 4 octets, 16, or 0: a name. */
static size_t address(uint8_t *out)
{
    if (inet_pton(AF_INET, way->host, out) == 1)
        return 4;
    return inet_pton(AF_INET6, way->host, out) == 1 ? 16 : 0;
}

/* value_of: the value that question n was answered with, into out. Returns its octets. */
static size_t value_of(char out[32], int n)
{
    return (size_t)snprintf(out, 32, "Basic q%d", n);
}

/* due: the message that is due from the client, into out: a CONNECT, with the value of a question (from 1 on) or the options' (0), or SOCKS' message of step.
 * Returns its octets. */
static size_t due(uint8_t *out, int step, int question_of)
{
    size_t n = 0, host = way->host != NULL ? strlen(way->host) : 0, user = way->user != NULL ? strlen(way->user) : 0,
           password = way->password != NULL ? strlen(way->password) : 0;
    uint8_t binary[16];
    if (way->kind == HTTPASM_UPSTREAM_PROXY_CONNECT) {
        n = (size_t)sprintf((char *)out, "CONNECT %s:%d HTTP/1.1\r\nHost: %s:%d\r\n", way->host, ORIGIN_PORT, way->host, ORIGIN_PORT);
        char answered[32];
        value_of(answered, question_of);
        const char *v = question_of != 0 ? answered : way->value;
        if (v != NULL)
            n += (size_t)sprintf((char *)out + n, "Proxy-Authorization: %s\r\n", v);
        return n + (size_t)sprintf((char *)out + n, "\r\n");
    }
    size_t a = address(binary);
    if (way->kind == HTTPASM_UPSTREAM_PROXY_SOCKS5) {
        out[n++] = step == 1 ? 1 : 5;
        if (step == 0) {
            out[n++] = user != 0 ? 2 : 1;
            out[n++] = 0;
            if (user != 0)
                out[n++] = 2;
            return n;
        }
        if (step == 1) {
            out[n++] = (uint8_t)user;
            memcpy(out + n, way->user != NULL ? way->user : "", user);
            n += user;
            out[n++] = (uint8_t)password;
            memcpy(out + n, way->password != NULL ? way->password : "", password);
            return n + password;
        }
        out[n++] = 1;
        out[n++] = 0;
        out[n++] = a == 4 ? 1 : a == 16 ? 4 : 3;
        if (a == 0) {
            out[n++] = (uint8_t)host;
            memcpy(out + n, way->host, host);
            n += host;
        } else {
            memcpy(out + n, binary, a);
            n += a;
        }
        out[n++] = ORIGIN_PORT >> 8;
        out[n++] = ORIGIN_PORT & 255;
        return n;
    }
    out[n++] = 4;
    out[n++] = 1;
    out[n++] = ORIGIN_PORT >> 8;
    out[n++] = ORIGIN_PORT & 255;
    if (a == 4)
        memcpy(out + n, binary, 4);
    else
        memcpy(out + n, "\0\0\0\1", 4);
    n += 4;
    memcpy(out + n, way->user != NULL ? way->user : "", user);
    n += user;
    out[n++] = 0;
    if (a == 0) {
        memcpy(out + n, way->host, host);
        n += host;
        out[n++] = 0;
    }
    return n;
}

/* the_request: the beginning of the request that goes into the tunnel, or to a proxy that reads it. */
static size_t the_request(uint8_t *out)
{
    if (way->h2c)
        return (size_t)sprintf((char *)out, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
    return (size_t)sprintf((char *)out, "GET %s/x HTTP/1.1\r\nHost: fuzz.test\r\n",
                           way->kind == HTTPASM_UPSTREAM_PROXY_FORWARD ? "http://fuzz.test" : "");
}

/* answer_length: the octets of the answer that n octets begin with, whole or not: CONNECT's head (what a refusal's content is stays unread here), SOCKS'
 * answer to the message of step. */
static size_t answer_length(const uint8_t *said, size_t n, int step)
{
    int status;
    if (way->kind == HTTPASM_UPSTREAM_PROXY_CONNECT)
        return status_read(said, n, &status);
    if (way->kind != HTTPASM_UPSTREAM_PROXY_SOCKS5)
        return 8;
    if (step < 2)
        return 2;
    return n < 5 ? 10 : said[3] == 4 ? 22 : said[3] == 3 ? 7u + said[4] : 10;
}

/* granted_within: whether a whole head that opens a tunnel begins anywhere in said[0..n): what a CONNECT may have been answered with before it came, when
 * the proxy went on talking behind a refusal. This file cannot tell where that refusal's content ended, so it takes any. */
static int granted_within(const uint8_t *said, size_t n)
{
    for (size_t at = 0, end; (end = empty_line(said, n, at)) != 0; at = end)
        for (size_t i = at; i + 12 <= end; i++)
            if (memcmp(said + i, "HTTP/1.", 7) == 0 && status_of(said + i) >= 200 && status_of(said + i) <= 299)
                return 1;
    return 0;
}

/* goes_on: whether the client may go on after what the proxy said, with no tunnel yet, and SOCKS' message that is due then: step 1 (the
 * credentials, chosen by the proxy among what was offered) or 2 (the request); 0 for CONNECT, whose next is a CONNECT; -1: nothing may come. */
static int goes_on(const uint8_t *said, size_t n, int step)
{
    int status;
    if (way->kind == HTTPASM_UPSTREAM_PROXY_CONNECT)
        return granted(said, n, step, &status) == REFUSED ? 0 : -1;
    if (way->kind != HTTPASM_UPSTREAM_PROXY_SOCKS5 || n < 2)
        return -1;
    if (step == 0)
        return said[0] != 5 ? -1 : said[1] == 0 ? 2 : said[1] == 2 && way->user != NULL ? 1 : -1;
    return step == 1 && said[1] == 0 ? 2 : -1;
}

/* grants: whether what a SOCKS server said, read on from its answer to the message of step, lets a request go: at once, or once the messages came that its
 * later answers are for. A client that hears them all together goes through them as fast as it can speak, and when the connection breaks behind them
 * this thread may never hear that it did. (CONNECT's answers: mark_heads.) */
static int grants(const uint8_t *said, size_t n, int step)
{
    int status;
    for (;;) {
        if (granted(said, n, step, &status) == GRANTED)
            return 1;
        const int next = goes_on(said, n, step);
        const size_t length = answer_length(said, n, step);
        if (next < 0 || length > n)
            return 0;
        said += length;
        n -= length;
        step = next;
    }
}

/* disowned: whether a frame by which an HTTP/2 origin says that it did not process the one request there is (RFC 9113 8.7) begins anywhere in said[0..n): GOAWAY whose
 * last stream is none, or RST_STREAM with REFUSED_STREAM. (At any octet: this file does not follow the frames.) */
static int disowned(const uint8_t *said, size_t n)
{
    for (size_t i = 0; i + 13 <= n; i++) {
        const uint32_t length = (uint32_t)said[i] << 16 | (uint32_t)said[i + 1] << 8 | said[i + 2];
        const uint32_t word = (uint32_t)said[i + 9] << 24 | (uint32_t)said[i + 10] << 16 | (uint32_t)said[i + 11] << 8 | said[i + 12];
        if ((said[i + 3] == 7 && (word & 0x7FFFFFFF) == 0) || (said[i + 3] == 3 && length == 4 && word == 7))
            return 1;
    }
    return 0;
}

/* ---- The proxy. */

static int listener;
static int woken;                               /* an eventfd: done() came, so no connection is waited for any more */

/* heard: the client's octets that no message was made of yet. */
static uint8_t heard[128 * 1024];
static size_t heard_length;

/* hear: waits ms for the client's next octets. Returns 1: some came; 0: it closed, or reset; -1: nothing came. */
static int hear(int fd, int ms)
{
    struct pollfd p = { fd, POLLIN, 0 };
    if (heard_length == sizeof heard)
        heard_length = 0;                       /* (an HTTP/2 connection's frames: nothing here reads them) */
    if (poll(&p, 1, ms) <= 0)
        return -1;
    ssize_t n = recv(fd, heard + heard_length, sizeof heard - heard_length, 0);
    if (n <= 0)
        return 0;
    heard_length += (size_t)n;
    return 1;
}

/* say: octets to the client, whole. Returns 0, or -1: it is gone. */
static int say(int fd, const uint8_t *octets, size_t n)
{
    while (n > 0) {
        ssize_t w = send(fd, octets, n, MSG_NOSIGNAL);
        if (w <= 0)
            return -1;
        octets += w;
        n -= (size_t)w;
    }
    return 0;
}

/* late: whether the script has paused for long enough (SCRIPT_MS). */
static int late(void)
{
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (now.tv_sec - began.tv_sec) * 1000 + (now.tv_nsec - began.tv_nsec) / 1000000 >= SCRIPT_MS;
}

/* A connection as the proxy sees it. */
static struct {
    uint8_t said[FUZZ_MAX + 1];                 /* what it said that no message of the client's followed yet: early octets first, before that message */
    size_t said_length;
    size_t early;                               /* CONNECT: how many of them were said before the last message came: a refusal's content, and what is behind it - answers to
                                                 * messages that were still to come, perhaps */
    size_t marked, looked;                      /* CONNECT: where the last empty line in it ends (mark_heads), and before where no later one begins */
    int finals;                                 /* the final heads up to there */
    int step;                                   /* SOCKS' message that was heard last */
    int spoken;                                 /* whether the client said anything whole yet */
    int question;                               /* the question whose value the last CONNECT on this connection had; 0: none */
    int stands;                                 /* the tunnel, for a request came through it; from the beginning where the proxy reads the requests */
} c;

/* mark_heads: CONNECT: the heads that became whole since it was last called, wherever they begin: each final one's status is marked (heads), and whether it opens a
 * tunnel (opened); with more than one of them there, which answers what is a matter of time (several). Returns whether any head became whole. What it saw it does not look
 * at again: a script says 64 KiB in thousands of pieces, and looking through all of it for each took the harness seconds. */
static int mark_heads(void)
{
    const size_t before = c.marked;
    for (size_t end; (end = empty_line(c.said, c.said_length, c.looked)) != 0; c.marked = c.looked = end) {
        int final = 0;
        for (size_t i = c.marked; i + 12 <= end; i++) {
            if (memcmp(c.said + i, "HTTP/1.", 7) != 0)
                continue;
            const int status = status_of(c.said + i);
            if (interim(status))
                continue;                       /* (the final head behind it is met by itself) */
            final = 1;
            if (status >= 0 && status < 1024)
                atomic_fetch_or(&heads[status / 64], 1ull << (status % 64));
            if (status >= 200 && status <= 299)
                atomic_store(&opened, 1);
            if (i < c.early)
                atomic_store(&several, 1);      /* (begun before the last message: what is behind that is no head by itself) */
        }
        c.finals += final;
    }
    if (c.said_length >= 2 && c.said_length - 2 > c.looked)
        c.looked = c.said_length - 2;
    if (c.finals > 1)
        atomic_store(&several, 1);
    return c.marked != before;
}

/* dropped: the first n octets of what was said are done with. */
static void dropped(size_t n)
{
    memmove(c.said, c.said + n, c.said_length - n);
    c.said_length -= n;
    c.early = c.early > n ? c.early - n : 0;
    c.marked = c.looked = 0;
    c.finals = 0;
    if (way->kind == HTTPASM_UPSTREAM_PROXY_CONNECT)
        (void)mark_heads();
}

/* followed: a whole message came: the answer it follows leaves what was said, and what was said behind that stays for the messages to come. */
static void followed(void)
{
    size_t n = c.spoken ? answer_length(c.said, c.said_length, c.step) : 0;
    dropped(n < c.said_length ? n : c.said_length);
    c.early = c.said_length;
}

/* judged: whether the octets heard are a whole message, and the one that may come now: aborts when they are, or begin, another. Returns 1 when one is whole:
 * taken. */
static int judged(void)
{
    uint8_t request[256], want[1024];
    size_t n = the_request(request), common = heard_length < n ? heard_length : n;
    int status;
    if (heard_length == 0)
        return 0;
    if (c.stands && way->h2c && c.spoken && memcmp(heard, request, common) != 0) {
        heard_length = 0;                       /* the frames behind the preface: not this file's to read */
        return 1;
    }
    if (memcmp(heard, request, common) == 0) {
        /* The request, or its beginning: only once the last answer granted it. */
        if (!c.stands) {
            const size_t early = way->kind == HTTPASM_UPSTREAM_PROXY_CONNECT ? c.early : 0;
            const int behind = c.spoken && granted(c.said + early, c.said_length - early, c.step, &status) == GRANTED;
            FUZZ_CHECK(behind || (c.spoken && early > 0 && granted_within(c.said, c.said_length)),
                       "the request came where the proxy had granted nothing (%zu octets said, step %d)", c.said_length, c.step);
            /* A grant that was said before the last CONNECT came is the one the client reads first: a head behind it is the request's answer then, and a 200 there
             * looks like a grant all the same. Which of the two it was depends on where the refusal's content ended, which this file does not read. */
            if (!behind || granted_within(c.said, early))
                atomic_store(&unsure, 1);
            dropped(early);
            followed();
        }
        c.stands = 1;
        if (common < n)
            return 0;
        if (!way->h2c) {
            size_t end = 0, credentials = 0;
            for (size_t i = 3; i < heard_length && end == 0; i++)
                if (memcmp(heard + i - 3, "\r\n\r\n", 4) == 0)
                    end = i + 1;
            if (end == 0)
                return 0;
            FUZZ_CHECK(end == heard_length, "%zu octets behind a GET", heard_length - end);
            static const char line[] = "\r\nProxy-Authorization: ";
            for (size_t i = 0; i + sizeof line - 1 < end; i++)
                if (memcmp(heard + i, line, sizeof line - 1) == 0) {
                    credentials++;
                    FUZZ_CHECK(way->value != NULL && memcmp(heard + i + sizeof line - 1, way->value, strlen(way->value)) == 0
                               && heard[i + sizeof line - 1 + strlen(way->value)] == '\r', "other credentials than the options'");
                }
            FUZZ_CHECK(credentials == (way->kind == HTTPASM_UPSTREAM_PROXY_FORWARD && way->value != NULL ? 1u : 0u), "credentials %zu times", credentials);
        }
        atomic_fetch_add(&requests, 1);
        heard_length = 0;
        return 1;
    }
    /* A message to the proxy: the one that is due, and nothing beside it. */
    FUZZ_CHECK(!c.stands, "neither the request nor its beginning came through the tunnel: %zu octets", heard_length);
    int step = 0, ahead = 0;
    if (c.spoken) {
        const size_t early = way->kind == HTTPASM_UPSTREAM_PROXY_CONNECT ? c.early : 0;
        step = goes_on(c.said + early, c.said_length - early, c.step);
        if (step < 0 && early > 0) {
            step = 0;                           /* (a refusal among what was said before the last CONNECT: which one, nobody can tell here) */
            ahead = 1;
            atomic_store(&unsure, 1);
        }
        FUZZ_CHECK(step >= 0, "a message came after %zu octets that end the dial, step %d", c.said_length, c.step);
    }
    /* The question whose value it has, where values are asked for. On one connection: the one after the last, for each CONNECT follows a refusal, and each refusal
     * a question. On a new one: that of the last CONNECT heard, whose connection was closed under it; or a later one, for a proxy that talks ahead refuses
     * a CONNECT before it hears it. */
    int asks = 0, last = 0;
    if (way->kind == HTTPASM_UPSTREAM_PROXY_CONNECT && atomic_load(&valued)) {
        asks = c.question != 0 ? c.question + 1 : question_heard != 0 ? question_heard : 1;
        last = c.question != 0 ? asks : atomic_load(&asked);
    }
    for (;; asks++) {
        n = due(want, step, asks);
        common = heard_length < n ? heard_length : n;
        if (memcmp(heard, want, common) == 0)
            break;
        const uint8_t *h = heard;
        FUZZ_CHECK(asks < last, "another message came than the one that is due: %zu octets (%02x %02x %02x %02x ...), due %zu, step %d, question %d", heard_length,
                   h[0], heard_length > 1 ? h[1] : 0, heard_length > 2 ? h[2] : 0, heard_length > 3 ? h[3] : 0, n, step, asks);
    }
    if (common < n)
        return 0;
    if (asks != 0)
        c.question = question_heard = asks;
    if (ahead) {
        c.early = c.said_length;                /* what answers this one may lie there too: nothing of it goes */
    } else {
        if (way->kind == HTTPASM_UPSTREAM_PROXY_CONNECT && c.spoken)
            dropped(c.early);
        followed();
    }
    c.step = step;
    memmove(heard, heard + n, heard_length - n);    /* (what is behind it was sent before the proxy said any more: the next to be judged) */
    heard_length -= n;
    return 1;
}

/* messages: every whole message heard, each judged by what was said until now; and what was said behind a request read as its answer. Returns how many. */
static int messages(void)
{
    int n = 0, status;
    while (judged()) {
        c.spoken = 1;
        n++;
    }
    if (n > 0 && c.stands && status_read(c.said, c.said_length, &status) != 0)
        atomic_store(&answered_status, status);
    return n;
}

/* heard_out: the proxy leaves, or the client went while it still spoke: what the client had said before lies in the socket still, behind its reset too, and is judged as everything is - the request
 * perhaps whose answer it has: it closes once it has it, and with octets behind the answer unread that is a reset, which the proxy meets at its next word. */
static void heard_out(int fd)
{
    while (hear(fd, 0) > 0)
        (void)messages();
}

/* serve: one connection from its first message to its end: each message judged, then the script's next octets said. */
static void serve(int fd)
{
    c.said_length = c.early = c.marked = c.looked = 0;
    c.finals = c.step = c.spoken = c.question = 0;
    c.stands = way->kind == HTTPASM_UPSTREAM_PROXY_FORWARD;
    heard_length = 0;
    for (;;) {
        /* The client's next message; at the first one the client has nothing to wait for. */
        for (;;) {
            if (messages() > 0 && heard_length == 0)
                break;
            int heard_any = hear(fd, !c.spoken ? WINDOW_MS : late() ? 0 : MESSAGE_MS);
            if (heard_any == 0)
                return;                         /* the client went */
            if (heard_any < 0)
                break;                          /* it waits for more */
        }
        /* The script's next octets, up to where it lets the client speak. */
        for (int cut = 3; cut == 3;) {
            size_t from = c.said_length;
            int status = 0;
            cut = -1;
            while (script_at < script_length && cut < 0) {
                if (script[script_at] == 0xFE && script_at + 1 < script_length && script[script_at + 1] <= 3) {
                    cut = script[script_at + 1];
                    script_at += 2;
                } else {
                    c.said[c.said_length++] = script[script_at++];
                }
            }
            /* What the new octets make whole: a request's answer, a CONNECT's, a SOCKS server's; or a frame that begins 12 octets before them at the earliest. */
            if (c.stands) {
                if (empty_line(c.said, c.said_length, from >= 2 ? from - 2 : 0) != 0 && status_read(c.said, c.said_length, &status) != 0)
                    atomic_store(&answered_status, status);
            } else if (way->kind == HTTPASM_UPSTREAM_PROXY_CONNECT) {
                if (mark_heads() && granted(c.said + c.early, c.said_length - c.early, 0, &status) == REFUSED)
                    atomic_store(&refused_status, status);
            } else if (grants(c.said, c.said_length, c.step)) {
                atomic_store(&opened, 1);
            }
            const size_t frame = from >= 12 ? from - 12 : 0;
            if (way->h2c && disowned(c.said + frame, c.said_length - frame))
                atomic_store(&unprocessed, 1);
            if (say(fd, c.said + from, c.said_length - from) != 0) {
                heard_out(fd);
                return;
            }
            if (cut == 3) {
                if (!late())
                    usleep(200);
            } else if (cut == 2) {
                heard_out(fd);
                deaf = 1;                       /* (what is on its way still is lost with the connection) */
                broken += !c.stands && granted_within(c.said, c.said_length);
                struct linger now = { 1, 0 };
                setsockopt(fd, SOL_SOCKET, SO_LINGER, &now, sizeof now);
                return;
            } else if (cut != 0) {
                /* 1, or the script's end: this side ends, and the client has to close. What it says until then is judged all the same. */
                shutdown(fd, SHUT_WR);
                int heard_any;
                while ((heard_any = hear(fd, WINDOW_MS)) > 0)
                    (void)messages();
                unclosed += heard_any < 0;
                return;
            }
        }
    }
}

/* proxy_main: the proxy's thread: connections served until done() came. */
static void *proxy_main(void *unused)
{
    (void)unused;
    for (;;) {
        struct pollfd p[2] = { { listener, POLLIN, 0 }, { woken, POLLIN, 0 } };
        if (poll(p, 2, -1) <= 0)
            continue;
        if (p[0].revents == 0)
            return NULL;                        /* woken, and nobody waits in the backlog */
        int fd = accept4(listener, NULL, NULL, SOCK_CLOEXEC);
        if (fd < 0)
            continue;
        int one = 1;
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
        serve(fd);
        close(fd);
    }
}

/* ---- The client's callbacks. */

/* on_tunnel: the question judged, then answered as the input says; or the way's end judged, and an open tunnel refused where the input says so (*context:
 * its bit 7). */
static int refuses;
static int on_tunnel(void *context, httpasm_upstream *upstream, uint64_t number, const httpasm_client_response *answer)
{
    (void)context;
    (void)upstream;
    FUZZ_CHECK((answer == NULL) == (last_question == 0), "%s, and the question before it is %llx", answer == NULL ? "nothing was refused" : "an answer",
               (unsigned long long)last_question);
    if (answer != NULL) {
        FUZZ_CHECK(answer->head.connection == last_question, "a call about question %llx, and the last was %llx",
                   (unsigned long long)answer->head.connection, (unsigned long long)last_question);
        FUZZ_CHECK(answer->body == NULL && answer->body_length == 0, "an answer with a body");
    }
    last_question = number;
    if (number == 0) {
        FUZZ_CHECK(answer != NULL, "the end of nothing");
        FUZZ_CHECK(answer->head.status == 0 || (answer->head.status >= 200 && answer->head.status <= 299 && atomic_load(&opened)),
                   "a way that ended with %u, and nothing the proxy said opens a tunnel", answer->head.status);
        atomic_store(&turned_away, refuses && answer->head.status != 0);
        atomic_fetch_add(&told, 1);
        return refuses;
    }
    int n = atomic_fetch_add(&asked, 1) + 1;
    if (answer == NULL) {
        asked_in_dial = 0;
        atomic_fetch_add(&dials, 1);
    }
    asked_in_dial++;
    FUZZ_CHECK(asked_in_dial <= 16, "asked for the %dth time in one dial", asked_in_dial);
    if (answer != NULL) {
        const int status = answer->head.status, said = atomic_load(&refused_status);
        FUZZ_CHECK(status == said || (atomic_load(&several) && status < 1024 && (atomic_load(&heads[status / 64]) >> (status % 64) & 1) != 0),
                   "refused with %d, and the proxy said %d", status, said);
    }
    if (answers == NOBODY)
        return 0;
    if (answers == NEVER || answers == LATER) {
        atomic_store(&question, number);
        sem_post(&event);
        return 1;
    }
    char v[32];
    const size_t length = value_of(v, n);
    atomic_store(&valued, 1);
    FUZZ_CHECK(httpasm_upstream_tunnel_authorize(server, number, (const uint8_t *)v, length) == 0, "an answer was refused");
    return 1;
}

/* on_done: the request's end, once. */
static void on_done(void *context, httpasm_exchange *exchange, const httpasm_client_response *response, int error)
{
    (void)context;
    (void)exchange;
    done_error = error;
    done_status = response != NULL ? response->head.status : 0;
    FUZZ_CHECK(atomic_fetch_add(&done_calls, 1) == 0, "done() called again");
    sem_post(&event);
}

/* set_up: once: the listener, the client's worker, an upstream for each way, without on_tunnel and with it. The listener has a loopback address of this process's own:
 * on 127.0.0.1 it is found by any program of the machine that still connects to a port which was somebody else's a moment ago (two processes of a campaign heard the same
 * 1,499 octets in one minute, which no input brought again). */
static void set_up(void)
{
    listener = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    woken = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    const uint32_t mine = 0x7F400000u | ((uint32_t)getpid() & 0x3FFF) << 8 | (1 + (uint32_t)getpid() % 254);      /* 127.64.0.1 to 127.127.255.254 */
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(mine) };
    socklen_t length = sizeof a;
    FUZZ_CHECK(listener >= 0 && bind(listener, (struct sockaddr *)&a, sizeof a) == 0 && listen(listener, 16) == 0
               && getsockname(listener, (struct sockaddr *)&a, &length) == 0, "listen");
    httpasm_server_options o;
    memset(&o, 0, sizeof o);
    o.flags = HTTPASM_SERVER_NO_LISTEN;
    o.workers = 1;
    int error = 0;
    server = httpasm_server_create(&o, &error);
    FUZZ_CHECK(server != NULL && httpasm_server_start(server) == 0, "the client's server: %d", error);
    for (int w = 0; w < 16; w++) {
        for (int asks = 0; asks < 2; asks++) {
            const struct way *s = &ways[w];
            httpasm_upstream_member member;
            memset(&member, 0, sizeof member);
            member.address.family = AF_INET;
            member.address.port = ntohs(a.sin_port);
            memcpy(member.address.address, &a.sin_addr, 4);
            member.flags = s->h2c ? HTTPASM_UPSTREAM_MEMBER_H2C : HTTPASM_UPSTREAM_MEMBER_PLAIN;
            httpasm_upstream_proxy p;
            memset(&p, 0, sizeof p);
            p.kind = s->kind;
            if (s->host != NULL) {
                p.host = (const uint8_t *)s->host;
                p.host_length = (uint32_t)strlen(s->host);
                p.port = ORIGIN_PORT;
            }
            if (s->value != NULL) {
                p.authorization = (const uint8_t *)s->value;
                p.authorization_length = (uint32_t)strlen(s->value);
            }
            if (s->user != NULL) {
                p.user = (const uint8_t *)s->user;
                p.user_length = (uint32_t)strlen(s->user);
            }
            if (s->password != NULL) {
                p.password = (const uint8_t *)s->password;
                p.password_length = (uint32_t)strlen(s->password);
            }
            if (asks && s->kind == HTTPASM_UPSTREAM_PROXY_CONNECT)
                p.on_tunnel = on_tunnel;
            httpasm_upstream_options u;
            memset(&u, 0, sizeof u);
            u.members = &member;
            u.member_count = 1;
            u.flags = HTTPASM_UPSTREAM_FAIL_FAST;
            u.connect_timeout_ms = u.response_timeout_ms = WINDOW_MS;
            u.proxy = &p;
            upstreams[w][asks] = httpasm_upstream_create(&u, &error);
            FUZZ_CHECK(upstreams[w][asks] != NULL, "upstream %d: %d", w, error);
        }
    }
    sem_init(&event, 0, 0);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static int ready;
    if (!ready) {
        set_up();
        ready = 1;
    }
    if (size < 1 || size > FUZZ_MAX)
        return 0;
    way = &ways[data[0] & 15];
    answers = data[0] >> 4 & 3;
    refuses = data[0] >> 7;
    if (answers == NEVER && way->h2c)
        answers = LATER;                        /* (a cancel ends the request alone there: the dial would wait its whole window for others) */
    script = data + 1;
    script_length = size - 1;
    script_at = 0;
    clock_gettime(CLOCK_MONOTONIC, &began);
    atomic_store(&done_calls, 0);
    atomic_store(&question, 0);
    atomic_store(&asked, 0);
    atomic_store(&dials, 0);
    atomic_store(&told, 0);
    atomic_store(&turned_away, 0);
    atomic_store(&valued, 0);
    atomic_store(&refused_status, 0);
    atomic_store(&requests, 0);
    atomic_store(&answered_status, 0);
    atomic_store(&opened, 0);
    atomic_store(&unsure, 0);
    atomic_store(&unprocessed, 0);
    atomic_store(&several, 0);
    for (int i = 0; i < 16; i++)
        atomic_store(&heads[i], 0);
    unclosed = question_heard = deaf = broken = 0;
    pthread_t thread;
    FUZZ_CHECK(pthread_create(&thread, NULL, proxy_main, NULL) == 0, "the proxy's thread");

    static const httpasm_request request = { .method = (const uint8_t *)"GET", .method_length = 3, .target = (const uint8_t *)"/x", .target_length = 2,
                                             .authority = (const uint8_t *)"fuzz.test", .authority_length = 9, .flags = HTTPASM_REQUEST_CLOSE };
    int context = 0, cancelled = 0;
    int asks = way->kind == HTTPASM_UPSTREAM_PROXY_CONNECT && (data[0] & 0x40) == 0;
    int posted = httpasm_upstream_post(server, upstreams[way - ways][asks], &request, NULL, 0, on_done, &context);
    FUZZ_CHECK(posted == 0, "the post: %d", posted);
    struct timespec deadline;
    clock_gettime(CLOCK_REALTIME, &deadline);
    deadline.tv_sec += WINDOW_MS / 1000 + 2;
    while (atomic_load(&done_calls) == 0) {
        FUZZ_CHECK(sem_timedwait(&event, &deadline) == 0 || errno == EINTR, "done() never came");
        uint64_t number = atomic_exchange(&question, 0);
        if (number == 0)
            continue;
        if (answers == NEVER) {
            cancelled = 1;
            FUZZ_CHECK(httpasm_upstream_cancel(server, &context) == 0, "the cancel");
        } else {
            char v[32];
            const size_t length = value_of(v, atomic_load(&asked));
            atomic_store(&valued, 1);
            FUZZ_CHECK(httpasm_upstream_tunnel_authorize(server, number, (const uint8_t *)v, length) == 0, "a late answer was refused");
        }
    }
    uint64_t one = 1;
    FUZZ_CHECK(write(woken, &one, sizeof one) == sizeof one, "the eventfd");
    pthread_join(thread, NULL);
    FUZZ_CHECK(read(woken, &one, sizeof one) == sizeof one, "the eventfd");
    FUZZ_CHECK(unclosed == 0, "%d connections the client never closed", unclosed);
    while (sem_trywait(&event) == 0)
        ;                                       /* (a question whose answer the end overtook) */
    /* What is said of a way goes before its connection closes; a proxy that reset it did not wait for that here. */
    for (int i = 0; i < WINDOW_MS && atomic_load(&told) < atomic_load(&dials); i++)
        usleep(1000);
    FUZZ_CHECK(atomic_load(&told) == atomic_load(&dials), "asked %d times in %d dials, and told %d times that a way was over", atomic_load(&asked), atomic_load(&dials), atomic_load(&told));
    FUZZ_CHECK(atomic_load(&dials) <= 1 + broken || atomic_load(&unprocessed), "%d dials for one request, no origin said that it had not processed it, and %d tunnels were reset"
               " before it could go in", atomic_load(&dials), broken);
    FUZZ_CHECK(!atomic_load(&turned_away) || cancelled || done_error == -(HTTPASM_ERROR_PROXY + EACCES), "a tunnel was refused here, and the request heard %d", done_error);

    FUZZ_CHECK(done_error != -ETIMEDOUT && done_error != -(HTTPASM_ERROR_PROXY + ETIMEDOUT), "the client waited for its window's end (%d), and the proxy had ended every connection",
               done_error);
    int came = atomic_load(&requests);
    int proxys = done_error < 0 && (-done_error & HTTPASM_ERROR_PROXY) != 0;
    FUZZ_CHECK(!proxys || came == 0 || atomic_load(&unprocessed), "error %d says that the request may go another way, and %d requests came", done_error, came);
    FUZZ_CHECK(done_error != 0 || came > 0 || deaf, "an answer, and no request came");
    FUZZ_CHECK(done_error != 0 || way->h2c || atomic_load(&unsure) || deaf || done_status == atomic_load(&answered_status), "answered with %d, and the proxy said %d",
               done_status, atomic_load(&answered_status));
    /* Without the bit and without a request that came: this program's own cancel, or a tunnel that stood and then broke, with the request in it or before it
     * left. Whatever the error is, it is the origin's: a malformed answer of the origin's too, when the reset behind it took the request with it. */
    if (done_error != 0 && !proxys && way->kind != HTTPASM_UPSTREAM_PROXY_FORWARD && came == 0)
        FUZZ_CHECK(cancelled || atomic_load(&opened), "error %d without HTTPASM_ERROR_PROXY, and nothing the proxy said opens a tunnel", done_error);
    return 0;
}
