/*
 * proxy_peer.h - (M5's client, C5) a proxy of the native test programs' own, on one thread of this process: HTTP's, which refuses
 * CONNECT as often as its script says and then grants it, or which reads each request and answers it itself; or SOCKS 5's with a user
 * name and a password; in the clear, or over TLS by the library's own engine as a server. What follows a grant is relayed to an origin
 * on 127.0.0.1.
 *
 * It allocates nothing - every buffer is static, the engine's memory too -, so a program that fails allocations in turn (faults.c)
 * fails the library's alone; and it forgets each message as it takes it (leftovers.c looks for secrets in this process's memory),
 * and all the rest in pp_forget. One proxy a process, one connection at a time: the next one waits in the backlog until that is over. Every wait
 * ends with pp_stop or after PP_WAIT_MS of silence, and a failure of its own - a socket call the sweeps refuse, say - ends the
 * connection, never the process: the client then hears a broken proxy, as it would from a real one.
 *
 * Use: pp_start(&script), whose answer is the port, or -1; the requests; pp_stop(). The script must stay until then. Everything but
 * the proxy's own thread runs on the caller's.
 */
#ifndef HTTPASM_PROXY_PEER_H
#define HTTPASM_PROXY_PEER_H

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdint.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <unistd.h>

#include "httpasm.h"

/* PP_WAIT_MS: the longest the proxy waits for the next octet of either side before it gives a connection up: only one whose client
 * or origin a failure stopped is that slow. */
#define PP_WAIT_MS 2000

/* pp_refusal: one answer that is no 2xx: its octets, head and content, and whether the proxy closes its connection after them. */
typedef struct pp_refusal {
    const char *answer;
    size_t length;
    int closes;
} pp_refusal;

/* pp_script: what the proxy is. */
typedef struct pp_script {
    const httpasm_tls13_server_config *tls;     /* it speaks TLS, under this configuration; NULL: in the clear */
    uint16_t origin;                            /* where a tunnel leads: this port of 127.0.0.1, whatever was asked for */
    int socks;                                  /* 1: a SOCKS 5 server that chooses user name and password; 0: an HTTP proxy */
    int reads;                                  /* 1: an HTTP proxy that reads each request, its content too, and says "ok" to it, but nothing
                                                 * to one whose target ends in "/slow"; 0: one that is asked for tunnels */
    const pp_refusal *refusals;                 /* what the first CONNECTs hear, one each, in order over every connection; */
    int refusal_count;                          /*   each one after them is granted */
} pp_script;

/* The proxy's state: its thread's alone while it runs. Static: nothing here is ever allocated. */
static struct pp_state {
    const pp_script *script;
    int listener;                               /* 127.0.0.1, any port, non-blocking */
    int cancel;                                 /* an eventfd every wait polls beside its sockets: pp_stop writes it */
    pthread_t thread;
    int refused;                                /* CONNECTs refused so far */
    int connected;                              /* the TLS handshake with this connection's client ended */
    int over;                                   /* its client's close_notify came */
    size_t in_have;                             /* its records not opened yet: in[0..in_have) */
    size_t have;                                /* what it said, not taken yet: said[0..have) */
    httpasm_tls13_connection tls;
    uint8_t in[40 << 10];
    uint8_t said[80 << 10];
    uint8_t back[64 << 10];                     /* the origin's octets on their way */
    _Alignas(64) uint8_t memory[64 << 10];      /* the engine's */
} pp;

/* pp_wipe: p[0..n) zeroed, as no compiler may leave out. */
static __attribute__((unused)) void pp_wipe(uint8_t *p, size_t n)
{
    for (volatile uint8_t *v = p; n > 0; n--)
        *v++ = 0;
}

/* pp_readable: waits until fd, or other (-1: none), has something to read - a hang-up counts: the read after it says so. Returns 1 for
 * fd, 2 for other, 3 for both; 0 when the proxy was stopped, PP_WAIT_MS passed or the poll failed. */
static __attribute__((unused)) int pp_readable(int fd, int other)
{
    struct pollfd p[3] = { { fd, POLLIN, 0 }, { pp.cancel, POLLIN, 0 }, { other, POLLIN, 0 } };
    if (poll(p, 3, PP_WAIT_MS) <= 0 || p[1].revents != 0)       /* (a descriptor of -1 is passed over) */
        return 0;
    return (p[0].revents != 0 ? 1 : 0) | (p[2].revents != 0 ? 2 : 0);
}

/* pp_send: octets[0..n) to a socket, whole. Returns 0, or -1 when it refused them. */
static __attribute__((unused)) int pp_send(int fd, const uint8_t *octets, size_t n)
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

/* pp_flush: what the engine queued for the client, whole. Returns 0, or -1. */
static __attribute__((unused)) int pp_flush(int fd)
{
    const uint8_t *out;
    size_t n;
    while ((n = httpasm_tls13_output(&pp.tls, &out)) > 0) {
        if (pp_send(fd, out, n) != 0)
            return -1;
        httpasm_tls13_output_done(&pp.tls, n);
    }
    return 0;
}

/* pp_put: octets[0..n) said to the client, whole, over whatever it is spoken to over. Returns 0, or -1. */
static __attribute__((unused)) int pp_put(int fd, const void *octets, size_t n)
{
    const uint8_t *p = octets;
    if (pp.script->tls == NULL)
        return pp_send(fd, p, n);
    while (n > 0) {
        int64_t taken = httpasm_tls13_send(&pp.tls, p, n);
        if (taken < 0 || pp_flush(fd) != 0)     /* (0 taken: the output was full, and has room now) */
            return -1;
        p += taken;
        n -= (size_t)taken;
    }
    return 0;
}

/* pp_more: one read of the client's octets, opened when they are records, put behind what it said before. Returns 1 when some came -
 * over TLS perhaps none that says anything -, 0 at its end, on a failure, and when there is no room for more. */
static __attribute__((unused)) int pp_more(int fd)
{
    if (pp.script->tls == NULL) {
        ssize_t n = recv(fd, pp.said + pp.have, sizeof pp.said - pp.have, 0);
        if (n <= 0)
            return 0;
        pp.have += (size_t)n;
        return 1;
    }
    if (pp.over)
        return 0;
    ssize_t n = recv(fd, pp.in + pp.in_have, sizeof pp.in - pp.in_have, 0);
    if (n <= 0)
        return 0;
    pp.in_have += (size_t)n;
    size_t at = 0;
    for (;;) {
        httpasm_tls13_event e;
        int64_t k = httpasm_tls13_receive(&pp.tls, pp.in + at, pp.in_have - at, &e);
        if (k < 0) {
            (void)pp_flush(fd);                 /* the alert that says why, best effort */
            return 0;
        }
        if (k == 0)
            break;                              /* the next record is not whole yet */
        at += (size_t)k;
        if (e.kind == HTTPASM_TLS_EVENT_CONNECTED) {
            pp.connected = 1;
        } else if (e.kind == HTTPASM_TLS_EVENT_CLOSED) {
            pp.over = 1;                        /* (what it said before is taken first) */
        } else if (e.kind == HTTPASM_TLS_EVENT_DATA) {
            if (e.length > sizeof pp.said - pp.have)
                return 0;
            memcpy(pp.said + pp.have, e.data, e.length);
            pp.have += e.length;
        }
    }
    memmove(pp.in, pp.in + at, pp.in_have - at);
    pp.in_have -= at;
    pp_wipe(pp.in + pp.in_have, at);            /* (records are opened where they lie) */
    return pp_flush(fd) == 0;
}

/* pp_need: waits until the client said n octets at least. Returns 0, or -1 when it will not. */
static __attribute__((unused)) int pp_need(int fd, size_t n)
{
    while (pp.have < n)
        if (pp_readable(fd, -1) == 0 || !pp_more(fd))
            return -1;
    return 0;
}

/* pp_take: the first n octets of what the client said are dealt with, and forgotten. */
static __attribute__((unused)) void pp_take(size_t n)
{
    memmove(pp.said, pp.said + n, pp.have - n);
    pp.have -= n;
    pp_wipe(pp.said + pp.have, n);
}

/* pp_head: waits for a request's head, whole. Returns its octets, its empty line among them, or 0: none comes. */
static __attribute__((unused)) size_t pp_head(int fd)
{
    for (;;) {
        for (size_t i = 3; i < pp.have; i++)
            if (memcmp(pp.said + i - 3, "\r\n\r\n", 4) == 0)
                return i + 1;
        if (pp_need(fd, pp.have + 1) != 0)
            return 0;
    }
}

/* pp_reads: requests read and answered on one connection until it ends: "ok" to each, once its content came (Content-Length's, as the client
 * writes that field; no chunks here); nothing to one for ".../slow". */
static __attribute__((unused)) void pp_reads(int fd)
{
    static const char ok[] = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", length[] = "\r\nContent-Length: ", slow[] = "/slow HTTP/1.1\r\n";
    size_t end;
    while ((end = pp_head(fd)) != 0) {
        size_t content = 0;
        int answers = 1;
        for (size_t i = 0; i < end; i++) {
            if (end - i >= sizeof length && memcmp(pp.said + i, length, sizeof length - 1) == 0)
                for (size_t d = i + sizeof length - 1; pp.said[d] >= '0' && pp.said[d] <= '9'; d++)
                    content = content * 10 + (size_t)(pp.said[d] - '0');
            if (end - i >= sizeof slow && memcmp(pp.said + i, slow, sizeof slow - 1) == 0)
                answers = 0;
        }
        if (pp_need(fd, end + content) != 0)
            return;
        pp_take(end + content);
        if (answers && pp_put(fd, ok, sizeof ok - 1) != 0)
            return;
    }
}

/* pp_http: CONNECTs answered on one connection until one is granted. Returns 0 then, or -1: the connection is over. */
static __attribute__((unused)) int pp_http(int fd)
{
    static const char granted[] = "HTTP/1.1 200 Connection established\r\n\r\n";
    for (;;) {
        size_t end = pp_head(fd);
        if (end == 0)
            return -1;
        pp_take(end);
        if (pp.refused >= pp.script->refusal_count)
            return pp_put(fd, granted, sizeof granted - 1);
        const pp_refusal *r = &pp.script->refusals[pp.refused++];
        if (pp_put(fd, r->answer, r->length) != 0 || r->closes)
            return -1;
    }
}

/* pp_socks: a SOCKS 5 client served up to its request's reply, which grants it: its greeting, in which user name and password must be
 * offered (RFC 1928 3), the two of them, whatever they are (RFC 1929 2), its request (RFC 1928 4). Returns 0, or -1. */
static __attribute__((unused)) int pp_socks(int fd)
{
    if (pp_need(fd, 2) != 0 || pp_need(fd, 2 + (size_t)pp.said[1]) != 0 || memchr(pp.said + 2, 2, pp.said[1]) == NULL)
        return -1;
    pp_take(2 + (size_t)pp.said[1]);
    if (pp_put(fd, "\5\2", 2) != 0 || pp_need(fd, 2) != 0)
        return -1;
    size_t name = pp.said[1];
    if (pp_need(fd, 3 + name) != 0 || pp_need(fd, 3 + name + pp.said[2 + name]) != 0)
        return -1;
    pp_take(3 + name + pp.said[2 + name]);
    if (pp_put(fd, "\1\0", 2) != 0 || pp_need(fd, 5) != 0)
        return -1;
    size_t request = 6 + (pp.said[3] == 1 ? 4u : pp.said[3] == 4 ? 16u : 1u + pp.said[4]);
    if (pp_need(fd, request) != 0)
        return -1;
    pp_take(request);
    return pp_put(fd, "\5\0\0\1\0\0\0\0\0\0", 10);
}

/* pp_relay: the tunnel: both sides' octets passed on until one of them ends. (Each side's are written whole before the other's are
 * read: a request goes, its answer comes, as the steps' do.) */
static __attribute__((unused)) void pp_relay(int fd)
{
    int to = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(pp.script->origin), .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    if (to < 0)
        return;
    if (connect(to, (struct sockaddr *)&a, sizeof a) == 0) {
        for (;;) {
            if (pp_send(to, pp.said, pp.have) != 0) /* (what came behind the CONNECT too) */
                break;
            pp.have = 0;
            int ready = pp_readable(fd, to);
            if (ready == 0 || ((ready & 1) != 0 && !pp_more(fd)))
                break;
            if ((ready & 2) != 0) {
                ssize_t n = recv(to, pp.back, sizeof pp.back, 0);
                if (n <= 0 || pp_put(fd, pp.back, (size_t)n) != 0)
                    break;
            }
        }
    }
    close(to);
}

/* pp_serve: one connection, from its first octet on. */
static __attribute__((unused)) void pp_serve(int fd)
{
    pp.connected = pp.over = 0;
    pp.in_have = pp.have = 0;
    if (pp.script->tls != NULL) {
        if (httpasm_tls13_server_init(&pp.tls, pp.script->tls, pp.memory, sizeof pp.memory) != 0)
            return;
        while (!pp.connected)
            if (pp_readable(fd, -1) == 0 || !pp_more(fd))
                break;
    }
    if (pp.script->tls == NULL || pp.connected) {
        if (pp.script->reads)
            pp_reads(fd);
        else if ((pp.script->socks ? pp_socks(fd) : pp_http(fd)) == 0)
            pp_relay(fd);
    }
    if (pp.script->tls != NULL)
        httpasm_tls13_wipe(&pp.tls);
}

/* pp_main: the proxy's thread: connections served one after the other until pp_stop. unused: pthread's argument. Returns NULL. */
static __attribute__((unused)) void *pp_main(void *unused)
{
    (void)unused;
    uint64_t stopped;
    while (read(pp.cancel, &stopped, sizeof stopped) < 0) {     /* (EAGAIN until pp_stop: the eventfd is non-blocking) */
        if (pp_readable(pp.listener, -1) == 0)
            continue;
        int fd = accept4(pp.listener, NULL, NULL, SOCK_CLOEXEC);
        if (fd >= 0) {
            pp_serve(fd);
            close(fd);
        } else if (errno != EAGAIN && errno != EINTR && errno != ECONNABORTED) {
            break;      /* this side's failure (EMFILE, say: the sweeps' own) would come back at once, again and again */
        }
    }
    return NULL;
}

/* pp_start: the proxy listens and serves. script: what it is, the caller's until pp_stop. Returns its port on 127.0.0.1, or -1 with
 * nothing left made (a failure the sweeps made, or a TLS configuration whose connections need more memory than there is here). */
static __attribute__((unused)) int pp_start(const pp_script *script)
{
    if (script->tls != NULL && script->tls->memory > sizeof pp.memory)
        return -1;
    pp.script = script;
    pp.refused = 0;
    pp.listener = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    pp.cancel = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    socklen_t length = sizeof a;
    if (pp.listener >= 0 && pp.cancel >= 0 && bind(pp.listener, (struct sockaddr *)&a, sizeof a) == 0 && listen(pp.listener, 16) == 0
        && getsockname(pp.listener, (struct sockaddr *)&a, &length) == 0 && pthread_create(&pp.thread, NULL, pp_main, NULL) == 0)
        return ntohs(a.sin_port);
    if (pp.listener >= 0)
        close(pp.listener);
    if (pp.cancel >= 0)
        close(pp.cancel);
    return -1;
}

/* pp_stop: ends the proxy that pp_start started: the connection it serves, those that wait, its thread. */
static __attribute__((unused)) void pp_stop(void)
{
    uint64_t one = 1;
    while (write(pp.cancel, &one, sizeof one) < 0 && errno == EINTR)
        ;
    pthread_join(pp.thread, NULL);
    close(pp.listener);
    close(pp.cancel);
}

/* pp_forget: everything the proxy heard and said is wiped. Between pp_stop and the next pp_start. */
static __attribute__((unused)) void pp_forget(void)
{
    pp_wipe((uint8_t *)&pp, sizeof pp);
}

#endif
